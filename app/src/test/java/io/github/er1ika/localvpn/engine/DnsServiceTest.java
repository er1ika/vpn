package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

public class DnsServiceTest {
    private static byte[] query(int id, String name, int type) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] header = {(byte) (id >> 8), (byte) id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        out.write(header, 0, header.length);
        for (String label : name.split("\\.")) {
            out.write(label.length());
            for (char c : label.toCharArray()) out.write(c);
        }
        byte[] tail = {0, 0, (byte) type, 0, 1};
        out.write(tail, 0, tail.length);
        return out.toByteArray();
    }

    private static byte[] answer(byte[] query, int ttl) {
        byte[] r = Arrays.copyOf(query, query.length + 16);
        r[2] = (byte) 0x81;
        r[3] = (byte) 0x80;
        r[7] = 1;
        byte[] record = {(byte) 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4};
        Packets.writeInt(record, 6, ttl);
        System.arraycopy(record, 0, r, query.length, record.length);
        return r;
    }

    private static byte[] ask(DnsService service, byte[] query) throws InterruptedException {
        LinkedBlockingQueue<byte[]> replies = new LinkedBlockingQueue<>();
        service.handle(query, replies::add);
        byte[] reply = replies.poll(5, TimeUnit.SECONDS);
        assertNotNull("нет ответа", reply);
        assertEquals(Packets.readShort(query, 0), Packets.readShort(reply, 0));
        return reply;
    }

    @Test
    public void buildsQueryAndReadsAddresses() {
        byte[] query = DnsMessage.query("example.com");
        org.junit.Assert.assertArrayEquals(query(0, "example.com", 1), query);
        assertEquals(0, DnsMessage.addresses(query).size());
        org.junit.Assert.assertArrayEquals(new byte[] {1, 2, 3, 4},
                DnsMessage.addresses(answer(query, 60)).get(0));
    }

    @Test
    public void cachesIgnoringCaseAndTransactionId() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        DnsService service = new DnsService(q -> {
            calls.incrementAndGet();
            return answer(q, 60);
        });
        ask(service, query(1, "example.com", 1));
        ask(service, query(2, "EXAMPLE.com", 1));
        assertEquals(1, calls.get());
        service.clearCache();
        ask(service, query(3, "example.com", 1));
        assertEquals(2, calls.get());
    }

    @Test
    public void cacheForgetsOldestNames() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        DnsService service = new DnsService(q -> {
            calls.incrementAndGet();
            return answer(q, 60);
        });
        for (int i = 0; i <= 1000; i++) ask(service, query(i, "n" + i + ".com", 1));
        ask(service, query(1, "n1000.com", 1));
        assertEquals(1001, calls.get());
        ask(service, query(1, "n0.com", 1));
        assertEquals(1002, calls.get());
    }

    @Test
    public void zeroTtlIsNotCached() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        DnsService service = new DnsService(q -> {
            calls.incrementAndGet();
            return answer(q, 0);
        });
        ask(service, query(1, "example.com", 1));
        ask(service, query(1, "example.com", 1));
        assertEquals(2, calls.get());
    }

    @Test
    public void failureIsReportedToApplicationAndCounted() throws Exception {
        DnsService service = new DnsService(q -> {
            throw new IOException("нет сети");
        });
        byte[] reply = ask(service, query(7, "example.com", 1));
        assertEquals(2, reply[3] & 0x0f); // SERVFAIL
        assertEquals(1, service.failuresInRow);
    }

    @Test
    public void survivesRandomResponses() {
        java.util.Random random = new java.util.Random(1);
        for (int i = 0; i < 100_000; i++) {
            byte[] m = new byte[random.nextInt(80)];
            random.nextBytes(m);
            if (m.length > 6) {
                m[4] = 0;
                m[5] = 1;
            }
            int end = DnsMessage.questionEnd(m);
            if (end > 0) DnsMessage.key(m, end);
            DnsMessage.ttlOffsets(m);
        }
    }
}
