package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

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

    private static byte[] ednsQuery(int id, int option) {
        byte[] query = query(id, "example.com", 1);
        query[11] = 1; // additional records: один OPT
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(query, 0, query.length);
        out.write(0); // корневое имя OPT
        out.write(0);
        out.write(DnsMessage.TYPE_OPT);
        out.write(0x10);
        out.write(0); // UDP payload size 4096
        out.write(new byte[4], 0, 4); // TTL
        out.write(0);
        out.write(4); // длина options
        out.write(option);
        out.write(option + 1);
        out.write(option + 2);
        out.write(option + 3);
        return out.toByteArray();
    }

    @Test
    public void cacheSeparatesEdnsOptions() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        DnsService service = new DnsService(q -> {
            calls.incrementAndGet();
            byte[] response = answer(query(Packets.readShort(q, 0), "example.com", 1), 60);
            response[response.length - 1] = (byte) (q[q.length - 4] & 0xff);
            return response;
        });
        byte[] first = ask(service, ednsQuery(1, 10));
        byte[] second = ask(service, ednsQuery(2, 20));
        assertEquals(10, first[first.length - 1] & 0xff);
        assertEquals(20, second[second.length - 1] & 0xff);
        byte[] cached = ask(service, ednsQuery(3, 10));
        assertEquals(10, cached[cached.length - 1] & 0xff);
        assertEquals(2, calls.get());
        service.close();
    }

    @Test
    public void cacheSeparatesRecursionFlags() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        DnsService service = new DnsService(q -> {
            calls.incrementAndGet();
            byte[] response = answer(q, 60);
            response[response.length - 1] = q[2];
            return response;
        });
        byte[] recursive = query(1, "example.com", 1);
        recursive[2] = 1;
        byte[] iterative = query(2, "example.com", 1);
        iterative[2] = 0;
        byte[] first = ask(service, recursive);
        byte[] second = ask(service, iterative);
        assertEquals(1, first[first.length - 1]);
        assertEquals(0, second[second.length - 1]);
        assertEquals(2, calls.get());
        service.close();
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
    public void sameQuestionsAreAskedOnce() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        java.util.concurrent.CountDownLatch open = new java.util.concurrent.CountDownLatch(1);
        DnsService service = new DnsService(q -> {
            calls.incrementAndGet();
            try {
                open.await();
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
            return answer(q, 60);
        });
        LinkedBlockingQueue<byte[]> replies = new LinkedBlockingQueue<>();
        for (int i = 0; i < 20; i++) service.handle(query(i, "example.com", 1), replies::add);
        open.countDown();
        java.util.Set<Integer> ids = new java.util.HashSet<>();
        for (int i = 0; i < 20; i++) {
            ids.add(Packets.readShort(replies.poll(5, TimeUnit.SECONDS), 0));
        }
        assertEquals(20, ids.size());
        assertEquals(1, calls.get());
    }

    @Test
    public void networkChangeAsksAgain() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        java.util.concurrent.CountDownLatch never = new java.util.concurrent.CountDownLatch(1);
        DnsService service = new DnsService(q -> {
            if (calls.incrementAndGet() > 1) return answer(q, 60);
            try {
                never.await();
            } catch (InterruptedException e) {
                // Поток остановлен вместе с тестом.
            }
            throw new IOException("прежней сети больше нет");
        });
        LinkedBlockingQueue<byte[]> replies = new LinkedBlockingQueue<>();
        service.handle(query(1, "example.com", 1), replies::add);
        while (calls.get() == 0) Thread.sleep(1);
        service.clearCache();
        assertEquals(0, replies.poll(5, TimeUnit.SECONDS)[3] & 0x0f);
        never.countDown();
        service.close();
    }

    @Test
    public void clearCacheDropsAnswerFromOldWorker() throws Exception {
        java.util.concurrent.CountDownLatch firstStarted = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch releaseFirst = new java.util.concurrent.CountDownLatch(1);
        AtomicInteger calls = new AtomicInteger();
        DnsService service = new DnsService(q -> {
            if (calls.incrementAndGet() == 1) {
                firstStarted.countDown();
                try {
                    releaseFirst.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException(e);
                }
                byte[] old = answer(q, 60);
                old[old.length - 1] = 1;
                return old;
            }
            byte[] fresh = answer(q, 60);
            fresh[fresh.length - 1] = 2;
            return fresh;
        });
        LinkedBlockingQueue<byte[]> replies = new LinkedBlockingQueue<>();
        try {
            service.handle(query(1, "example.com", 1), replies::add);
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS));
            service.clearCache();
            byte[] fresh = replies.poll(5, TimeUnit.SECONDS);
            assertNotNull("новый ответ", fresh);
            assertEquals(2, fresh[fresh.length - 1] & 0xff);

            releaseFirst.countDown();
            // Старый worker не должен прислать второй, устаревший ответ.
            assertNull(replies.poll(1, TimeUnit.SECONDS));
            byte[] cached = ask(service, query(3, "example.com", 1));
            assertEquals(2, cached[cached.length - 1] & 0xff);
            assertEquals(2, calls.get());
        } finally {
            releaseFirst.countDown();
            service.close();
        }
    }

    @Test
    public void expiredAnswerIsUsedWhileNewOneIsOnTheWay() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        DnsService service = new DnsService(q -> {
            if (calls.incrementAndGet() > 1) throw new IOException("нет сети");
            return answer(q, 1);
        });
        ask(service, query(1, "example.com", 1));
        Thread.sleep(1100);
        byte[] reply = ask(service, query(2, "example.com", 1));
        assertEquals(0, reply[3] & 0x0f);
        assertEquals(10, Packets.readInt(reply, DnsMessage.ttlOffsets(reply)[0]));
        service.avoid(0x01020304); // закрытый адрес не выдаём и устаревшим
        assertEquals(2, ask(service, query(3, "example.com", 1))[3] & 0x0f);
    }

    @Test
    public void malformedQuestionGetsServfail() throws Exception {
        DnsService service = new DnsService(q -> {
            throw new AssertionError("битый запрос в resolver не уходит");
        });
        byte[] truncated = Arrays.copyOf(query(9, "example.com", 1), 14);
        byte[] reply = ask(service, truncated);
        assertEquals(12, reply.length);
        assertEquals(0, Packets.readShort(reply, 4));
        assertEquals(2, reply[3] & 0x0f);
        assertTrue((reply[2] & 0x80) != 0);
        service.close();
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
