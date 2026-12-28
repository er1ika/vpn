package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import org.junit.Test;

public class ClientHelloTest {
    /** Настоящий ClientHello, который создаёт TLS-библиотека Java. */
    private static byte[] realHello(String host) throws Exception {
        SSLEngine engine = SSLContext.getDefault().createSSLEngine();
        engine.setUseClientMode(true);
        if (host != null) {
            SSLParameters parameters = engine.getSSLParameters();
            parameters.setServerNames(Arrays.asList(new SNIHostName(host)));
            engine.setSSLParameters(parameters);
        }
        ByteBuffer out = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
        engine.wrap(ByteBuffer.allocate(0), out);
        return Arrays.copyOf(out.array(), out.position());
    }

    private static boolean contains(byte[] data, String text) {
        return new String(data, StandardCharsets.ISO_8859_1).contains(text);
    }

    @Test
    public void findsHostInRealHello() throws Exception {
        byte[] hello = realHello("www.Example.com");
        ClientHello parsed = ClientHello.parse(hello, hello.length);
        assertEquals("www.example.com", parsed.host);
        assertEquals(hello.length, ClientHello.recordLength(hello, hello.length));
        assertTrue(ClientHello.looksLikeTls(hello, hello.length));
    }

    @Test
    public void helloWithoutHostIsLeftAlone() throws Exception {
        byte[] hello = realHello(null);
        assertNull(ClientHello.parse(hello, hello.length));
    }

    @Test
    public void splitHidesHostAndKeepsBytes() throws Exception {
        byte[] hello = realHello("www.example.com");
        int at = ClientHello.parse(hello, hello.length).splitAt;
        byte[][] parts = ClientHello.split(hello, hello.length, at, false);
        assertFalse(contains(parts[0], "www.example.com"));
        assertFalse(contains(parts[1], "www.example.com"));
        assertArrayEquals(hello, concat(parts));
    }

    @Test
    public void recordSplitProducesTwoValidRecords() throws Exception {
        byte[] hello = realHello("www.example.com");
        byte[] stream = Arrays.copyOf(hello, hello.length + 7); // после записи есть ещё данные
        Arrays.fill(stream, hello.length, stream.length, (byte) 9);
        int at = ClientHello.parse(stream, stream.length).splitAt;
        byte[] sent = concat(ClientHello.split(stream, stream.length, at, true));
        assertFalse(contains(sent, "www.example.com"));

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        int p = 0;
        for (int i = 0; i < 2; i++) {
            assertEquals(0x16, sent[p]);
            int size = Packets.readShort(sent, p + 3);
            body.write(sent, p + 5, size);
            p += 5 + size;
        }
        assertArrayEquals(Arrays.copyOfRange(hello, 5, hello.length), body.toByteArray());
        assertArrayEquals(new byte[] {9, 9, 9, 9, 9, 9, 9}, Arrays.copyOfRange(sent, p, sent.length));
    }

    /** Каждый способ должен доставить серверу те же байты и нигде не показать имя целиком. */
    @Test
    public void everyMethodKeepsMessageAndHidesHost() throws Exception {
        for (String host : new String[] {
            "www.example.com", "rr1---sn-gvnuxaxjvh-n8me.googlevideo.com"
        }) {
            String site = StrategyMemory.siteOf(host);
            byte[] hello = realHello(host);
            ClientHello parsed = ClientHello.parse(hello, hello.length);
            for (Desync desync : Desync.AUTO_ORDER) {
                ByteArrayOutputStream sent = new ByteArrayOutputStream();
                for (Desync.Step step : desync.plan(hello, parsed).steps) {
                    assertTrue(desync.name(), desync == Desync.NONE || !contains(step.data, site));
                    if (step.fake != null) assertEquals(step.data.length, step.fake.length);
                    sent.write(step.data);
                }
                byte[] stream = sent.toByteArray();
                assertArrayEquals(desync.name(), Arrays.copyOfRange(hello, 5, hello.length),
                        withoutRecords(stream));
            }
        }
    }

    private static byte[] withoutRecords(byte[] stream) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (int p = 0; p < stream.length; ) {
            int size = Packets.readShort(stream, p + 3);
            body.write(stream, p + 5, size);
            p += 5 + size;
        }
        return body.toByteArray();
    }

    @Test
    public void fakeHelloIsWellFormed() throws Exception {
        for (String host : new String[] {"www.google.com", "vk.com"}) {
            for (int length : new int[] {340, 400, 517, 518, 523, 1800}) {
                byte[] fake = ClientHello.fake(host, length);
                assertEquals(length, fake.length);
                assertEquals(host, ClientHello.parse(fake, fake.length).host);
            }
            assertEquals(100, ClientHello.fake(host, 100).length);
        }
        // Настоящая TLS-библиотека должна принять его за ClientHello и перейти к ответу.
        SSLEngine server = SSLContext.getDefault().createSSLEngine();
        server.setUseClientMode(false);
        server.unwrap(ByteBuffer.wrap(ClientHello.fake("www.google.com", 517)),
                ByteBuffer.allocate(server.getSession().getApplicationBufferSize()));
        assertEquals(SSLEngineResult.HandshakeStatus.NEED_TASK, server.getHandshakeStatus());
        server.getDelegatedTask().run();
        try {
            server.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(40000));
        } catch (SSLException e) {
            // Разбор закончен, если дело дошло до выбора сертификата: у тестового сервера его нет.
            assertTrue(e.toString(), e.getMessage().contains("No available authentication scheme")
                    || e.getMessage().contains("no cipher suites in common"));
        }
    }

    @Test
    public void shortFakeHelloHasConsistentLengths() throws Exception {
        for (String host : new String[] {"www.google.com", "vk.com"}) {
            for (int length : new int[] {75, 100, 150, 213, 218, 220, 250, 275, 300, 339}) {
                byte[] fake = ClientHello.fake(host, length);
                assertNotNull(host + "/" + length, fake);
                assertEquals(length, fake.length);
                assertEquals(length, ClientHello.recordLength(fake, fake.length));
                ClientHello parsed = ClientHello.parse(fake, fake.length);
                assertNotNull(parsed);
                assertEquals(host, parsed.host);
                if (length >= 100) assertAcceptedByServerEngine(fake);
            }
        }
    }

    private static void assertAcceptedByServerEngine(byte[] hello) throws Exception {
        SSLEngine server = SSLContext.getDefault().createSSLEngine();
        server.setUseClientMode(false);
        server.unwrap(ByteBuffer.wrap(hello),
                ByteBuffer.allocate(server.getSession().getApplicationBufferSize()));
        assertEquals(SSLEngineResult.HandshakeStatus.NEED_TASK, server.getHandshakeStatus());
        server.getDelegatedTask().run();
        try {
            server.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(40000));
        } catch (SSLException e) {
            assertTrue(e.toString(), e.getMessage().contains("No available authentication scheme")
                    || e.getMessage().contains("no cipher suites in common"));
        }
    }

    @Test
    public void fakeTailStartsWithValidRecordHeader() {
        for (int length : new int[] {518, 519, 520, 521, 522, 523, 1800}) {
            byte[] fake = ClientHello.fake("www.google.com", length);
            int first = ClientHello.recordLength(fake, fake.length);
            assertTrue(first <= fake.length);
            if (first == fake.length) continue;
            int rest = fake.length - first;
            assertTrue(rest >= 5);
            assertEquals(0x17, fake[first] & 0xff);
            assertEquals(rest - 5, Packets.readShort(fake, first + 3));
        }
    }

    @Test
    public void fakeMethodsKeepShortHelloWellFormed() {
        byte[] hello = ClientHello.fake("www.example.com", 220);
        ClientHello parsed = ClientHello.parse(hello, hello.length);
        assertNotNull(parsed);
        for (Desync desync : new Desync[] {Desync.FAKE, Desync.FAKE_LOCAL, Desync.FAKE_FAR}) {
            for (Desync.Step step : desync.plan(hello, parsed).steps) {
                if (step.fake == null) continue;
                assertEquals(step.data.length, step.fake.length);
                assertEquals(step.fake.length,
                        ClientHello.recordLength(step.fake, step.fake.length));
                ClientHello fake = ClientHello.parse(step.fake, step.fake.length);
                assertNotNull(desync.name(), fake);
            }
        }
    }

    @Test
    public void shortHelloFallsBackToTlsRecordsNotFake() {
        // Короткий, но валидный hello: после split(+5) и минус 1 всё ещё меньше минимального
        // compact fake для www.google.com (75 байт), поэтому fake не соберётся и нужен TLS_RECORD.
        byte[] hello = ClientHello.fake("a.b", 65);
        ClientHello parsed = ClientHello.parse(hello, hello.length);
        assertNotNull(parsed);
        Desync.Plan plan = Desync.FAKE.plan(hello, parsed);
        assertEquals(Desync.TLS_RECORD, plan.method);
        for (Desync.Step step : plan.steps) assertNull(step.fake);

        byte[] normal = ClientHello.fake("www.example.com", 220);
        assertEquals(Desync.FAKE,
                Desync.FAKE.plan(normal, ClientHello.parse(normal, normal.length)).method);
    }

    @Test
    public void survivesDamagedData() throws Exception {
        byte[] hello = realHello("www.example.com");
        java.util.Random random = new java.util.Random(1);
        for (int i = 0; i < 20_000; i++) {
            byte[] damaged = hello.clone();
            for (int j = 0; j < 4; j++) damaged[random.nextInt(damaged.length)] = (byte) random.nextInt();
            int len = random.nextInt(damaged.length + 1);
            if (!ClientHello.looksLikeTls(damaged, len) || len < 6) continue;
            ClientHello parsed = ClientHello.parse(damaged, len);
            if (parsed != null) ClientHello.split(damaged, len, parsed.splitAt, true);
        }
    }

    @Test
    public void otherProtocolsAreNotTls() {
        byte[] http = "GET / HTTP/1.1\r\n".getBytes(StandardCharsets.US_ASCII);
        assertFalse(ClientHello.looksLikeTls(http, http.length));
        assertTrue(ClientHello.looksLikeTls(new byte[] {0x16}, 1)); // пока неясно — ждём
    }

    private static byte[] concat(byte[][] parts) {
        byte[] all = Arrays.copyOf(parts[0], parts[0].length + parts[1].length);
        System.arraycopy(parts[1], 0, all, parts[0].length, parts[1].length);
        return all;
    }
}
