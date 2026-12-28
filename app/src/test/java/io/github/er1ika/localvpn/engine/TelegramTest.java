package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.Test;

public class TelegramTest {
    private static int ip(String literal) {
        return EngineConfig.ipToInt(literal);
    }

    @Test
    public void addresses() {
        assertTrue(Telegram.covers(ip("149.154.167.51")));
        assertTrue(Telegram.covers(ip("91.108.59.255")));
        assertFalse(Telegram.covers(ip("149.154.176.1")));
        assertFalse(Telegram.covers(ip("8.8.8.8")));
        assertEquals(2, Telegram.datacenter(ip("149.154.167.51")));
        assertEquals(2, Telegram.datacenter(ip("149.154.167.71")));
        assertEquals(2, Telegram.datacenter(ip("95.161.64.10")));
        assertEquals(-4, Telegram.datacenter(ip("149.154.164.250")));
        assertEquals(-4, Telegram.datacenter(ip("91.108.4.10")));
        assertEquals(-2, Telegram.datacenter(ip("149.154.166.10")));
        assertEquals(5, Telegram.datacenter(ip("91.108.57.1")));
        assertEquals(1, Telegram.datacenter(ip("149.154.175.58")));
        assertEquals(0, Telegram.datacenter(ip("149.154.167.99"))); // сайт, а не датацентр
        assertTrue(Telegram.isWebsite(ClientHello.fake("t.me", 517)));
        assertTrue(Telegram.isWebsite(ClientHello.fake("web.telegram.org", 517)));
        assertFalse(Telegram.isWebsite(ClientHello.fake("www.google.com", 517))); // секрет Fake-TLS
        assertFalse(Telegram.isWebsite(new byte[105])); // секрет 0xdd
    }

    @Test
    public void datacenterOfUnknownAddress() {
        assertEquals(-4, Telegram.datacenter(ip("149.154.165.120"))); // его раздаёт сам Telegram
        byte[] header = Arrays.copyOf(Telegram.hello(), Telegram.HEADER);
        int unknown = ip("149.154.161.7");
        for (int number : new int[] {1, -5, 203}) {
            byte[] numbered = Telegram.withDatacenter(header, number);
            assertEquals(number, Telegram.datacenter(unknown, numbered));
            assertEquals(2, Telegram.datacenter(ip("149.154.167.51"), numbered)); // адрес важнее
        }
        for (int number : new int[] {0, 6, 10_002, -300}) { // случайные байты
            assertEquals(0, Telegram.datacenter(unknown, Telegram.withDatacenter(header, number)));
        }
    }

    @Test
    public void header() {
        byte[] hello = Telegram.hello();
        assertEquals(Telegram.ABRIDGED, Telegram.framing(hello));
        assertEquals(0, Telegram.framing(new byte[Telegram.HEADER]));

        byte[] numbered = Telegram.withDatacenter(Arrays.copyOf(hello, Telegram.HEADER), -203);
        byte[] open = Telegram.decryptor(numbered, false).update(numbered);
        assertEquals(Telegram.ABRIDGED, Telegram.framing(numbered));
        assertEquals(-203, (short) (open[60] & 0xff | open[61] << 8));
        assertArrayEquals(Arrays.copyOf(hello, 60), Arrays.copyOf(numbered, 60));
    }

    /** Кадры не меняют данные, и каждый кончается не дальше границы пакета. */
    private static void split(byte framing, int... payloads) {
        byte[] header = Telegram.hello();
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        plain.write(new byte[Telegram.HEADER], 0, Telegram.HEADER);
        List<Integer> ends = new ArrayList<>();
        for (int size : payloads) {
            int length = framing == Telegram.ABRIDGED ? size / 4 : size;
            if (framing != Telegram.ABRIDGED) {
                plain.write(length);
                plain.write(length >> 8);
                plain.write(length >> 16);
                plain.write(length >> 24 | 0x80); // просьба о быстром подтверждении
            } else if (length < 0x7f) {
                plain.write(length | 0x80);
            } else {
                plain.write(0x7f);
                plain.write(length);
                plain.write(length >> 8);
                plain.write(length >> 16);
            }
            byte[] payload = new byte[size];
            Arrays.fill(payload, (byte) 0x55);
            plain.write(payload, 0, size);
            ends.add(plain.size() - Telegram.HEADER);
        }
        byte[] closed = Telegram.decryptor(header, false).update(plain.toByteArray());
        byte[] stream = Arrays.copyOfRange(closed, Telegram.HEADER, closed.length);

        PacketSplitter splitter = new PacketSplitter(header, framing);
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        List<Integer> cuts = new ArrayList<>();
        Random random = new Random(1);
        for (int p = 0; p < stream.length; ) {
            int n = Math.min(stream.length - p, 1 + random.nextInt(random.nextBoolean() ? 3 : 20000));
            splitter.accept(stream, p, n, (data, length) -> {
                result.write(data, 0, length);
                cuts.add(result.size());
            });
            p += n;
        }
        assertArrayEquals(stream, result.toByteArray());
        assertTrue(cuts.containsAll(ends));
    }

    @Test
    public void shortHeadersAreIgnored() {
        for (int n = 0; n < Telegram.HEADER; n++) {
            byte[] header = new byte[n];
            assertEquals(0, Telegram.framing(header));
            assertEquals(0, Telegram.datacenter(ip("149.154.161.7"), header));
        }
        assertEquals(2, Telegram.datacenter(ip("149.154.167.51"), new byte[0]));
    }

    @Test
    public void packets() {
        split(Telegram.ABRIDGED, 40, 4, 126 * 4, 127 * 4, 200_000, 8);
        split(Telegram.INTERMEDIATE, 40, 1, 32 * 1024 - 4, 32 * 1024, 200_001, 8);
        split(Telegram.PADDED, 41, 77);
    }

    @Test
    public void httpRequestIsNotChanged() {
        String request = "GET /apiws HTTP/1.1\r\nHost: kws2.example.co.uk\r\n\r\n";
        int name = request.indexOf("kws2");
        for (Desync desync : Desync.values()) {
            StringBuilder sent = new StringBuilder();
            for (Desync.Step step : desync.planHttp(request.getBytes(), name, name + 9).steps) {
                sent.append(new String(step.data));
                if (step.fake != null) assertEquals(step.data.length, step.fake.length);
            }
            assertEquals(request, sent.toString());
        }
    }

    @Test
    public void spareRoutesNeedPermission() {
        for (boolean spare : new boolean[] {false, true}) {
            TelegramBridge bridge = new TelegramBridge(new EngineConfig(null, true, spare),
                    query -> null, null, new StrategyMemory(new StrategyStore() {
                        @Override
                        public Map<String, Desync> load() {
                            return new java.util.HashMap<>();
                        }

                        @Override
                        public void save(String site, Desync desync) {}
                    }));
            List<TelegramBridge.Route> routes = new ArrayList<>();
            List<Long> delays = new ArrayList<>();
            bridge.plan(2, 0, routes, delays);
            assertEquals(spare ? 11 : 3, routes.size());
            assertEquals("kws2-1.web.telegram.org", routes.get(0).host(true));
            assertEquals(spare, routes.stream().anyMatch(r -> r.domain != null));
            assertEquals(0, (long) delays.get(0));
            for (int k = 1; k < delays.size(); k++) assertTrue(delays.get(k) >= delays.get(k - 1));
            routes.clear();
            delays.clear();
            bridge.plan(Telegram.MEDIA_DATACENTER, 0, routes, delays); // веб-входа нет
            assertEquals(spare ? 9 : 1, routes.size());
            assertEquals(0, (long) delays.get(0)); // ждать лучшего пути незачем
        }
    }

    @Test
    public void resetClearsResolvedAddresses() throws Exception {
        java.util.concurrent.atomic.AtomicInteger calls =
                new java.util.concurrent.atomic.AtomicInteger();
        byte[] firstIp = Packets.intToBytes(EngineConfig.ipToInt("149.154.167.51"));
        byte[] secondIp = Packets.intToBytes(EngineConfig.ipToInt("149.154.167.52"));
        TelegramBridge bridge = new TelegramBridge(new EngineConfig(null, true, false), q -> {
            int call = calls.incrementAndGet();
            return DnsMessage.answer(q,
                    java.util.Collections.singletonList(call == 1 ? firstIp : secondIp), 60);
        }, null, new StrategyMemory(new StrategyStore() {
            @Override
            public Map<String, Desync> load() {
                return new java.util.HashMap<>();
            }

            @Override
            public void save(String site, Desync desync) {}
        }));
        try {
            java.lang.reflect.Method addresses =
                    TelegramBridge.class.getDeclaredMethod("addresses", String.class);
            addresses.setAccessible(true);
            @SuppressWarnings("unchecked")
            List<byte[]> first = (List<byte[]>) addresses.invoke(bridge, "kws2.web.telegram.org");
            assertArrayEquals(firstIp, first.get(0));
            addresses.invoke(bridge, "kws2.web.telegram.org");
            assertEquals(1, calls.get());

            bridge.reset();
            @SuppressWarnings("unchecked")
            List<byte[]> afterReset =
                    (List<byte[]>) addresses.invoke(bridge, "kws2.web.telegram.org");
            assertEquals(2, calls.get());
            assertArrayEquals(secondIp, afterReset.get(0));
        } finally {
            bridge.close();
        }
    }
}
