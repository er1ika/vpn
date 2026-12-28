package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.channels.Selector;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.Test;

public class VpnEngineTest {
    private static final class PacketTun implements TunDevice {
        final AtomicInteger reads = new AtomicInteger();
        final AtomicInteger writes = new AtomicInteger();

        @Override
        public int read(byte[] buffer) {
            reads.incrementAndGet();
            Arrays.fill(buffer, (byte) 0x45);
            return 20;
        }

        @Override
        public void write(byte[] packet, int length) {
            writes.incrementAndGet();
        }

        @Override
        public void close() {}
    }

    private static VpnEngine newEngine(PacketTun tun) throws IOException {
        return newEngine(tun, q -> {
            throw new IOException("DNS не используется в этом тесте");
        });
    }

    private static VpnEngine newEngine(PacketTun tun, DnsResolver resolver) throws IOException {
        return new VpnEngine(tun, new EngineConfig(null, true, false), resolver, null,
                new StrategyStore() {
                    @Override
                    public Map<String, Desync> load() {
                        return new HashMap<>();
                    }

                    @Override
                    public void save(String site, Desync desync) {}
                }, cause -> {});
    }

    private static byte[] ipv6Syn(String client, String server) throws Exception {
        byte[] p = new byte[60];
        p[0] = 0x60;
        Packets.writeShort(p, 4, 20);
        p[6] = Packets.PROTO_TCP;
        System.arraycopy(java.net.InetAddress.getByName(client).getAddress(), 0, p, 8, 16);
        System.arraycopy(java.net.InetAddress.getByName(server).getAddress(), 0, p, 24, 16);
        Packets.writeShort(p, 40, 40000);
        Packets.writeShort(p, 42, 443);
        p[52] = 0x50;
        p[53] = Packets.SYN;
        return p;
    }

    @Test
    @SuppressWarnings("unchecked")
    public void stopReleasesReaderWhenInboxIsFull() throws Exception {
        PacketTun tun = new PacketTun();
        VpnEngine engine = newEngine(tun);
        Field running = VpnEngine.class.getDeclaredField("running");
        running.setAccessible(true);
        running.setBoolean(engine, true);

        Field inboxField = VpnEngine.class.getDeclaredField("inbox");
        inboxField.setAccessible(true);
        ArrayBlockingQueue<Object> inbox = (ArrayBlockingQueue<Object>) inboxField.get(engine);
        Class<?> packetClass = Class.forName("io.github.er1ika.localvpn.engine.VpnEngine$Packet");
        Constructor<?> packetConstructor = packetClass.getDeclaredConstructor();
        packetConstructor.setAccessible(true);
        for (int i = 0; i < 128; i++) inbox.add(packetConstructor.newInstance());

        Method readTunnel = VpnEngine.class.getDeclaredMethod("readTunnel");
        readTunnel.setAccessible(true);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread reader = new Thread(() -> {
            try {
                readTunnel.invoke(engine);
            } catch (Throwable t) {
                failure.set(t);
            }
        });
        reader.setDaemon(true);
        Field selectorField = VpnEngine.class.getDeclaredField("selector");
        selectorField.setAccessible(true);
        try {
            reader.start();
            long deadline = System.nanoTime() + 5_000_000_000L;
            while (tun.reads.get() < 1 && System.nanoTime() < deadline) Thread.sleep(10);
            assertTrue("reader не прочитал пакет: " + failure.get()
                    + ", reads=" + tun.reads.get(), tun.reads.get() >= 1);
            Thread.sleep(100); // reader уже ждёт места в заранее заполненной очереди
            engine.stop();
            reader.join(2000);
            assertFalse("reader остался заблокирован после stop()", reader.isAlive());
            assertNull(failure.get());
        } finally {
            engine.stop();
            reader.join(2000);
            ((Selector) selectorField.get(engine)).close();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    public void queuedDnsReplyIsDroppedAfterCacheReset() throws Exception {
        PacketTun tun = new PacketTun();
        VpnEngine engine = newEngine(tun);
        Field running = VpnEngine.class.getDeclaredField("running");
        running.setAccessible(true);
        running.setBoolean(engine, true);
        Field tasksField = VpnEngine.class.getDeclaredField("tasks");
        tasksField.setAccessible(true);
        Queue<Runnable> tasks = (Queue<Runnable>) tasksField.get(engine);
        Runnable task;
        while ((task = tasks.poll()) != null) task.run(); // начальная reload Strategies
        Field selectorField = VpnEngine.class.getDeclaredField("selector");
        selectorField.setAccessible(true);
        try {
            byte[] query = DnsMessage.query("example.com");
            query[query.length - 3] = 28; // AAAA отвечается сразу, без worker'а
            int src = EngineConfig.ipToInt("192.0.2.1");
            int dst = EngineConfig.ipToInt("8.8.8.8");
            byte[] packet = Packets.udp(src, 12345, dst, 53, query, query.length);
            Method handleUdp = VpnEngine.class.getDeclaredMethod("handleUdp", byte[].class,
                    int.class, int.class, int.class, int.class, long.class);
            handleUdp.setAccessible(true);
            handleUdp.invoke(engine, packet, Packets.IP_HEADER, packet.length, src, dst, 0L);
            assertFalse("callback не попал в очередь движка", tasks.isEmpty());

            Field dnsField = VpnEngine.class.getDeclaredField("dns");
            dnsField.setAccessible(true);
            ((DnsService) dnsField.get(engine)).clearCache();
            while ((task = tasks.poll()) != null) task.run();
            assertEquals("устаревший ответ записан в TUN", 0, tun.writes.get());
        } finally {
            engine.stop();
            ((Selector) selectorField.get(engine)).close();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    public void failingTaskDoesNotStopEngine() throws Exception {
        VpnEngine engine = newEngine(new PacketTun());
        Field running = VpnEngine.class.getDeclaredField("running");
        running.setAccessible(true);
        running.setBoolean(engine, true);
        Field tasksField = VpnEngine.class.getDeclaredField("tasks");
        tasksField.setAccessible(true);
        Queue<Runnable> tasks = (Queue<Runnable>) tasksField.get(engine);
        Runnable task;
        while ((task = tasks.poll()) != null) task.run();
        AtomicInteger finished = new AtomicInteger();
        tasks.add(() -> {
            throw new RuntimeException("сбой одного callback");
        });
        tasks.add(() -> {
            finished.incrementAndGet();
            engine.stop();
        });
        Field selectorField = VpnEngine.class.getDeclaredField("selector");
        selectorField.setAccessible(true);
        try {
            Method run = VpnEngine.class.getDeclaredMethod("run");
            run.setAccessible(true);
            run.invoke(engine);
            assertEquals(1, finished.get());
        } finally {
            engine.stop();
            ((Selector) selectorField.get(engine)).close();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    public void oldConnectionCannotRemoveReplacement() throws Exception {
        VpnEngine engine = newEngine(new PacketTun());
        Field selectorField = VpnEngine.class.getDeclaredField("selector");
        selectorField.setAccessible(true);
        try {
            FlowKey key = new FlowKey(1, 1000, 2, 443);
            TcpConnection old = new TcpConnection(engine, key);
            TcpConnection replacement = new TcpConnection(engine, key);
            Field tcpField = VpnEngine.class.getDeclaredField("tcp");
            tcpField.setAccessible(true);
            Map<FlowKey, TcpConnection> tcp = (Map<FlowKey, TcpConnection>) tcpField.get(engine);
            tcp.put(key, replacement);
            old.close();
            assertSame(replacement, tcp.get(key));
            replacement.close();
            assertFalse(tcp.containsKey(key));
        } finally {
            engine.stop();
            ((Selector) selectorField.get(engine)).close();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    public void closingIpv6ConnectionForgetsTranslation() throws Exception {
        VpnEngine engine = newEngine(new PacketTun());
        Field selectorField = VpnEngine.class.getDeclaredField("selector");
        selectorField.setAccessible(true);
        try {
            Field ipv6Field = VpnEngine.class.getDeclaredField("ipv6");
            ipv6Field.setAccessible(true);
            Ipv6 ipv6 = (Ipv6) ipv6Field.get(engine);
            byte[] p = ipv6Syn("fd6c:7670:6e::1", "2001:67c:4e8:f002::a");
            assertEquals(40, ipv6.toIpv4(p, p.length));
            FlowKey key = new FlowKey(Packets.readInt(p, 12), Packets.readShort(p, 20),
                    Packets.readInt(p, 16), Packets.readShort(p, 22));
            TcpConnection connection = new TcpConnection(engine, key);
            Field tcpField = VpnEngine.class.getDeclaredField("tcp");
            tcpField.setAccessible(true);
            Map<FlowKey, TcpConnection> tcp = (Map<FlowKey, TcpConnection>) tcpField.get(engine);
            tcp.put(key, connection);
            connection.close();
            byte[] reply = Packets.tcp(key.serverIp, key.serverPort, key.clientIp, key.clientPort,
                    7, 8, Packets.ACK, 100, new byte[0], new byte[0], 0, 0);
            assertSame("запись переведённого потока осталась после закрытия", reply,
                    ipv6.fromIpv4(reply));
        } finally {
            engine.stop();
            ((Selector) selectorField.get(engine)).close();
        }
    }

    @Test
    public void refusedIpv6FlowForgetsTranslation() throws Exception {
        VpnEngine engine = newEngine(new PacketTun());
        Field selectorField = VpnEngine.class.getDeclaredField("selector");
        selectorField.setAccessible(true);
        try {
            Field ipv6Field = VpnEngine.class.getDeclaredField("ipv6");
            ipv6Field.setAccessible(true);
            Ipv6 ipv6 = (Ipv6) ipv6Field.get(engine);
            byte[] p = ipv6Syn("fd6c:7670:6e::1", "2606:4700::6810:1");
            Method handlePacket = VpnEngine.class.getDeclaredMethod("handlePacket",
                    byte[].class, int.class, long.class);
            handlePacket.setAccessible(true);
            handlePacket.invoke(engine, p, p.length, 1L);
            byte[] reply = Packets.tcp(Packets.readInt(p, 16), 443, Packets.readInt(p, 12),
                    40000, 0, 1, Packets.RST, 0, new byte[0], new byte[0], 0, 0);
            assertSame("отмеченный поток остался после отказа", reply, ipv6.fromIpv4(reply));
        } finally {
            engine.stop();
            ((Selector) selectorField.get(engine)).close();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    public void oldUdpSessionCannotRemoveReplacement() throws Exception {
        VpnEngine engine = newEngine(new PacketTun());
        Field selectorField = VpnEngine.class.getDeclaredField("selector");
        selectorField.setAccessible(true);
        UdpSession old = null;
        UdpSession replacement = null;
        try {
            FlowKey key = new FlowKey(1, 1000, 0, 0);
            old = new UdpSession(engine, 1, 1000);
            replacement = new UdpSession(engine, 1, 1000);
            Field udpField = VpnEngine.class.getDeclaredField("udp");
            udpField.setAccessible(true);
            Map<FlowKey, UdpSession> udp = (Map<FlowKey, UdpSession>) udpField.get(engine);
            udp.put(key, replacement);
            engine.closeUdp(old);
            assertSame(replacement, udp.get(key));
            engine.closeUdp(replacement);
            assertFalse(udp.containsKey(key));
        } finally {
            if (old != null) old.close();
            if (replacement != null) replacement.close();
            engine.stop();
            ((Selector) selectorField.get(engine)).close();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    public void requeuedDnsReplyUsesNewGeneration() throws Exception {
        java.util.concurrent.CountDownLatch firstStarted =
                new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch releaseFirst =
                new java.util.concurrent.CountDownLatch(1);
        AtomicInteger calls = new AtomicInteger();
        DnsResolver resolver = q -> {
            if (calls.incrementAndGet() == 1) {
                firstStarted.countDown();
                try {
                    releaseFirst.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException(e);
                }
                throw new IOException("прежняя сеть больше не отвечает");
            }
            return DnsMessage.answer(q, java.util.Collections.singletonList(
                    Packets.intToBytes(EngineConfig.ipToInt("192.0.2.2"))), 60);
        };
        PacketTun tun = new PacketTun();
        VpnEngine engine = newEngine(tun, resolver);
        Field running = VpnEngine.class.getDeclaredField("running");
        running.setAccessible(true);
        running.setBoolean(engine, true);
        Field tasksField = VpnEngine.class.getDeclaredField("tasks");
        tasksField.setAccessible(true);
        Queue<Runnable> tasks = (Queue<Runnable>) tasksField.get(engine);
        Runnable task;
        while ((task = tasks.poll()) != null) task.run();
        Field selectorField = VpnEngine.class.getDeclaredField("selector");
        selectorField.setAccessible(true);
        try {
            byte[] query = DnsMessage.query("example.com");
            int src = EngineConfig.ipToInt("192.0.2.1");
            int dst = EngineConfig.ipToInt("8.8.8.8");
            byte[] packet = Packets.udp(src, 12345, dst, 53, query, query.length);
            Method handleUdp = VpnEngine.class.getDeclaredMethod("handleUdp", byte[].class,
                    int.class, int.class, int.class, int.class, long.class);
            handleUdp.setAccessible(true);
            handleUdp.invoke(engine, packet, Packets.IP_HEADER, packet.length, src, dst, 0L);
            assertTrue(firstStarted.await(5, java.util.concurrent.TimeUnit.SECONDS));

            Field dnsField = VpnEngine.class.getDeclaredField("dns");
            dnsField.setAccessible(true);
            ((DnsService) dnsField.get(engine)).clearCache();
            long deadline = System.nanoTime() + 5_000_000_000L;
            while (tasks.isEmpty() && System.nanoTime() < deadline) Thread.sleep(10);
            assertFalse("новый ответ не попал в очередь", tasks.isEmpty());
            releaseFirst.countDown();
            while ((task = tasks.poll()) != null) task.run();
            assertEquals("новый ответ не записан или записан лишний", 1, tun.writes.get());
            assertEquals(2, calls.get());
        } finally {
            releaseFirst.countDown();
            engine.stop();
            ((Selector) selectorField.get(engine)).close();
        }
    }
}
