package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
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
        return new VpnEngine(tun, new EngineConfig(null, true, false), q -> {
            throw new IOException("DNS не используется в этом тесте");
        }, null, new StrategyStore() {
            @Override
            public Map<String, Desync> load() {
                return new HashMap<>();
            }

            @Override
            public void save(String site, Desync desync) {}
        }, cause -> {});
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
}
