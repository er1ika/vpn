package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SocketChannel;
import java.util.Set;
import org.junit.Test;

public class HopMeterTest {
    private static final class Control implements SocketControl {
        @Override
        public void setTtl(SocketChannel channel, int ttl) {}

        @Override
        public void setUdpTtl(DatagramChannel channel, int ttl) {}

        @Override
        public void sendUrgent(SocketChannel channel, byte[] data) {}

        @Override
        public void detectLoss(SocketChannel channel, int idleSeconds, int timeoutMs) {}

        @Override
        public File temporaryDirectory() {
            return null;
        }
    }

    private static void awaitMeasurement(HopMeter meter) throws Exception {
        Field field = HopMeter.class.getDeclaredField("measuring");
        field.setAccessible(true);
        Set<?> measuring = (Set<?>) field.get(meter);
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (!measuring.isEmpty() && System.nanoTime() < deadline) Thread.sleep(10);
        assertTrue("измерение не завершилось", measuring.isEmpty());
    }

    @Test
    public void closedPortIsNotRememberedAsTtl() throws Exception {
        int port;
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        HopMeter meter = new HopMeter(new Control());
        int ip = EngineConfig.ipToInt("127.0.0.1");
        meter.measure(ip, port, 0);
        awaitMeasurement(meter);
        assertEquals(0, meter.fakeTtl(ip));
    }

    @Test
    public void realResponseIsRemembered() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            HopMeter meter = new HopMeter(new Control());
            int ip = EngineConfig.ipToInt("127.0.0.1");
            meter.measure(ip, server.getLocalPort(), 0);
            awaitMeasurement(meter);
            assertEquals(2, meter.fakeTtl(ip));
        }
    }
}
