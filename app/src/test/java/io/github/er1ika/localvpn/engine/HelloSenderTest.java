package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import org.junit.Test;

public class HelloSenderTest {
    private static final class FailingControl implements SocketControl {
        @Override
        public void setTtl(SocketChannel channel, int ttl) throws IOException {
            throw new IOException("TTL unavailable");
        }

        @Override
        public void sendUrgent(SocketChannel channel, byte[] data) {}

        @Override
        public void detectLoss(SocketChannel channel, int idleSeconds, int timeoutMs) {}

        @Override
        public File temporaryDirectory() {
            return null;
        }
    }

    @Test
    public void failedSetTtlDowngradesFakeToTlsRecord() throws Exception {
        byte[] hello = ClientHello.fake("www.example.com", 220);
        ClientHello parsed = ClientHello.parse(hello, hello.length);
        assertNotNull(parsed);
        Desync.Plan plan = Desync.FAKE.plan(hello, parsed);
        assertEquals(Desync.FAKE, plan.method);

        try (ServerSocketChannel server = ServerSocketChannel.open();
                SocketChannel channel = SocketChannel.open(new InetSocketAddress(
                        InetAddress.getLoopbackAddress(), port(server)))) {
            SocketChannel peer = server.accept();
            try {
                HelloSender sender = new HelloSender(channel, new FailingControl(), plan);
                try {
                    while (sender.advance()) {
                        // TTL поставить не удалось: fake не уйдёт, понижаемся сразу на первом шаге.
                    }
                    assertEquals(Desync.TLS_RECORD, sender.method);
                } finally {
                    sender.close();
                }
            } finally {
                VpnEngine.closeQuietly(peer);
            }
        }
    }

    private static int port(ServerSocketChannel server) throws IOException {
        server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
        return ((InetSocketAddress) server.getLocalAddress()).getPort();
    }
}
