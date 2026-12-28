package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import org.junit.Test;

public class TlsClientTest {
    @Test
    public void badNameIsIoExceptionAndIpLiteralNeedsNoSni() throws Exception {
        ServerSocketChannel server = ServerSocketChannel.open();
        SocketChannel channel = null;
        SocketChannel peer = null;
        Selector selector = Selector.open();
        try {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            channel = SocketChannel.open(server.getLocalAddress());
            peer = server.accept();
            channel.configureBlocking(false);
            final SocketChannel clientChannel = channel;
            final Selector clientSelector = selector;
            assertThrows(IOException.class,
                    () -> new TlsClient(clientChannel, clientSelector, "exam ple.com"));
            try (TlsClient client = new TlsClient(channel, selector, "127.0.0.1")) {
                assertNotNull(client);
            }
        } finally {
            VpnEngine.closeQuietly(channel);
            VpnEngine.closeQuietly(peer);
            VpnEngine.closeQuietly(server);
            VpnEngine.closeQuietly(selector);
        }
    }

    @Test
    public void readHandlesBackpressureAndTimeout() throws Exception {
        ServerSocketChannel server = ServerSocketChannel.open();
        SocketChannel channel = null;
        SocketChannel peer = null;
        Selector selector = Selector.open();
        try {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            channel = SocketChannel.open(server.getLocalAddress());
            peer = server.accept();
            channel.configureBlocking(false);
            channel.socket().setSendBufferSize(1024);
            peer.socket().setReceiveBufferSize(1024);
            ByteBuffer filler = ByteBuffer.allocate(1024);
            long filled = 0;
            while (true) {
                int n = channel.write(filler);
                if (n == 0) break;
                filled += n;
                filler.clear();
            }
            ByteBuffer lastByte = ByteBuffer.allocate(1);
            while (channel.write(lastByte) > 0) lastByte.clear();
            assertTrue(filled > 0);
            assertEquals(0, channel.write(lastByte));
            TlsClient client = new TlsClient(channel, selector, "localhost");
            java.lang.reflect.Field field = TlsClient.class.getDeclaredField("outgoing");
            field.setAccessible(true);
            ByteBuffer outgoing = (ByteBuffer) field.get(client);
            outgoing.put(new byte[outgoing.capacity()]); // гарантированно остаётся непереданная часть
            assertEquals(0, client.read(0)); // сокет полон: не закрытие и не внутреннее NOTHING
            assertTrue(outgoing.position() > 0);
            assertThrows(IOException.class, () -> client.read(50)); // deadline не бесконечен
            assertTrue(outgoing.position() > 0); // timeout не стирает непереданные байты
            client.close();
        } finally {
            VpnEngine.closeQuietly(channel);
            VpnEngine.closeQuietly(peer);
            VpnEngine.closeQuietly(server);
            VpnEngine.closeQuietly(selector);
        }
    }

    @Test
    public void failedWriteKeepsOutgoingBytes() throws Exception {
        ServerSocketChannel server = ServerSocketChannel.open();
        SocketChannel channel = null;
        SocketChannel peer = null;
        Selector selector = Selector.open();
        try {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            channel = SocketChannel.open(server.getLocalAddress());
            peer = server.accept();
            channel.configureBlocking(false);
            TlsClient client = new TlsClient(channel, selector, "localhost");
            java.lang.reflect.Field field = TlsClient.class.getDeclaredField("outgoing");
            field.setAccessible(true);
            ByteBuffer outgoing = (ByteBuffer) field.get(client);
            outgoing.put(new byte[] {1, 2, 3, 4});
            channel.close();
            try {
                client.flush();
                fail("запись в закрытый сокет должна ошибиться");
            } catch (IOException expected) {
                // Проверяем состояние буфера после ошибки.
            }
            assertEquals(4, outgoing.position());
            assertEquals(outgoing.capacity(), outgoing.limit());
            client.close();
        } finally {
            VpnEngine.closeQuietly(channel);
            VpnEngine.closeQuietly(peer);
            VpnEngine.closeQuietly(server);
            VpnEngine.closeQuietly(selector);
        }
    }
}
