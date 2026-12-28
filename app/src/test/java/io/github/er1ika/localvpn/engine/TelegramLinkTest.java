package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertSame;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import org.junit.Test;

public class TelegramLinkTest {
    @Test
    public void directEmptyReadReturnsSharedNothing() throws Exception {
        ServerSocketChannel server = ServerSocketChannel.open();
        SocketChannel client = null;
        SocketChannel accepted = null;
        Selector selector = Selector.open();
        try {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            client = SocketChannel.open(server.getLocalAddress());
            accepted = server.accept();
            accepted.configureBlocking(false);
            TelegramLink.Direct direct = new TelegramLink.Direct(accepted, selector);
            assertSame(TelegramLink.NOTHING, direct.receive());
            direct.close();
        } finally {
            VpnEngine.closeQuietly(client);
            VpnEngine.closeQuietly(accepted);
            VpnEngine.closeQuietly(server);
            VpnEngine.closeQuietly(selector);
        }
    }

    @Test
    public void emptyReadBeforeHeaderIsIgnored() throws Exception {
        Selector selector = Selector.open();
        SocketChannel channel = SocketChannel.open();
        channel.configureBlocking(false);
        try {
            Wire wire = new Wire(channel, selector) {
                @Override
                void request(byte[] request, String host, long timeout) {}

                @Override
                void offer(ByteBuffer data) {}

                @Override
                boolean flush() {
                    return true;
                }

                @Override
                int read(long timeout) {
                    plain = ByteBuffer.allocate(0);
                    return 0;
                }

                @Override
                boolean incomplete() {
                    return false;
                }

                @Override
                public void close() {}
            };
            TelegramLink.Web web = new TelegramLink.Web(wire, selector, 0);
            web.queue(new byte[1], 0, 0);
            assertSame(TelegramLink.NOTHING, web.receive());
        } finally {
            VpnEngine.closeQuietly(channel);
            VpnEngine.closeQuietly(selector);
        }
    }
}
