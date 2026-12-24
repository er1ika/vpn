package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;

/**
 * Один внешний сокет на каждый UDP-порт приложения. Ответы принимаются с любого адреса, как в
 * «full cone» NAT: это нужно звонкам и играм.
 */
final class UdpSession implements VpnEngine.Selectable {
    static final long IDLE_TIMEOUT_MS = 60_000;
    private static final int PACKETS_PER_EVENT = 64;

    private final VpnEngine engine;
    private final int clientIp;
    private final int clientPort;
    private final DatagramChannel channel;
    long lastActive;

    UdpSession(VpnEngine engine, int clientIp, int clientPort) throws IOException {
        this.engine = engine;
        this.clientIp = clientIp;
        this.clientPort = clientPort;
        channel = DatagramChannel.open();
        try {
            channel.configureBlocking(false);
            channel.bind(null);
            engine.register(channel, SelectionKey.OP_READ, this);
        } catch (IOException e) {
            channel.close();
            throw e;
        }
    }

    void send(byte[] data, int off, int len, int serverIp, int serverPort, long now) {
        lastActive = now;
        try {
            channel.send(ByteBuffer.wrap(data, off, len), new InetSocketAddress(
                    InetAddress.getByAddress(Packets.intToBytes(serverIp)), serverPort));
            engine.countUp(len);
        } catch (IOException e) {
            // UDP не гарантирует доставку: приложение само решит, повторять ли отправку.
        }
    }

    @Override
    public void onSelected(int readyOps, long now) {
        byte[] buffer = engine.scratch;
        try {
            for (int i = 0; i < PACKETS_PER_EVENT; i++) {
                ByteBuffer target = ByteBuffer.wrap(buffer, 0, 65507);
                InetSocketAddress from = (InetSocketAddress) channel.receive(target);
                if (from == null) return;
                byte[] ip = from.getAddress().getAddress();
                if (ip.length != 4) continue;
                lastActive = now;
                engine.countDown(target.position());
                engine.writeTun(Packets.udp(Packets.readInt(ip, 0), from.getPort(),
                        clientIp, clientPort, buffer, target.position()));
            }
        } catch (IOException e) {
            engine.closeUdp(this);
        }
    }

    @Override
    public void abort() {
        engine.closeUdp(this);
    }

    int clientIp() {
        return clientIp;
    }

    int clientPort() {
        return clientPort;
    }

    void close() {
        VpnEngine.closeQuietly(channel);
    }
}
