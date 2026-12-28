package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;

/** Обычный DNS без шифрования — через серверы, которые выдала текущая сеть. */
public final class PlainDnsResolver implements DnsResolver {
    public interface Servers {
        List<InetAddress> current();
    }

    private static final int TIMEOUT_MS = 3000;

    private final Servers servers;
    private final int port;
    private final SecureRandom random = new SecureRandom();

    public PlainDnsResolver(Servers servers) {
        this(servers, 53);
    }

    PlainDnsResolver(Servers servers, int port) {
        this.servers = servers;
        this.port = port;
    }

    @Override
    public byte[] resolve(byte[] query) throws IOException {
        IOException last = new IOException("в сети нет DNS-серверов");
        for (InetAddress server : servers.current()) {
            try {
                return ask(server, query);
            } catch (IOException e) {
                last = e;
            }
        }
        throw last;
    }

    private byte[] ask(InetAddress server, byte[] query) throws IOException {
        byte[] request = query.clone();
        int id = random.nextInt(0x10000);
        Packets.writeShort(request, 0, id);
        // Случайный порт, случайный номер и connect() — защита от подделки ответа.
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.connect(server, port);
            socket.send(new DatagramPacket(request, request.length));
            byte[] buffer = new byte[65535];
            // Общий срок на весь ответ: чужой пакет не должен продлевать ожидание снова и снова.
            long deadline = System.nanoTime()
                    + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS);
            while (true) {
                long left = deadline - System.nanoTime();
                if (left <= 0) throw new SocketTimeoutException("DNS не ответил вовремя");
                socket.setSoTimeout((int) Math.min(TIMEOUT_MS,
                        java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(left) + 1));
                DatagramPacket p = new DatagramPacket(buffer, buffer.length);
                socket.receive(p);
                if (p.getLength() >= 12 && Packets.readShort(buffer, 0) == id) {
                    return Arrays.copyOf(buffer, p.getLength());
                }
            }
        }
    }
}
