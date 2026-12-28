package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.Collections;
import org.junit.Test;

public class PlainDnsResolverTest {
    @Test
    public void wrongAnswersDoNotExtendDeadline() throws Exception {
        try (DatagramSocket server = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            Thread responder = new Thread(() -> {
                try {
                    byte[] buffer = new byte[65535];
                    DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                    server.receive(packet);
                    byte[] wrong = new byte[packet.getLength()];
                    System.arraycopy(buffer, 0, wrong, 0, wrong.length);
                    Packets.writeShort(wrong, 0, Packets.readShort(wrong, 0) ^ 1);
                    long until = System.nanoTime()
                            + java.util.concurrent.TimeUnit.SECONDS.toNanos(6);
                    while (System.nanoTime() < until && !server.isClosed()) {
                        server.send(new DatagramPacket(wrong, wrong.length,
                                packet.getAddress(), packet.getPort()));
                        Thread.sleep(50);
                    }
                } catch (IOException | InterruptedException ignored) {
                    // Тест закончен или сервер закрыт.
                }
            });
            responder.setDaemon(true);
            responder.start();

            PlainDnsResolver resolver = new PlainDnsResolver(
                    () -> Collections.singletonList(InetAddress.getLoopbackAddress()),
                    server.getLocalPort());
            long started = System.nanoTime();
            assertThrows(IOException.class,
                    () -> resolver.resolve(DnsMessage.query("example.com")));
            long elapsedMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                    System.nanoTime() - started);
            assertTrue("ждали " + elapsedMs + " мс", elapsedMs >= 2_900 && elapsedMs < 8_000);
        }
    }
}
