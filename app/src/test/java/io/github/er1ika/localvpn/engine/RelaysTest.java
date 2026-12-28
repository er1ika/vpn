package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import org.junit.Test;

public class RelaysTest {
    @Test
    public void combinesRegionsAndIgnoresFailedOne() throws Exception {
        byte[] eu = Packets.intToBytes(EngineConfig.ipToInt("192.0.2.10"));
        byte[] us = Packets.intToBytes(EngineConfig.ipToInt("192.0.2.20"));
        Relays relays = new Relays(Arrays.<DnsResolver>asList(
                q -> {
                    throw new IOException("EU не отвечает");
                },
                q -> DnsMessage.answer(q, Collections.singletonList(eu), 60),
                q -> {
                    try {
                        Thread.sleep(50);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new IOException(e);
                    }
                    return DnsMessage.answer(q, Collections.singletonList(us), 60);
                }));
        byte[] query = DnsMessage.query("chatgpt.com");
        Set<String> expected = new HashSet<>(Arrays.asList(Arrays.toString(eu), Arrays.toString(us)));
        assertEquals(expected, addresses(relays.resolve(query)));
        // Один неудачный регион не должен переводить весь посредник в паузу.
        assertEquals(expected, addresses(relays.resolve(query)));
    }

    @Test
    public void emptyRegionDoesNotHideAddressesFromAnother() throws Exception {
        byte[] address = Packets.intToBytes(EngineConfig.ipToInt("192.0.2.30"));
        Relays relays = new Relays(Arrays.<DnsResolver>asList(
                q -> DnsMessage.answer(q, Collections.emptyList(), 60),
                q -> DnsMessage.answer(q, Collections.singletonList(address), 60)));
        assertTrue(addresses(relays.resolve(DnsMessage.query("spotify.com"))).contains(
                Arrays.toString(address)));
    }

    @Test
    public void chessIsCoveredWithoutSupercell() {
        assertTrue(Relays.covers("chess.com"));
        assertTrue(Relays.covers("assets-configurator.chess.com"));
        assertTrue(Relays.coversChess("www.chess.com"));
        assertFalse(Relays.coversChess("notchess.com"));
        assertFalse(Relays.covers("game.clashroyaleapp.com"));
    }

    @Test
    public void chessDoesNotWaitForOtherRegions() throws Exception {
        byte[] address = Packets.intToBytes(EngineConfig.ipToInt("192.0.2.40"));
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        Relays relays = new Relays(Arrays.<DnsResolver>asList(
                q -> DnsMessage.answer(q, Collections.singletonList(address), 60),
                q -> {
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new IOException(e);
                    }
                    throw new IOException("второй регион не нужен");
                }));
        try {
            byte[] response = relays.resolve(DnsMessage.query("chess.com"));
            assertEquals(Collections.singleton(Arrays.toString(address)), addresses(response));
        } finally {
            release.countDown();
        }
    }

    private static Set<String> addresses(byte[] response) {
        Set<String> result = new HashSet<>();
        for (byte[] address : DnsMessage.addresses(response)) result.add(Arrays.toString(address));
        return result;
    }
}
