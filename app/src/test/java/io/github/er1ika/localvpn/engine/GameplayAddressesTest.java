package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Collections;
import org.junit.Test;

public class GameplayAddressesTest {
    private static byte[] answer(String host, String ip) {
        return DnsMessage.answer(DnsMessage.query(host), Collections.singletonList(
                Packets.intToBytes(EngineConfig.ipToInt(ip))), 60);
    }

    @Test
    public void onlySupercellAddressesAreAllowed() {
        GameplayAddresses book = new GameplayAddresses();
        int game = EngineConfig.ipToInt("192.0.2.60");
        int other = EngineConfig.ipToInt("192.0.2.61");
        book.record("game.clashroyaleapp.com", answer("game.clashroyaleapp.com", "192.0.2.60"));
        book.record("www.chess.com", answer("www.chess.com", "192.0.2.61"));
        book.record(null, answer("game.clashroyaleapp.com", "192.0.2.62"));
        assertTrue(book.allows(game));
        assertFalse(book.allows(other));
        assertFalse(book.allows(EngineConfig.ipToInt("192.0.2.62")));
    }

    @Test
    public void quicExceptionDoesNotDisableOtherUdp() {
        GameplayAddresses book = new GameplayAddresses();
        int game = EngineConfig.ipToInt("192.0.2.64");
        int other = EngineConfig.ipToInt("192.0.2.65");
        book.record("game.clashroyaleapp.com", answer("game.clashroyaleapp.com", "192.0.2.64"));
        assertTrue(book.allowsUdp(game, 443, true));
        assertFalse(book.allowsUdp(other, 443, true));
        assertTrue(book.allowsUdp(other, 443, false));
        assertTrue(book.allowsUdp(other, 5000, true));
    }

    @Test
    public void closedAndChangedNetworkAddressesAreForgotten() {
        GameplayAddresses book = new GameplayAddresses();
        int game = EngineConfig.ipToInt("192.0.2.63");
        book.record("game.brawlstarsgame.com", answer("game.brawlstarsgame.com", "192.0.2.63"));
        assertTrue(book.allows(game));
        book.avoid(game);
        assertFalse(book.allows(game));
        book.record("game.brawlstarsgame.com", answer("game.brawlstarsgame.com", "192.0.2.63"));
        book.clear();
        assertFalse(book.allows(game));
    }
}
