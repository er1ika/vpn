package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class AddressFinderTest {
    @Test
    public void coversOnlyInterchangeableServers() {
        assertTrue(AddressFinder.covers("instagram.com"));
        assertTrue(AddressFinder.covers("scontent-arn2-1.cdninstagram.com"));
        assertFalse(AddressFinder.covers("notinstagram.com"));
        assertTrue(AddressFinder.covers("i.ytimg.com"));
        assertFalse(AddressFinder.covers("rr1---sn-abc.googlevideo.com"));
        assertFalse(AddressFinder.covers("maps.googleapis.com"));
    }

    @Test
    public void hostsOfOneClusterShareReplacement() {
        String source = AddressFinder.sourceFor("scontent-arn2-1.cdninstagram.com");
        assertEquals(source, AddressFinder.sourceFor("i.instagram.com"));
        // Про остальные имена неизвестно, обслуживают ли их те же серверы.
        assertEquals("gateway.instagram.com", AddressFinder.sourceFor("gateway.instagram.com"));
        assertEquals("scontent.xx.fbcdn.net", AddressFinder.sourceFor("static.xx.fbcdn.net"));
    }

    @Test
    public void otherSitesAreUntouched() throws Exception {
        byte[] response = {1, 2, 3};
        AddressFinder finder = new AddressFinder(q -> response, q -> {
            throw new AssertionError("лишний запрос");
        });
        assertArrayEquals(response, finder.resolve(DnsMessage.query("example.com")));
    }

    @Test
    public void messages() {
        byte[] query = DnsMessage.query("Example.com");
        assertEquals("example.com", DnsMessage.addressQuestion(query));
        byte[] answer = DnsMessage.answer(query,
                java.util.Collections.singletonList(new byte[] {1, 2, 3, 4}), 300);
        assertArrayEquals(new byte[] {1, 2, 3, 4}, DnsMessage.addresses(answer).get(0));
        assertEquals(300, Packets.readInt(answer, DnsMessage.ttlOffsets(answer)[0]));

        byte[] subnet = DnsMessage.query("example.com", new byte[] {88, (byte) 198, 0, 0});
        assertEquals("example.com", DnsMessage.addressQuestion(subnet));
        assertEquals(query.length + 22, subnet.length);
        query[query.length - 3] = 28; // AAAA
        assertNull(DnsMessage.addressQuestion(query));
    }
}
