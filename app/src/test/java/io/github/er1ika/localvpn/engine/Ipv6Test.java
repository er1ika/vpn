package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

import java.net.InetAddress;
import java.util.Arrays;
import org.junit.Test;

public class Ipv6Test {
    private static byte[] address(String text) throws Exception {
        return InetAddress.getByName(text).getAddress();
    }

    @Test
    public void knowsTelegramDatacenters() throws Exception {
        assertEquals(1, Ipv6.datacenter(address("2001:b28:f23d:f001::a"), 0));
        assertEquals(2, Ipv6.datacenter(address("2001:67c:4e8:f002::a"), 0));
        assertEquals(-2, Ipv6.datacenter(address("2001:67c:4e8:f002::d"), 0));
        assertEquals(-4, Ipv6.datacenter(address("2001:67c:4e8:f004::b"), 0));
        assertEquals(-4, Ipv6.datacenter(address("2001:67c:4e8:f004::d"), 0));
        assertEquals(5, Ipv6.datacenter(address("2001:b28:f23f:f005::a"), 0));
        assertEquals(203, Ipv6.datacenter(address("2a0a:f280:203:a:5000::100"), 0));
        assertEquals(2, Ipv6.datacenter(address("64:ff9b::149.154.167.50"), 0));
        assertEquals(0, Ipv6.datacenter(address("2606:4700::6810:1"), 0));
        assertEquals(0, Ipv6.datacenter(address("2001:67c:4e8:f009::a"), 0));
    }

    @Test
    public void translatesThereAndBack() throws Exception {
        byte[] client = address("fd6c:7670:6e::1");
        byte[] server = address("2001:67c:4e8:f002::a");
        byte[] p = new byte[9000];
        p[0] = 0x60;
        Packets.writeShort(p, 4, 24);
        p[6] = Packets.PROTO_TCP;
        System.arraycopy(client, 0, p, 8, 16);
        System.arraycopy(server, 0, p, 24, 16);
        Packets.writeShort(p, 40, 40000);
        Packets.writeShort(p, 42, 443);
        p[52] = 0x60;
        p[53] = Packets.SYN;
        Ipv6 ipv6 = new Ipv6();
        assertEquals(44, ipv6.toIpv4(p, 64));
        assertEquals(EngineConfig.ipToInt("149.154.167.51"), Packets.readInt(p, 16));
        assertEquals(443, Packets.readShort(p, 22));

        byte[] reply = Packets.tcp(Packets.readInt(p, 16), 443, Packets.readInt(p, 12), 40000,
                7, 8, Packets.ACK, 100, new byte[0], new byte[] {1, 2, 3}, 0, 3);
        // Чужой пакет без SYN с прежнего адреса телефона не должен сбить адрес других соединений.
        byte[] oldClient = address("2a00:1fa0:1::2");
        byte[] oldServer = address("2606:4700::6810:1");
        byte[] stale = new byte[64];
        stale[0] = 0x60;
        Packets.writeShort(stale, 4, 24);
        stale[6] = Packets.PROTO_TCP;
        System.arraycopy(oldClient, 0, stale, 8, 16);
        System.arraycopy(oldServer, 0, stale, 24, 16);
        Packets.writeShort(stale, 40, 40001);
        Packets.writeShort(stale, 42, 443);
        stale[52] = 0x60;
        stale[53] = Packets.ACK;
        assertEquals(44, ipv6.toIpv4(stale, 64));
        byte[] staleRst = ipv6.fromIpv4(Packets.tcp(Packets.readInt(stale, 16), 443,
                Packets.readInt(stale, 12), 40001, 0, 1, Packets.RST, 0, new byte[0],
                new byte[0], 0, 0));
        assertArrayEquals(oldServer, Arrays.copyOfRange(staleRst, 8, 24));
        assertArrayEquals(oldClient, Arrays.copyOfRange(staleRst, 24, 40));

        byte[] back = ipv6.fromIpv4(reply);
        assertEquals(63, back.length);
        assertArrayEquals(server, Arrays.copyOfRange(back, 8, 24));
        assertArrayEquals(client, Arrays.copyOfRange(back, 24, 40));
        assertEquals(0, Packets.transportChecksum(back, 40, 32)); // с верной суммой получается ноль
        byte[] other = Packets.tcp(1, 2, 3, 4, 5, 6, Packets.ACK, 7, new byte[0], new byte[0], 0, 0);
        assertSame(other, ipv6.fromIpv4(other));
    }

    private static byte[] ipv6Packet(byte[] client, byte[] server, int protocol,
            int sourcePort, int destinationPort, byte flags) {
        int header = protocol == Packets.PROTO_TCP ? Packets.TCP_HEADER : Packets.UDP_HEADER;
        byte[] p = new byte[Ipv6.HEADER + header];
        p[0] = 0x60;
        Packets.writeShort(p, 4, header);
        p[6] = (byte) protocol;
        System.arraycopy(client, 0, p, 8, 16);
        System.arraycopy(server, 0, p, 24, 16);
        Packets.writeShort(p, 40, sourcePort);
        Packets.writeShort(p, 42, destinationPort);
        if (protocol == Packets.PROTO_TCP) {
            p[52] = 0x50;
            p[53] = flags;
        } else {
            Packets.writeShort(p, 44, header);
        }
        return p;
    }

    @Test
    public void sameSourcePortDoesNotMixDnsAndTcp() throws Exception {
        byte[] client = address("fd6c:7670:6e::1");
        byte[] tcpServer = address("2001:67c:4e8:f002::a");
        byte[] dnsServer = address("2001:4860:4860::8888");
        byte[] tcp = ipv6Packet(client, tcpServer, Packets.PROTO_TCP, 50000, 443,
                (byte) Packets.SYN);
        byte[] dns = ipv6Packet(client, dnsServer, Packets.PROTO_UDP, 50000, 53, (byte) 0);
        Ipv6 ipv6 = new Ipv6();
        assertEquals(40, ipv6.toIpv4(tcp, tcp.length));
        assertEquals(28, ipv6.toIpv4(dns, dns.length));

        byte[] tcpReply = Packets.tcp(Packets.readInt(tcp, 16), 443, Packets.readInt(tcp, 12),
                50000, 7, 8, Packets.ACK, 100, new byte[0], new byte[0], 0, 0);
        byte[] back = ipv6.fromIpv4(tcpReply);
        assertArrayEquals(tcpServer, Arrays.copyOfRange(back, 8, 24));
        assertArrayEquals(client, Arrays.copyOfRange(back, 24, 40));

        byte[] dnsReply = Packets.udp(Packets.readInt(dns, 16), 53, Packets.readInt(dns, 12),
                50000, new byte[0], 0);
        byte[] dnsBack = ipv6.fromIpv4(dnsReply);
        assertArrayEquals(dnsServer, Arrays.copyOfRange(dnsBack, 8, 24));
        assertArrayEquals(client, Arrays.copyOfRange(dnsBack, 24, 40));
    }

    @Test
    public void oldestAddressPairIsEvicted() throws Exception {
        byte[] client = address("fd6c:7670:6e::1");
        byte[] dnsServer = address("2001:4860:4860::8888");
        Ipv6 ipv6 = new Ipv6();
        byte[] first = ipv6Packet(client, dnsServer, Packets.PROTO_UDP, 30000, 53, (byte) 0);
        assertEquals(28, ipv6.toIpv4(first, first.length));
        for (int port = 30001; port < 30001 + Ipv6.MAX_ADDRESSES + 100; port++) {
            byte[] p = ipv6Packet(client, dnsServer, Packets.PROTO_UDP, port, 53, (byte) 0);
            assertEquals(28, ipv6.toIpv4(p, p.length));
        }
        byte[] reply = Packets.udp(Packets.readInt(first, 16), 53, Packets.readInt(first, 12),
                30000, new byte[0], 0);
        assertSame(reply, ipv6.fromIpv4(reply)); // самой старой пары уже нет
    }

    @Test
    public void malformedTransportIsIgnored() throws Exception {
        byte[] client = address("fd6c:7670:6e::1");
        byte[] server = address("2001:67c:4e8:f002::a");
        Ipv6 ipv6 = new Ipv6();
        byte[] shortTcp = ipv6Packet(client, server, Packets.PROTO_TCP, 50000, 443,
                (byte) Packets.SYN);
        Packets.writeShort(shortTcp, 4, 0);
        assertEquals(0, ipv6.toIpv4(shortTcp, shortTcp.length));
        byte[] badOffset = ipv6Packet(client, server, Packets.PROTO_TCP, 50001, 443,
                (byte) Packets.SYN);
        badOffset[52] = 0;
        assertEquals(0, ipv6.toIpv4(badOffset, badOffset.length));
        byte[] shortDns = ipv6Packet(client, server, Packets.PROTO_UDP, 50002, 53, (byte) 0);
        Packets.writeShort(shortDns, 4, 0);
        assertEquals(0, ipv6.toIpv4(shortDns, shortDns.length));
    }

    @Test
    public void ignoresShortAndForeignPackets() throws Exception {
        byte[] p = new byte[100];
        p[0] = 0x60;
        p[6] = Packets.PROTO_UDP;
        assertEquals(0, new Ipv6().toIpv4(p, 100));
        byte[] reject = Ipv6.unreachable(p, 100);
        assertEquals(58, reject[6]);
        assertEquals(1, reject[40]);
        assertEquals(4, reject[41]);
        assertEquals(0, Packets.transportChecksum(reject, 40, 32));
        byte[] dns = new byte[60];
        dns[0] = 0x60;
        Packets.writeShort(dns, 4, 20);
        dns[6] = Packets.PROTO_UDP;
        System.arraycopy(address("fd6c:7670:6e::1"), 0, dns, 8, 16);
        System.arraycopy(address("2001:4860:4860::8888"), 0, dns, 24, 16);
        Packets.writeShort(dns, 40, 50000);
        Packets.writeShort(dns, 42, 53);
        Packets.writeShort(dns, 44, 20);
        assertEquals(null, Ipv6.unreachable(dns, 60));
        Ipv6 ipv6 = new Ipv6();
        assertEquals(40, ipv6.toIpv4(dns, 60));
        byte[] dnsReply = ipv6.fromIpv4(Packets.udp(Packets.readInt(dns, 16), 53,
                Packets.readInt(dns, 12), 50000, new byte[] {1, 2, 3, 4}, 4));
        assertEquals(Packets.PROTO_UDP, dnsReply[6]);
        assertEquals(0, Packets.transportChecksum(dnsReply, 40, 32));
        p[6] = Packets.PROTO_TCP;
        assertEquals(0, new Ipv6().toIpv4(p, 45));
        Packets.writeShort(p, 4, 90);
        assertEquals(0, new Ipv6().toIpv4(p, 100));
    }
}
