package io.github.er1ika.localvpn.engine;

/** Разбор и сборка IPv4-пакетов. Чистые функции без состояния. */
final class Packets {
    static final int PROTO_ICMP = 1;
    static final int PROTO_TCP = 6;
    static final int PROTO_UDP = 17;

    static final int FIN = 0x01;
    static final int SYN = 0x02;
    static final int RST = 0x04;
    static final int PSH = 0x08;
    static final int ACK = 0x10;

    static final int IP_HEADER = 20;
    static final int TCP_HEADER = 20;
    static final int UDP_HEADER = 8;

    private Packets() {}

    static int readShort(byte[] b, int off) {
        return (b[off] & 0xff) << 8 | (b[off + 1] & 0xff);
    }

    static int readInt(byte[] b, int off) {
        return readShort(b, off) << 16 | readShort(b, off + 2);
    }

    static void writeShort(byte[] b, int off, int value) {
        b[off] = (byte) (value >>> 8);
        b[off + 1] = (byte) value;
    }

    static void writeInt(byte[] b, int off, int value) {
        writeShort(b, off, value >>> 16);
        writeShort(b, off + 2, value);
    }

    static byte[] intToBytes(int value) {
        byte[] b = new byte[4];
        writeInt(b, 0, value);
        return b;
    }

    private static long sum(byte[] b, int off, int len, long acc) {
        int end = off + len;
        for (; off + 1 < end; off += 2) acc += readShort(b, off);
        if (off < end) acc += (b[off] & 0xff) << 8;
        return acc;
    }

    private static int fold(long acc) {
        while (acc >>> 16 != 0) acc = (acc & 0xffff) + (acc >>> 16);
        return (int) ~acc & 0xffff;
    }

    static int checksum(byte[] b, int off, int len) {
        return fold(sum(b, off, len, 0));
    }

    /** Контрольная сумма TCP/UDP вместе с псевдозаголовком IPv4 (заголовок IP — 20 байт). */
    static int transportChecksum(byte[] packet, int length) {
        int segment = length - IP_HEADER;
        long acc = sum(packet, 12, 8, 0) + (packet[9] & 0xff) + segment;
        return fold(sum(packet, IP_HEADER, segment, acc));
    }

    /** То же для TCP и ICMPv6 в пакете IPv6: адреса занимают {@code addresses} байтов перед сегментом. */
    static int transportChecksum(byte[] packet, int header, int addresses) {
        int segment = packet.length - header;
        long acc = sum(packet, header - addresses, addresses, 0) + (packet[6] & 0xff) + segment;
        return fold(sum(packet, header, segment, acc));
    }

    private static void ipHeader(byte[] p, int protocol, int src, int dst) {
        p[0] = 0x45;
        writeShort(p, 2, p.length);
        writeShort(p, 6, 0x4000); // Don't Fragment
        p[8] = 64;
        p[9] = (byte) protocol;
        writeInt(p, 12, src);
        writeInt(p, 16, dst);
        writeShort(p, 10, checksum(p, 0, IP_HEADER));
    }

    static byte[] tcp(int src, int srcPort, int dst, int dstPort, int seq, int ack, int flags,
            int window, byte[] options, byte[] data, int off, int len) {
        int header = TCP_HEADER + options.length;
        byte[] p = new byte[IP_HEADER + header + len];
        ipHeader(p, PROTO_TCP, src, dst);
        int t = IP_HEADER;
        writeShort(p, t, srcPort);
        writeShort(p, t + 2, dstPort);
        writeInt(p, t + 4, seq);
        p[t + 12] = (byte) (header / 4 << 4);
        p[t + 13] = (byte) flags;
        System.arraycopy(options, 0, p, t + TCP_HEADER, options.length);
        if (len > 0) System.arraycopy(data, off, p, t + header, len);
        updateTcp(p, ack, window);
        return p;
    }

    /** Обновляет подтверждение и окно — нужно и при первой отправке, и при повторной. */
    static void updateTcp(byte[] p, int ack, int window) {
        int t = IP_HEADER;
        writeInt(p, t + 8, ack);
        writeShort(p, t + 14, window);
        writeShort(p, t + 16, 0);
        writeShort(p, t + 16, transportChecksum(p, p.length));
    }

    static byte[] udp(int src, int srcPort, int dst, int dstPort, byte[] data, int len) {
        byte[] p = new byte[IP_HEADER + UDP_HEADER + len];
        ipHeader(p, PROTO_UDP, src, dst);
        int u = IP_HEADER;
        writeShort(p, u, srcPort);
        writeShort(p, u + 2, dstPort);
        writeShort(p, u + 4, UDP_HEADER + len);
        System.arraycopy(data, 0, p, u + UDP_HEADER, len);
        int sum = transportChecksum(p, p.length);
        writeShort(p, u + 6, sum == 0 ? 0xffff : sum); // 0 в UDP означает «суммы нет»
        return p;
    }

    /** ICMP «порт недоступен» в ответ на пакет original. */
    static byte[] portUnreachable(byte[] original, int ipHeaderLength) {
        int quoted = ipHeaderLength + 8;
        byte[] p = new byte[IP_HEADER + 8 + quoted];
        ipHeader(p, PROTO_ICMP, readInt(original, 16), readInt(original, 12));
        p[IP_HEADER] = 3;
        p[IP_HEADER + 1] = 3;
        System.arraycopy(original, 0, p, IP_HEADER + 8, quoted);
        writeShort(p, IP_HEADER + 2, checksum(p, IP_HEADER, 8 + quoted));
        return p;
    }
}
