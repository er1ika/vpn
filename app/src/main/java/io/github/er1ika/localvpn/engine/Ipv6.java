package io.github.er1ika.localvpn.engine;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Переводит TCP по IPv6 в IPv4 и обратно, чтобы движок знал только IPv4. DNS выдаёт приложениям лишь
 * адреса IPv4, но у Telegram есть собственный список, и в мобильных сетях с NAT64 он берёт из него
 * адреса IPv6. Датацентры за ними те же. Остальное по IPv6 сразу получает отказ, и приложение
 * переходит на IPv4.
 */
final class Ipv6 {
    static final int HEADER = 40;
    private static final int SHIFT = HEADER - Packets.IP_HEADER;
    /** Так движок видит приложения, подключающиеся по IPv6. */
    static final int CLIENT = EngineConfig.ipToInt("10.111.222.3");
    /** Соединения с этим адресом движок отклоняет. */
    private static final int REFUSED = EngineConfig.ipToInt(EngineConfig.DNS_ADDRESS);

    static final int MAX_ADDRESSES = 1024;

    /** Полный переведённый поток; value — исходные IPv6-адреса приложения и сервера. */
    private final Map<Key, byte[]> addresses = new LinkedHashMap<Key, byte[]>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Key, byte[]> eldest) {
            return size() > MAX_ADDRESSES;
        }
    };

    /** Обратный пакет содержит переведённые адреса, поэтому ключ строится по ним же. */
    private static final class Key {
        final int protocol;
        final int client;
        final int server;
        final int clientPort;
        final int serverPort;

        Key(int protocol, int client, int server, int clientPort, int serverPort) {
            this.protocol = protocol;
            this.client = client;
            this.server = server;
            this.clientPort = clientPort;
            this.serverPort = serverPort;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Key)) return false;
            Key k = (Key) o;
            return protocol == k.protocol && client == k.client && server == k.server
                    && clientPort == k.clientPort && serverPort == k.serverPort;
        }

        @Override
        public int hashCode() {
            int result = protocol;
            result = 31 * result + client;
            result = 31 * result + server;
            result = 31 * result + clientPort;
            result = 31 * result + serverPort;
            return result;
        }
    }

    /** Забывает переведённый TCP-поток после его закрытия. */
    void removeTcp(FlowKey key) {
        addresses.remove(new Key(Packets.PROTO_TCP, key.clientIp, key.serverIp,
                key.clientPort, key.serverPort));
    }

    /** Сбрасывает адреса прежней сети при её смене или остановке движка. */
    void clear() {
        addresses.clear();
    }

    /** Номер датацентра (отрицательный — для файлов); 0 — адрес не из известных. */
    static int datacenter(byte[] p, int off) {
        int network = Packets.readInt(p, off);
        int next = Packets.readInt(p, off + 4);
        int number = 0;
        if ((network == 0x20010b28 && (next >>> 16 == 0xf23d || next >>> 16 == 0xf23f))
                || (network == 0x2001067c && next >>> 16 == 0x04e8)) {
            if ((next & 0xfff0) == 0xf000) number = next & 0xf;
        } else if (network == 0x2a0af280 && next >>> 16 == 0x0203) {
            return Telegram.MEDIA_DATACENTER;
        } else if (network == 0x0064ff9b && next == 0 && Packets.readInt(p, off + 8) == 0) {
            return Telegram.datacenter(Packets.readInt(p, off + 12));
        }
        if (number < 1 || number > 5) return 0;
        int last = Packets.readShort(p, off + 14);
        return last == 0xb || last == 0xd ? -number : number;
    }

    /** Ответ «порт закрыт» (ICMPv6) на пакет UDP, чтобы приложение не ждало по IPv6 напрасно. */
    static byte[] unreachable(byte[] p, int length) {
        if (length < HEADER + Packets.UDP_HEADER || p[6] != Packets.PROTO_UDP || p[24] == -1
                || Packets.readShort(p, HEADER + 2) == 53) {
            return null;
        }
        int quoted = Math.min(length, HEADER + 64);
        byte[] r = new byte[HEADER + 8 + quoted];
        r[0] = 0x60;
        Packets.writeShort(r, 4, 8 + quoted);
        r[6] = 58; // ICMPv6
        r[7] = 64;
        System.arraycopy(p, 24, r, 8, 16);
        System.arraycopy(p, 8, r, 24, 16);
        r[HEADER] = 1; // адрес или порт недоступен
        r[HEADER + 1] = 4; // порт закрыт
        System.arraycopy(p, 0, r, HEADER + 8, quoted);
        Packets.writeShort(r, HEADER + 2, Packets.transportChecksum(r, HEADER, 32));
        return r;
    }

    /** Переписывает пакет на месте. Возвращает новую длину или 0, если пакет не для нас. */
    int toIpv4(byte[] p, int length) {
        int protocol = p[6] & 0xff;
        boolean tcp = protocol == Packets.PROTO_TCP && length >= HEADER + Packets.TCP_HEADER;
        boolean dns = protocol == Packets.PROTO_UDP && length >= HEADER + Packets.UDP_HEADER
                && Packets.readShort(p, HEADER + 2) == 53;
        if (!tcp && !dns) return 0;
        int segment = Packets.readShort(p, 4);
        if (HEADER + segment > length) return 0;
        // Не сохраняем адреса для пакета, который движок всё равно отбросит как повреждённый.
        if (tcp) {
            if (segment < Packets.TCP_HEADER) return 0;
            int header = (p[HEADER + 12] >> 4 & 0x0f) * 4;
            if (header < Packets.TCP_HEADER || header > segment) return 0;
        } else {
            int udpLength = Packets.readShort(p, HEADER + 4);
            if (segment < Packets.UDP_HEADER || udpLength < Packets.UDP_HEADER
                    || udpLength > segment) return 0;
        }
        int datacenter = tcp ? datacenter(p, 24) : 0;
        int server = datacenter == 0 ? REFUSED : Telegram.mainAddress(datacenter);
        int clientPort = Packets.readShort(p, HEADER);
        int serverPort = Packets.readShort(p, HEADER + 2);
        Key key = new Key(protocol, CLIENT, server, clientPort, serverPort);
        if (!tcp || (p[HEADER + 13] & Packets.SYN) != 0 || !addresses.containsKey(key)) {
            addresses.put(key, Arrays.copyOfRange(p, 8, 40));
        }
        int total = segment + Packets.IP_HEADER;
        System.arraycopy(p, HEADER, p, Packets.IP_HEADER, segment);
        Arrays.fill(p, 0, Packets.IP_HEADER, (byte) 0);
        p[0] = 0x45;
        p[9] = (byte) protocol;
        Packets.writeShort(p, 2, total);
        Packets.writeInt(p, 12, CLIENT);
        Packets.writeInt(p, 16, server);
        return total;
    }

    /** Обратный перевод; остальные пакеты возвращает как есть. */
    byte[] fromIpv4(byte[] p) {
        if (p[0] >>> 4 != 4 || Packets.readInt(p, 16) != CLIENT) return p;
        int protocol = p[9] & 0xff;
        Key key = new Key(protocol, CLIENT, Packets.readInt(p, 12),
                Packets.readShort(p, Packets.IP_HEADER + 2),
                Packets.readShort(p, Packets.IP_HEADER));
        byte[] pair = addresses.get(key);
        if (pair == null) return p;
        int segment = p.length - Packets.IP_HEADER;
        byte[] r = new byte[p.length + SHIFT];
        r[0] = 0x60;
        Packets.writeShort(r, 4, segment);
        r[6] = (byte) protocol;
        r[7] = 64;
        System.arraycopy(pair, 16, r, 8, 16);
        System.arraycopy(pair, 0, r, 24, 16);
        System.arraycopy(p, Packets.IP_HEADER, r, HEADER, segment);
        int sumAt = HEADER + (protocol == Packets.PROTO_UDP ? 6 : 16);
        Packets.writeShort(r, sumAt, 0);
        int sum = Packets.transportChecksum(r, HEADER, 32);
        Packets.writeShort(r, sumAt, protocol == Packets.PROTO_UDP && sum == 0 ? 0xffff : sum);
        return r;
    }
}
