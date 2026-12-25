package io.github.er1ika.localvpn.engine;

import java.util.Arrays;
import java.util.HashMap;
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

    private byte[] client = new byte[16];
    /** Настоящий адрес сервера по порту приложения. */
    private final Map<Integer, byte[]> servers = new HashMap<>();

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
        }
        if (number < 1 || number > 5) return 0;
        int last = Packets.readShort(p, off + 14);
        return last == 0xb || last == 0xd ? -number : number;
    }

    /** Ответ «порт закрыт» (ICMPv6) на пакет UDP, чтобы приложение не ждало по IPv6 напрасно. */
    static byte[] unreachable(byte[] p, int length) {
        if (length < HEADER + Packets.UDP_HEADER || p[6] != Packets.PROTO_UDP) return null;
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
        if (length < HEADER + Packets.TCP_HEADER || p[6] != Packets.PROTO_TCP) return 0;
        int segment = Packets.readShort(p, 4);
        if (HEADER + segment > length) return 0;
        int datacenter = datacenter(p, 24);
        int server = datacenter == 0 ? REFUSED : Telegram.mainAddress(datacenter);
        int port = Packets.readShort(p, HEADER);
        if ((p[HEADER + 13] & Packets.SYN) != 0 || !servers.containsKey(port)) {
            client = Arrays.copyOfRange(p, 8, 24);
            servers.put(port, Arrays.copyOfRange(p, 24, 40));
        }
        int total = segment + Packets.IP_HEADER;
        System.arraycopy(p, HEADER, p, Packets.IP_HEADER, segment);
        Arrays.fill(p, 0, Packets.IP_HEADER, (byte) 0);
        p[0] = 0x45;
        p[9] = Packets.PROTO_TCP;
        Packets.writeShort(p, 2, total);
        Packets.writeInt(p, 12, CLIENT);
        Packets.writeInt(p, 16, server);
        return total;
    }

    /** Обратный перевод; остальные пакеты возвращает как есть. */
    byte[] fromIpv4(byte[] p) {
        if (Packets.readInt(p, 16) != CLIENT) return p;
        byte[] server = servers.get(Packets.readShort(p, Packets.IP_HEADER + 2));
        if (server == null) return p;
        int segment = p.length - Packets.IP_HEADER;
        byte[] r = new byte[p.length + SHIFT];
        r[0] = 0x60;
        Packets.writeShort(r, 4, segment);
        r[6] = Packets.PROTO_TCP;
        r[7] = 64;
        System.arraycopy(server, 0, r, 8, 16);
        System.arraycopy(client, 0, r, 24, 16);
        System.arraycopy(p, Packets.IP_HEADER, r, HEADER, segment);
        Packets.writeShort(r, HEADER + 16, 0);
        Packets.writeShort(r, HEADER + 16, Packets.transportChecksum(r, HEADER, 32));
        return r;
    }
}
