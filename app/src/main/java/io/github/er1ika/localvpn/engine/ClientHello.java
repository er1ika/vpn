package io.github.er1ika.localvpn.engine;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.ThreadLocalRandom;

/** Поиск имени сайта (SNI) в TLS ClientHello. */
final class ClientHello {
    /** Столько же занимает ClientHello браузеров, которые дополняют его до круглого размера. */
    private static final int FAKE_LENGTH = 517;
    /** Меньше подделка с самым длинным из наших имён не бывает. */
    private static final int FAKE_MIN_LENGTH = 340;

    /** Имя сайта в нижнем регистре. */
    final String host;
    /** Позиция имени от начала TLS-записи. */
    final int nameAt;
    /** Позиция сразу после имени. */
    final int nameEnd;
    /** Позиция середины имени. */
    final int splitAt;

    private ClientHello(String host, int nameAt, int nameEnd) {
        this.host = host;
        this.nameAt = nameAt;
        this.nameEnd = nameEnd;
        int dot = host.lastIndexOf('.');
        int previous = dot < 0 ? -1 : host.lastIndexOf('.', dot - 1);
        int domainStart = nameAt + previous + 1;
        splitAt = domainStart + (nameEnd - domainStart) / 2;
    }

    /** Может ли поток, начинающийся с этих байтов, оказаться рукопожатием TLS. */
    static boolean looksLikeTls(byte[] b, int len) {
        return (len < 1 || b[0] == 0x16)
                && (len < 2 || b[1] == 3)
                && (len < 5 || Packets.readShort(b, 3) <= 16384)
                && (len < 6 || b[5] == 1);
    }

    /** Полная длина первой TLS-записи; если заголовок ещё не пришёл — длина заголовка. */
    static int recordLength(byte[] b, int len) {
        return len < 5 ? 5 : 5 + Packets.readShort(b, 3);
    }

    /** Возвращает null, если имени нет или сообщение устроено неожиданно. */
    static ClientHello parse(byte[] b, int len) {
        try {
            int end = recordLength(b, len);
            if (end > len) return null;
            int p = 5 + 4 + 2 + 32; // запись, заголовок рукопожатия, версия, random
            p += 1 + (b[p] & 0xff); // session id
            p += 2 + Packets.readShort(b, p); // шифры
            p += 1 + (b[p] & 0xff); // сжатие
            p += 2; // общая длина расширений
            while (p + 4 <= end) {
                int type = Packets.readShort(b, p);
                int size = Packets.readShort(b, p + 2);
                p += 4;
                if (type == 0) {
                    int nameLength = Packets.readShort(b, p + 3);
                    int name = p + 5;
                    if (b[p + 2] != 0 || nameLength < 2 || name + nameLength > end) return null;
                    String host = new String(b, name, nameLength, StandardCharsets.US_ASCII);
                    return new ClientHello(host.toLowerCase(java.util.Locale.ROOT),
                            name, name + nameLength);
                }
                p += size;
            }
        } catch (ArrayIndexOutOfBoundsException malformed) {
            // Не TLS или повреждённые данные: передаём как есть.
        }
        return null;
    }

    /** Режет поток на две части; для режимов с TLS-записями вторая часть получает свой заголовок. */
    static byte[][] split(byte[] b, int len, int at, boolean records) {
        if (!records) {
            return new byte[][] {
                Arrays.copyOfRange(b, 0, at), Arrays.copyOfRange(b, at, len)
            };
        }
        int recordEnd = recordLength(b, len);
        byte[] first = Arrays.copyOfRange(b, 0, at);
        Packets.writeShort(first, 3, at - 5);
        byte[] second = new byte[5 + len - at];
        System.arraycopy(b, 0, second, 0, 3);
        Packets.writeShort(second, 3, recordEnd - at);
        System.arraycopy(b, at, second, 5, len - at);
        return new byte[][] {first, second};
    }

    /**
     * Правдоподобный ClientHello с заданным именем, занимающий ровно length байтов. Лишнее место в
     * конце выглядит как следующая, уже зашифрованная запись.
     */
    static byte[] fake(String host, int length) {
        ThreadLocalRandom random = ThreadLocalRandom.current();
        byte[] name = host.getBytes(StandardCharsets.US_ASCII);
        int size = length < FAKE_MIN_LENGTH ? FAKE_LENGTH : Math.min(length, FAKE_LENGTH);
        ByteBuffer b = ByteBuffer.allocate(size);
        byte[] bytes = new byte[32];
        b.put((byte) 0x16).putShort((short) 0x301).putShort((short) (size - 5));
        b.putInt(1 << 24 | size - 9).putShort((short) 0x303);
        random.nextBytes(bytes);
        b.put(bytes).put((byte) 32);
        random.nextBytes(bytes);
        b.put(bytes);
        putShorts(b, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
                0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35);
        b.putShort((short) 0x100); // без сжатия
        b.putShort((short) (size - b.position() - 2));
        b.putShort((short) 0).putShort((short) (name.length + 5));
        b.putShort((short) (name.length + 3)).put((byte) 0).putShort((short) name.length).put(name);
        b.putInt(0x170000).putInt(0xff010001).put((byte) 0);
        b.putShort((short) 10).putShort((short) 8);
        putShorts(b, 0x1d, 0x17, 0x18);
        b.putInt(0x000b0002).putShort((short) 0x100);
        b.putInt(0x0010000e).putShort((short) 12);
        b.put("\2h2\10http/1.1".getBytes(StandardCharsets.US_ASCII));
        b.putShort((short) 13).putShort((short) 18);
        putShorts(b, 0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601);
        b.putInt(0x002d0002).putShort((short) 0x101);
        b.putInt(0x002b0005).put((byte) 4).putInt(0x03040303);
        b.putInt(0x00330026).putShort((short) 36).putInt(0x001d0020);
        random.nextBytes(bytes);
        b.put(bytes);
        b.putShort((short) 21).putShort((short) (size - b.position() - 2)); // дополнение

        byte[] result = Arrays.copyOf(b.array(), length);
        int rest = length - size;
        if (rest > 0) {
            byte[] tail = new byte[rest];
            random.nextBytes(tail);
            byte[] header = {0x17, 3, 3, (byte) (rest - 5 >> 8), (byte) (rest - 5)};
            if (rest > header.length) System.arraycopy(header, 0, tail, 0, header.length);
            System.arraycopy(tail, 0, result, size, rest);
        }
        return result;
    }

    /** Список двухбайтовых значений, перед которым стоит его длина в байтах. */
    private static void putShorts(ByteBuffer b, int... values) {
        b.putShort((short) (values.length * 2));
        for (int v : values) b.putShort((short) v);
    }
}
