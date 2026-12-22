package io.github.er1ika.localvpn.engine;

import java.nio.charset.StandardCharsets;

/** Поиск имени сайта (SNI) в TLS ClientHello. */
final class ClientHello {
    static final int MAX_LENGTH = 5 + 16384;

    /** Имя сайта в нижнем регистре. */
    final String host;
    /** Позиция середины имени от начала TLS-записи. */
    final int splitAt;

    private ClientHello(String host, int splitAt) {
        this.host = host;
        this.splitAt = splitAt;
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
                            name + nameLength / 2);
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
                java.util.Arrays.copyOfRange(b, 0, at), java.util.Arrays.copyOfRange(b, at, len)
            };
        }
        int recordEnd = recordLength(b, len);
        byte[] first = java.util.Arrays.copyOfRange(b, 0, at);
        Packets.writeShort(first, 3, at - 5);
        byte[] second = new byte[5 + len - at];
        System.arraycopy(b, 0, second, 0, 3);
        Packets.writeShort(second, 3, recordEnd - at);
        System.arraycopy(b, at, second, 5, len - at);
        return new byte[][] {first, second};
    }
}
