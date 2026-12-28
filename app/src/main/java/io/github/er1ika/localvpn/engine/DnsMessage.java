package io.github.er1ika.localvpn.engine;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Минимальный разбор DNS-сообщений: ровно то, что нужно фильтру и кэшу. */
final class DnsMessage {
    private static final byte TYPE_A = 1;
    static final int TYPE_OPT = 41;
    private static final int HEADER = 12;
    private static final int NXDOMAIN = 3;
    private static final int SERVFAIL = 2;

    private DnsMessage() {}

    /** Имя из запроса IPv4-адреса в нижнем регистре; null для всех остальных запросов. */
    static String addressQuestion(byte[] m) {
        int end = questionEnd(m);
        if (end < 0 || questionType(m, end) != TYPE_A) return null;
        StringBuilder name = new StringBuilder();
        for (int p = HEADER; m[p] != 0; ) {
            int size = m[p] & 0xff;
            if (size >= 0xc0) return null; // сжатие в вопросе не встречается
            if (name.length() > 0) name.append('.');
            name.append(new String(m, p + 1, size, StandardCharsets.US_ASCII));
            p += 1 + size;
        }
        return name.toString().toLowerCase(java.util.Locale.ROOT);
    }

    /** Ответ с заданными IPv4-адресами. */
    static byte[] answer(byte[] query, List<byte[]> addresses, int ttl) {
        int p = questionEnd(query);
        byte[] r = Arrays.copyOf(header(query, p, 0), p + 16 * addresses.size());
        Packets.writeShort(r, 6, addresses.size());
        for (byte[] address : addresses) {
            Packets.writeShort(r, p, 0xc000 | HEADER); // то же имя, что в вопросе
            r[p + 3] = TYPE_A;
            r[p + 5] = 1; // интернет
            Packets.writeInt(r, p + 6, ttl);
            r[p + 11] = 4;
            System.arraycopy(address, 0, r, p + 12, 4);
            p += 16;
        }
        return r;
    }

    /** Запрос адреса от имени чужой сети /24 (EDNS Client Subnet, RFC 7871). */
    static byte[] query(String host, byte[] network) {
        byte[] q = query(host);
        byte[] option = {
            0, TYPE_OPT, 0x10, 0, 0, 0, 0, 0, 0, 11, // запись OPT: ответ до 4096 байтов
            0, 8, 0, 7, 0, 1, 24, 0, network[0], network[1], network[2],
        };
        byte[] result = Arrays.copyOf(q, q.length + 1 + option.length); // имя записи — пустое
        result[11] = 1;
        System.arraycopy(option, 0, result, q.length + 1, option.length);
        return result;
    }

    /** Запрос IPv4-адреса. */
    static byte[] query(String host) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] header = {0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}; // один вопрос, нужна рекурсия
        out.write(header, 0, header.length);
        for (String label : host.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            out.write(bytes.length);
            out.write(bytes, 0, bytes.length);
        }
        byte[] tail = {0, 0, TYPE_A, 0, 1};
        out.write(tail, 0, tail.length);
        return out.toByteArray();
    }

    /** IPv4-адреса из ответа. */
    static List<byte[]> addresses(byte[] m) {
        List<byte[]> result = new ArrayList<>();
        int p = questionEnd(m);
        if (p < 0) return result;
        for (int i = Packets.readShort(m, 6); i > 0; i--) {
            p = skipName(m, p);
            if (p < 0 || p + 10 > m.length) break;
            int size = Packets.readShort(m, p + 8);
            int data = p + 10;
            if (data + size > m.length) break;
            if (Packets.readShort(m, p) == TYPE_A && size == 4) {
                result.add(Arrays.copyOfRange(m, data, data + 4));
            }
            p = data + size;
        }
        return result;
    }

    /** Конец секции вопроса или -1, если это не обычный запрос с одним вопросом. */
    static int questionEnd(byte[] m) {
        if (m.length < HEADER || Packets.readShort(m, 4) != 1) return -1;
        int end = skipName(m, HEADER);
        return end < 0 || end + 4 > m.length ? -1 : end + 4;
    }

    static int questionType(byte[] m, int questionEnd) {
        return Packets.readShort(m, questionEnd - 4);
    }

    /**
     * Ключ кэша: флаги, имя без учёта регистра, тип, класс и дополнительные записи.
     * Номер транзакции не входит: ответу достаточно совпадения вопроса и параметров запроса.
     * EDNS Client Subnet, RD/CD и другие поля могут менять ответ, поэтому их нельзя отбрасывать.
     */
    static String key(byte[] m, int questionEnd) {
        // Начинаем со второго байта: идентификатор транзакции в ключе не нужен, флаги нужны.
        byte[] q = Arrays.copyOfRange(m, 2, m.length);
        int questionStart = HEADER - 2;
        int questionLength = questionEnd - HEADER;
        for (int i = questionStart; i < questionStart + questionLength - 4; i++) {
            if (q[i] >= 'A' && q[i] <= 'Z') q[i] += 32;
        }
        return new String(q, StandardCharsets.ISO_8859_1);
    }

    /** Ответ «записей такого типа нет». */
    static byte[] empty(byte[] query, int questionEnd) {
        return header(query, questionEnd, 0);
    }

    static byte[] serverFailure(byte[] query, int questionEnd) {
        return header(query, questionEnd, SERVFAIL);
    }

    /** Ответ на запрос, разобранный быть не может: хотя бы с тем же номером и ошибкой. */
    static byte[] malformedFailure(byte[] query) {
        byte[] r = new byte[HEADER];
        System.arraycopy(query, 0, r, 0, Math.min(HEADER, query.length));
        r[2] = (byte) (0x80 | (query.length > 2 ? query[2] & 0x79 : 0));
        r[3] = (byte) (0x80 | SERVFAIL);
        Arrays.fill(r, 4, HEADER, (byte) 0); // QDCOUNT тоже в ноль: секции вопроса в ответе нет
        return r;
    }

    private static byte[] header(byte[] query, int questionEnd, int code) {
        byte[] r = Arrays.copyOf(query, questionEnd);
        r[2] = (byte) (0x80 | (query[2] & 0x79)); // это ответ; opcode и RD — из запроса
        r[3] = (byte) (0x80 | code); // рекурсия доступна
        Arrays.fill(r, 6, HEADER, (byte) 0);
        return r;
    }

    /** Позиции полей TTL всех записей ответа; null, если кэшировать ответ нельзя. */
    static int[] ttlOffsets(byte[] m) {
        if (m.length < HEADER || (m[2] & 0x82) != 0x80) return null; // не ответ или обрезан
        int code = m[3] & 0x0f;
        if (code != 0 && code != NXDOMAIN) return null;
        int p = questionEnd(m);
        if (p < 0) return null;
        int records = Packets.readShort(m, 6) + Packets.readShort(m, 8) + Packets.readShort(m, 10);
        int[] offsets = new int[Math.min(records, m.length / 11)];
        int found = 0;
        for (int i = 0; i < records; i++) {
            p = skipName(m, p);
            if (p < 0 || p + 10 > m.length) return null;
            if (Packets.readShort(m, p) != TYPE_OPT) offsets[found++] = p + 4;
            p += 10 + Packets.readShort(m, p + 8);
            if (p > m.length) return null;
        }
        return found == 0 ? null : Arrays.copyOf(offsets, found);
    }

    private static int skipName(byte[] m, int p) {
        while (p < m.length) {
            int label = m[p] & 0xff;
            if (label == 0) return p + 1;
            if (label >= 0xc0) return p + 2 <= m.length ? p + 2 : -1;
            p += 1 + label;
        }
        return -1;
    }
}
