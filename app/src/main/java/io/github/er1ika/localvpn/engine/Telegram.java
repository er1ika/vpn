package io.github.er1ika.localvpn.engine;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Что нужно знать о Telegram, чтобы узнать его соединение и направить в нужный датацентр.
 *
 * <p>Поток начинается с 64 байтов, в которых лежит ключ AES-CTR ко всему остальному. Этот слой только
 * делает данные похожими на шум; сама переписка под ним зашифрована ключом, которого у нас нет.
 */
final class Telegram {
    static final int HEADER = 64;
    private static final int KEY = 8;
    private static final int IV = 40;
    private static final int TAG = 56;
    private static final int DATACENTER = 60;

    static final byte ABRIDGED = (byte) 0xef;
    static final byte INTERMEDIATE = (byte) 0xee;
    static final byte PADDED = (byte) 0xdd;

    /** Датацентр с медиа для аккаунтов без Premium. Своего веб-входа у него нет. */
    static final int MEDIA_DATACENTER = 203;

    /** https://core.telegram.org/resources/cidr.txt */
    private static final String[] NETWORKS = {
        "149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
        "91.108.20.0/22", "91.108.56.0/22", "91.105.192.0/23", "185.76.151.0/24", "95.161.64.0/20",
    };
    /**
     * В обычном соединении номер датацентра не указан: приложение просто подключается к его адресу.
     * Отрицательный номер — адрес только для загрузки файлов. Первым в списке — основной адрес.
     */
    private static final String[][] DATACENTERS = {
        {"1", "149.154.175.50", "149.154.175.51", "149.154.175.53", "149.154.175.54",
            "149.154.175.55", "149.154.175.56", "149.154.175.57", "149.154.175.58",
            "149.154.175.59"},
        {"-1", "149.154.175.52"},
        {"2", "149.154.167.51", "149.154.167.40", "149.154.167.41", "149.154.167.50",
            "149.154.167.71", "149.154.167.220", "95.161.76.100"},
        {"-2", "149.154.167.151", "149.154.167.222", "149.154.167.223", "149.154.162.123",
            "149.154.166.120", "149.154.166.121"},
        {"3", "149.154.175.100", "149.154.175.101", "149.154.175.103", "149.154.175.104"},
        {"-3", "149.154.175.102", "149.154.175.105", "149.154.175.106", "149.154.175.107"},
        {"4", "149.154.167.91", "149.154.167.90", "149.154.167.92"},
        {"-4", "149.154.164.250", "149.154.167.118",
            "149.154.165.111", "149.154.165.120", "149.154.165.121", "149.154.165.136"},
        {"5", "149.154.171.5", "91.108.56.100", "91.108.56.101", "91.108.56.116",
            "91.108.56.126", "91.108.56.130", "91.108.56.149"},
        {"-5", "91.108.56.102", "91.108.56.127", "91.108.56.128", "91.108.56.147",
            "91.108.56.151", "91.108.56.156"},
        {"203", "91.105.192.100"},
    };
    private static final int[][] RANGES = new int[NETWORKS.length][];
    /** Соседние адреса принадлежат тому же датацентру: сеть, маска, номер. */
    private static final int[][] AREAS = {
        {EngineConfig.ipToInt("91.108.56.0"), -1 << 10, 5},
        {EngineConfig.ipToInt("91.108.4.0"), -1 << 10, -4},
        {EngineConfig.ipToInt("91.108.8.0"), -1 << 10, -3},
        {EngineConfig.ipToInt("91.108.12.0"), -1 << 10, -4},
        {EngineConfig.ipToInt("91.108.16.0"), -1 << 10, -5},
        {EngineConfig.ipToInt("91.108.20.0"), -1 << 10, -2},
        {EngineConfig.ipToInt("91.105.192.0"), -1 << 9, MEDIA_DATACENTER},
        {EngineConfig.ipToInt("95.161.64.0"), -1 << 12, 2},
        {EngineConfig.ipToInt("149.154.164.0"), -1 << 9, -4},
        {EngineConfig.ipToInt("149.154.166.0"), -1 << 8, -2},
        {EngineConfig.ipToInt("149.154.168.0"), -1 << 9, -2},
        {EngineConfig.ipToInt("149.154.170.0"), -1 << 8, -2},
        {EngineConfig.ipToInt("149.154.171.0"), -1 << 8, 5},
        {EngineConfig.ipToInt("149.154.172.0"), -1 << 9, -1},
        {EngineConfig.ipToInt("149.154.174.0"), -1 << 8, -1},
        {EngineConfig.ipToInt("149.154.175.0"), -1 << 6, 1},
        {EngineConfig.ipToInt("149.154.175.64"), -1 << 6, 3},
        {EngineConfig.ipToInt("149.154.167.0"), -1 << 6, 2},
        {EngineConfig.ipToInt("149.154.167.64"), -1 << 4, 2},
        {EngineConfig.ipToInt("149.154.167.80"), -1 << 4, 4},
        {EngineConfig.ipToInt("149.154.167.128"), -1 << 7, -2},
    };
    /** Настоящие сайты Telegram; соединение с чужим именем в TLS на этих адресах — секрет MTProto. */
    private static final String[] WEBSITES = {
        "t.me", "telegram.org", "telegra.ph", "telesco.pe", "fragment.com", "contest.com",
        "graph.org", "tdesktop.com", "telegram.me", "telegram.dog",
    };
    private static final Map<Integer, Integer> BY_ADDRESS = new HashMap<>();
    private static final Map<Integer, Integer> MAIN_ADDRESS = new HashMap<>();

    static {
        for (int i = 0; i < NETWORKS.length; i++) {
            int slash = NETWORKS[i].indexOf('/');
            int mask = -1 << (32 - Integer.parseInt(NETWORKS[i].substring(slash + 1)));
            RANGES[i] = new int[] {EngineConfig.ipToInt(NETWORKS[i].substring(0, slash)), mask};
        }
        for (String[] row : DATACENTERS) {
            int datacenter = Integer.parseInt(row[0]);
            MAIN_ADDRESS.put(datacenter, EngineConfig.ipToInt(row[1]));
            for (int i = 1; i < row.length; i++) {
                BY_ADDRESS.put(EngineConfig.ipToInt(row[i]), datacenter);
            }
        }
    }

    /** Этот адрес сайтов Telegram выдаёт DNS… */
    private static final int WEBSITE = EngineConfig.ipToInt("149.154.167.99");
    /** …а этот в России обычно открыт. */
    static final int SPARE_WEBSITE = EngineConfig.ipToInt("149.154.167.220");

    private Telegram() {}

    static boolean covers(int ip) {
        for (int[] range : RANGES) if ((ip & range[1]) == range[0]) return true;
        return false;
    }

    /** Номер датацентра; 0 — неизвестен. Угадывать нельзя: чужой датацентр не примет ключ. */
    static int datacenter(int ip) {
        Integer known = BY_ADDRESS.get(ip);
        if (known != null) return known;
        for (int i = 0; i < AREAS.length; i++) {
            if ((ip & AREAS[i][1]) == AREAS[i][0]) return AREAS[i][2];
        }
        return 0;
    }

    /**
     * То же, но для незнакомого адреса номер берётся из начала потока. Старые версии приложения его там
     * не указывают, а случайные байты редко похожи на номер.
     */
    static int datacenter(int ip, byte[] header) {
        int known = datacenter(ip);
        if (known != 0) return known;
        if (header.length < HEADER) return 0;
        byte[] open = decryptor(header, false).update(header, 0, HEADER);
        int number = (short) (open[DATACENTER] & 0xff | open[DATACENTER + 1] << 8);
        int positive = Math.abs(number);
        return (positive >= 1 && positive <= 5) || positive == MEDIA_DATACENTER ? number : 0;
    }

    /** Сайт ли это на адресе Telegram: у секрета Fake-TLS в рукопожатии стоит чужое имя. */
    static boolean isWebsite(byte[] start) {
        if (start.length < HEADER
                && (start.length < 6 || !ClientHello.looksLikeTls(start, start.length))) {
            return true;
        }
        ClientHello hello = ClientHello.parse(start, start.length);
        if (hello == null) return false;
        for (String site : WEBSITES) {
            if (hello.host.equals(site) || hello.host.endsWith("." + site)) return true;
        }
        return false;
    }

    /**
     * Куда подключаться за сайтом Telegram. На обоих адресах он один и тот же, а закрывают их по
     * отдельности, поэтому каждая следующая попытка идёт на другой.
     */
    static int website(int ip, int attempt) {
        if (ip != WEBSITE && ip != SPARE_WEBSITE) return ip;
        return attempt % 2 == 0 ? SPARE_WEBSITE : WEBSITE;
    }

    static int mainAddress(int datacenter) {
        return MAIN_ADDRESS.get(datacenter);
    }

    /** Вид упаковки пакетов; 0 — это не начало соединения Telegram. */
    static byte framing(byte[] header) {
        if (header.length < HEADER) return 0;
        byte[] open = decryptor(header, false).update(header, 0, HEADER);
        byte tag = open[TAG];
        for (int i = 1; i < 4; i++) if (open[TAG + i] != tag) return 0;
        return tag == ABRIDGED || tag == INTERMEDIATE || tag == PADDED ? tag : 0;
    }

    /** Шифр направления к серверу (или от сервера: там ключ — те же байты в обратном порядке). */
    static Cipher decryptor(byte[] header, boolean fromServer) {
        byte[] secret = Arrays.copyOfRange(header, KEY, TAG);
        if (fromServer) {
            for (int i = 0; i < secret.length; i++) secret[i] = header[TAG - 1 - i];
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(secret, 0, IV - KEY, "AES"),
                    new IvParameterSpec(secret, IV - KEY, TAG - IV));
            return cipher;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e); // AES-CTR есть в каждой версии Android
        }
    }

    /** Копия заголовка с указанным номером датацентра; ключ от этого не меняется. */
    static byte[] withDatacenter(byte[] header, int datacenter) {
        byte[] result = header.clone();
        byte[] open = decryptor(header, false).update(header, 0, HEADER);
        result[DATACENTER] ^= open[DATACENTER] ^ (byte) datacenter;
        result[DATACENTER + 1] ^= open[DATACENTER + 1] ^ (byte) (datacenter >> 8);
        return result;
    }

    // ---- Проверка связи ----

    private static final byte[] REQ_PQ = {(byte) 0xf1, (byte) 0x8e, 0x7e, (byte) 0xbe};
    private static final byte[] RES_PQ = {0x63, 0x24, 0x16, 0x05};
    private static final int MESSAGE = 40;
    private static final SecureRandom RANDOM = new SecureRandom();
    /** Начало ответа: длина, нулевой ключ, номер, длина, код и повторённое случайное число. */
    static final int REPLY = 1 + 20 + 4 + 16;

    /** Начало нового соединения и запросы, на которые датацентр отвечает без входа в аккаунт. */
    static final class Quiz {
        /** Заголовок и первый запрос. */
        final byte[] start;
        private final Cipher cipher;
        private long id = System.currentTimeMillis() / 1000 << 32;

        Quiz() {
            byte[] header = new byte[HEADER];
            do {
                RANDOM.nextBytes(header);
            } while (header[0] == ABRIDGED || header[0] == INTERMEDIATE || header[0] == PADDED
                    || header[0] == 0x16 || (header[0] >= 'A' && header[0] <= 'Z')
                    || Packets.readInt(header, 4) == 0); // похоже на другой протокол
            Arrays.fill(header, TAG, DATACENTER, ABRIDGED);
            header[DATACENTER] = 1;
            header[DATACENTER + 1] = 0;
            cipher = decryptor(header, false); // в CTR шифрование и расшифровка — одно и то же
            byte[] closed = cipher.update(header);
            System.arraycopy(header, 0, closed, 0, TAG);
            byte[] first = questions(1);
            start = Arrays.copyOf(closed, HEADER + first.length);
            System.arraycopy(first, 0, start, HEADER, first.length);
        }

        byte[] questions(int count) {
            byte[] b = new byte[count * (1 + MESSAGE)];
            RANDOM.nextBytes(b);
            for (int m = 0; m < b.length; m += MESSAGE) {
                b[m++] = MESSAGE / 4;
                Arrays.fill(b, m, m + 20, (byte) 0);
                for (int i = 0; i < 8; i++) b[m + 8 + i] = (byte) (id >> 8 * i);
                id += 4;
                b[m + 16] = MESSAGE - 20;
                System.arraycopy(REQ_PQ, 0, b, m + 20, 4);
            }
            return cipher.update(b);
        }
    }

    static byte[] hello() {
        return new Quiz().start;
    }

    static boolean isReply(byte[] hello, byte[] reply) {
        if (reply.length < REPLY) return false;
        byte[] sent = decryptor(hello, false).update(hello);
        byte[] open = decryptor(hello, true).update(reply);
        for (int i = 0; i < 4; i++) if (open[21 + i] != RES_PQ[i]) return false;
        for (int i = 0; i < 16; i++) if (open[25 + i] != sent[HEADER + 25 + i]) return false;
        return true;
    }
}
