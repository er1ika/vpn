package io.github.er1ika.localvpn.engine;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Способ отправки TLS ClientHello — единственного места, где имя сайта видно открытым текстом. */
public enum Desync {
    /** Отправить как есть. */
    NONE,
    /** Два TCP-сегмента с разрывом посередине имени сайта. */
    SPLIT,
    /** То же, но и сам ClientHello разложен на две TLS-записи. */
    TLS_RECORD,
    /**
     * Две TLS-записи, причём первый сегмент уходит с TTL=1 и теряется по дороге. Сервер сначала
     * получает конец, а начало доставляет обычная повторная передача TCP.
     */
    DISORDER,
    /** Четыре сегмента, из которых первый и третий теряются по дороге, как в {@link #DISORDER}. */
    MULTI_DISORDER,
    /**
     * Сначала уходит поддельный ClientHello с чужим именем. Он доходит до фильтра, но не до сервера,
     * и повторная передача TCP доставляет на его место настоящий.
     */
    FAKE(5, "www.google.com"),
    /** То же с российским именем: часть фильтров ограничивает всё, чего нет в списке разрешённых. */
    FAKE_LOCAL(5, "vk.com"),
    /** То же для сетей, где фильтр стоит дальше от телефона. */
    FAKE_FAR(8, "www.google.com"),
    /** Лишний «срочный» байт посреди имени: сервер его выбрасывает, а фильтр может не заметить. */
    URGENT,
    /** Срочный байт сразу после первого, а имя разрезано TLS-записями ближе к концу. */
    URGENT_RECORD,
    /** То же начало, но первый пакет со срочным байтом теряется по дороге и приходит последним. */
    LATE_URGENT,
    /** Срочный байт после первого, а имя разрезано на куски по два-три байта. */
    URGENT_PIECES,
    /** Имя мелкими кусками, из которых каждый второй теряется по дороге, как в {@link #DISORDER}. */
    MIXED_DISORDER;

    /**
     * Порядок перебора в автоматическом режиме: от самого совместимого к самому агрессивному.
     * {@link #LATE_URGENT} пользователи ByeDPI хвалят на T2 и Мегафоне, {@link #URGENT_RECORD} и
     * {@link #URGENT_PIECES} — на Билайне и МТС. Подделки стоят дальше: если сервер ближе, чем
     * рассчитано, подделка до него дойдёт. {@link #NONE} нужен там, где пропускают только понятное.
     */
    static final Desync[] AUTO_ORDER = {
        SPLIT, TLS_RECORD, DISORDER, LATE_URGENT, FAKE, URGENT_RECORD, URGENT_PIECES, FAKE_LOCAL,
        MIXED_DISORDER, MULTI_DISORDER, FAKE_FAR, URGENT, NONE
    };

    /** Где резать имя, считая от его начала. Числа — из способов, проверенных пользователями ByeDPI. */
    private static final int[] PIECES = {1, 3, 6, 9, 12, 15, 20, 30};
    private static final int[] MIXED_PIECES = {1, 3, 6, 9, 12, 15, 20, 25, 30};

    /** Кусок данных и то, как его отправить. */
    static final class Step {
        final byte[] data;
        /** 0 — обычный. */
        final int ttl;
        /** Что отправить вместо data в первый раз; той же длины. null — отправить сами данные. */
        final byte[] fake;
        /** Добавить в конец лишний «срочный» байт. */
        final boolean urgent;

        private Step(byte[] data, int ttl, byte[] fake, boolean urgent) {
            this.data = data;
            this.ttl = ttl;
            this.fake = fake;
            this.urgent = urgent;
        }
    }

    private final int fakeTtl;
    private final String fakeHost;

    Desync() {
        this(0, null);
    }

    Desync(int fakeTtl, String fakeHost) {
        this.fakeTtl = fakeTtl;
        this.fakeHost = fakeHost;
    }

    /** Может ли этот способ испортить поток, если что-то пойдёт не так. */
    boolean risky() {
        return fakeHost != null || this == URGENT || this == URGENT_RECORD || this == LATE_URGENT
                || this == URGENT_PIECES;
    }

    /** Как отправить поток b, в начале которого лежит разобранный ClientHello. */
    List<Step> plan(byte[] b, ClientHello hello) {
        return plan(b, hello, 0);
    }

    /** То же, но с измеренным TTL для подделки; 0 — неизвестен. */
    List<Step> plan(byte[] b, ClientHello hello, int measuredTtl) {
        if (this == NONE) return plan(b, 0, 0, null, 0);
        int ttl = measuredTtl == 0 || this == FAKE_FAR ? fakeTtl : measuredTtl;
        boolean records = this != SPLIT && this != URGENT && this != URGENT_PIECES
                && this != MIXED_DISORDER;
        int at = hello.splitAt;
        if (this == URGENT_RECORD) at = Math.max(hello.nameAt + 1, hello.nameEnd - 5);
        if (this == LATE_URGENT) {
            at = Math.min(hello.nameAt + 25, ClientHello.recordLength(b, b.length) - 1);
        }
        byte[][] parts = ClientHello.split(b, b.length, at, records);
        byte[] all = Arrays.copyOf(parts[0], parts[0].length + parts[1].length);
        System.arraycopy(parts[1], 0, all, parts[0].length, parts[1].length);
        return plan(all, hello.nameAt, at,
                fakeHost == null ? null : ClientHello.fake(fakeHost, all.length - 1), ttl);
    }

    /** То же для запроса HTTP. Записей TLS в нём нет, поэтому TLS_RECORD не отличается от SPLIT. */
    List<Step> planHttp(byte[] request, int nameAt, int splitAt) {
        byte[] fake = null;
        if (fakeHost != null) {
            fake = new byte[request.length - 1];
            Arrays.fill(fake, (byte) 'a');
            byte[] start = ("GET / HTTP/1.1\r\nHost: " + fakeHost + "\r\nCookie: ")
                    .getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(start, 0, fake, 0, Math.min(start.length, fake.length));
        }
        return plan(request, nameAt, splitAt, fake, fakeTtl);
    }

    private List<Step> plan(byte[] all, int nameAt, int middle, byte[] fake, int fakeTtl) {
        List<Step> steps = new ArrayList<>();
        if (this == NONE) {
            add(steps, all, 0, all.length, 0);
        } else if (fake != null) {
            int covered = fake.length; // последний байт дойдёт и заставит сервер просить остальное
            steps.add(new Step(Arrays.copyOf(all, covered), fakeTtl, fake, false));
            add(steps, all, covered, all.length, 0);
        } else if (this == URGENT) {
            steps.add(new Step(Arrays.copyOf(all, middle), 0, null, true));
            add(steps, all, middle, all.length, 0);
        } else if (this == URGENT_RECORD || this == LATE_URGENT) {
            steps.add(new Step(Arrays.copyOf(all, 1), this == LATE_URGENT ? 1 : 0, null, true));
            add(steps, all, 1, all.length, 0);
        } else if (this == URGENT_PIECES || this == MIXED_DISORDER) {
            boolean mixed = this == MIXED_DISORDER;
            steps.add(new Step(Arrays.copyOf(all, 1), mixed ? 1 : 0, null, !mixed));
            int from = 1;
            boolean lose = false;
            for (int piece : mixed ? MIXED_PIECES : PIECES) {
                int to = Math.min(nameAt + piece, all.length);
                add(steps, all, from, to, lose ? 1 : 0);
                lose = mixed && !lose;
                from = to;
            }
            add(steps, all, from, all.length, 0);
        } else if (this == MULTI_DISORDER) {
            add(steps, all, 0, 1, 1);
            add(steps, all, 1, nameAt + 1, 0);
            add(steps, all, nameAt + 1, middle, 1);
            add(steps, all, middle, all.length, 0);
        } else {
            add(steps, all, 0, middle, this == DISORDER ? 1 : 0);
            add(steps, all, middle, all.length, 0);
        }
        return steps;
    }

    private static void add(List<Step> steps, byte[] b, int from, int to, int ttl) {
        if (from < to) steps.add(new Step(Arrays.copyOfRange(b, from, to), ttl, null, false));
    }
}
