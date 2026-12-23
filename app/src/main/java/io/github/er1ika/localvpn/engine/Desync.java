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
    URGENT;

    /**
     * Порядок перебора в автоматическом режиме: от самого совместимого к самому агрессивному.
     * Подделки стоят в конце: если сервер ближе, чем рассчитано, подделка до него дойдёт.
     */
    static final Desync[] AUTO_ORDER = {
        SPLIT, TLS_RECORD, DISORDER, FAKE, FAKE_LOCAL, MULTI_DISORDER, FAKE_FAR, URGENT
    };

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
        return fakeHost != null || this == URGENT;
    }

    /** Как отправить поток b, в начале которого лежит разобранный ClientHello. */
    List<Step> plan(byte[] b, ClientHello hello) {
        if (this == NONE) return plan(b, 0, 0, null);
        boolean records = this != SPLIT && this != URGENT;
        byte[][] parts = ClientHello.split(b, b.length, hello.splitAt, records);
        byte[] all = Arrays.copyOf(parts[0], parts[0].length + parts[1].length);
        System.arraycopy(parts[1], 0, all, parts[0].length, parts[1].length);
        return plan(all, hello.nameAt, hello.splitAt,
                fakeHost == null ? null : ClientHello.fake(fakeHost, all.length - 1));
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
        return plan(request, nameAt, splitAt, fake);
    }

    private List<Step> plan(byte[] all, int nameAt, int middle, byte[] fake) {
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
