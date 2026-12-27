package io.github.er1ika.localvpn.engine;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Отличает негодный способ от негодного адреса. Фильтр может закрыть отдельные серверы целиком, и
 * тогда ни один способ не поможет, а менять из-за них способ для всего сайта — только портить
 * работающее.
 *
 * <p>С осени 2026 года так закрыта часть видеосерверов YouTube. Плеер знает несколько серверов, но
 * переходит к следующему, лишь когда получит отказ. Поэтому закрытым адресам отказываем сразу.
 */
final class AddressMemory {
    interface Listener {
        /** Адрес не отвечает; приложениям его лучше не выдавать. */
        void onClosed(int ip);
    }

    /** Вместо номера способа: перебирать бесполезно. */
    static final int CLOSED = -1;

    private static final int SIZE = 1000;
    /** Сколько способов подряд должно не сработать на адресе, чтобы счесть закрытым его самого. */
    private static final int ATTEMPTS = 3;
    /** То же, пока видео не открылось ещё ни с одного сервера: способ для него может быть другим. */
    private static final int FIRST_ATTEMPTS = 5;
    /** На сколько отказывать закрытому адресу в первый раз, во второй и дальше. */
    private static final long[] PAUSES_MS = {30_000, 2 * 60_000, 10 * 60_000};
    /** Неудачи старше этого к новым не прибавляем. */
    private static final long FAILURES_TTL_MS = 60_000;
    /**
     * Сколько ждать, прежде чем винить сервер, а не связь: за это время ядро дважды повторит запрос
     * на подключение. В метро и лифте интернет то и дело пропадает на пару секунд.
     */
    private static final long LOST_LINK_MS = 3_000;
    private static final int FAKE_LOCAL = StrategyMemory.indexOf(Desync.FAKE_LOCAL);

    /** Сайт на одном из его адресов. */
    private static final class Node {
        /** Способ, который подбирается или подобран только для этого адреса; -1 — как у сайта. */
        int method = -1;
        /** Биты способов, которые здесь не сработали. */
        int tried;
        int failedMask;
        int failures;
        long failingSince;
    }

    private static final class Closed {
        long until;
        int times;
    }

    private final StrategyMemory strategies;
    private final Listener listener;
    private final Map<String, Node> nodes = limited();
    private final Map<Long, Closed> closed = limited();
    /** Сети хостингов, где соединения замирают после 16 КБ, и способ, который начать там первым. */
    private final Map<Integer, Integer> freezing = new HashMap<>();
    /** Когда последний раз ответил хоть какой-то сервер: значит, интернет в это время был. */
    private long lastAnswer = Long.MIN_VALUE;

    AddressMemory(StrategyMemory strategies, Listener listener) {
        this.strategies = strategies;
        this.listener = listener;
    }

    private static <K, V> Map<K, V> limited() {
        return new LinkedHashMap<K, V>(64, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<K, V> eldest) {
                return size() > SIZE;
            }
        };
    }

    private static long key(int ip, int port) {
        return (long) ip << 16 | port;
    }

    private Node node(String host, int ip) {
        String key = StrategyMemory.siteOf(host) + '|' + ip;
        Node n = nodes.get(key);
        if (n == null) nodes.put(key, n = new Node());
        return n;
    }

    /** Телефон сменил сеть. */
    void clear() {
        nodes.clear();
        closed.clear();
        freezing.clear();
        lastAnswer = Long.MIN_VALUE;
    }

    /** Адрес недавно признан закрытым: подключаться незачем. */
    boolean isClosed(int ip, int port, long now) {
        Closed c = closed.get(key(ip, port));
        return c != null && now < c.until;
    }

    private void close(int ip, int port, long now) {
        Closed c = closed.get(key(ip, port));
        if (c == null) closed.put(key(ip, port), c = new Closed());
        c.until = now + PAUSES_MS[Math.min(c.times++, PAUSES_MS.length - 1)];
        if (c.times > 1) listener.onClosed(ip); // один раз могло и показаться
    }

    /** Сервер не отвечает на подключение. Верим, только если другие серверы в это время отвечали. */
    boolean unreachable(int ip, int port, long since, long now) {
        if (lastAnswer <= since + LOST_LINK_MS) return false;
        close(ip, port, now);
        return true;
    }

    /** С какого способа начать. */
    int startFor(String host, int ip) {
        Node n = nodes.get(StrategyMemory.siteOf(host) + '|' + ip);
        if (n != null && n.method >= 0) return n.method;
        Integer cure = freezing.get(ip >>> 16);
        return cure != null && strategies.isNew(host) ? cure : strategies.startFor(host);
    }

    /** Способ не сработал. Возвращает следующий или {@link #CLOSED}. */
    int failed(String host, int ip, int port, int index, long now) {
        Node n = node(host, ip);
        if (n.method >= 0 && n.method != index) return n.method; // соседнее соединение уже впереди
        if (now - n.failingSince > FAILURES_TTL_MS) {
            n.failures = 0;
            n.failedMask = 0;
        }
        if ((n.failedMask & (1 << index)) == 0) {
            n.failedMask |= 1 << index;
            if (n.failures++ == 0) n.failingSince = now;
        }
        boolean works = strategies.isConfirmed(host);
        // Только свои серверы сервиса: на общих адресах вроде Cloudflare живут и другие сайты.
        if (StrategyMemory.ownServers(host) && lastAnswer > n.failingSince
                && (works || strategies.isConfirmed("youtube.com"))
                && n.failures >= (works ? ATTEMPTS : FIRST_ATTEMPTS)) {
            n.failures = 0; // список неудач остаётся: в следующий раз попробуем другие способы
            n.failedMask = 0;
            close(ip, port, now);
            return CLOSED;
        }
        if (!works) {
            n.method = -1;
            return strategies.failed(host, index);
        }
        n.tried |= 1 << index;
        n.method = strategies.another(host, n.tried);
        if (n.method < 0) {
            n.tried = 0;
            n.method = strategies.startFor(host);
        }
        return n.method;
    }

    /** Сервер ответил. */
    void worked(String host, int ip, int port, int index, long now) {
        lastAnswer = now;
        closed.remove(key(ip, port));
        Node n = node(host, ip);
        boolean exception = n.method == index && index != strategies.startFor(host)
                && strategies.workedSince(host, n.failingSince);
        n.failures = 0;
        n.failedMask = 0;
        n.tried = 0;
        if (exception) return; // на остальных адресах по-прежнему работает прежний способ
        n.method = -1;
        strategies.worked(host, index);
    }

    /** Ответил сервер, для которого способ не подбирался. */
    void answered(long now) {
        lastAnswer = now;
    }

    /** Соединение передало столько данных, что заморозка его точно не коснулась. */
    void proved(String host, int ip, int index) {
        if (freezing.containsKey(ip >>> 16)) freezing.put(ip >>> 16, index);
        if (node(host, ip).method != index) strategies.proved(host, index);
    }

    /** Соединение ответило, а потом замерло; см. {@link StrategyMemory#stalled}. */
    boolean stalled(String host, int ip, int index, int certainty) {
        if (certainty > 1) {
            // Фильтр душит соединения с хостингом, в которых не узнал разрешённого имени. Лечит это
            // подделка с таким именем, и нужна она всем сайтам в той же сети.
            freezing.putIfAbsent(ip >>> 16, FAKE_LOCAL);
            strategies.preferFakes(host);
        }
        Node n = node(host, ip);
        if (n.method != index) return strategies.stalled(host, index, certainty);
        n.tried |= 1 << index;
        n.method = strategies.another(host, n.tried);
        return true;
    }

    /** Сервер ответил, но пользоваться этим способом нельзя. */
    void reject(String host, int ip, int index) {
        Node n = node(host, ip);
        if (n.method == index) {
            n.tried |= 1 << index;
            n.method = strategies.another(host, n.tried);
        } else {
            strategies.reject(host, index);
        }
    }
}
