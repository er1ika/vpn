package io.github.er1ika.localvpn.engine;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** Проверяет, какие датацентры Telegram отвечают в этой сети, — теми же путями, что и сам VPN. */
public final class TelegramProbe {
    public enum Way { WEB, SPARE, DIRECT, CLOSED }

    /** Начинаем со второго: узнанное о нём ускоряет проверку остальных. */
    private static final int[] DATACENTERS = {2, 1, 3, 4, 5, Telegram.MEDIA_DATACENTER};
    private static final int PARALLEL = 3;

    private TelegramProbe() {}

    /** Блокирует поток; прерывание останавливает проверку. Ключ — номер датацентра. */
    public static Map<Integer, Way> check(EngineConfig config, DnsResolver resolver,
            SocketControl control, StrategyStore store) throws InterruptedException {
        StrategyMemory strategies = new StrategyMemory(store);
        strategies.reload();
        TelegramBridge bridge = new TelegramBridge(config, resolver, control, strategies);
        try {
            return check(bridge);
        } finally {
            bridge.close();
        }
    }

    static Map<Integer, Way> check(TelegramBridge bridge) throws InterruptedException {
        ExecutorService workers = Executors.newFixedThreadPool(PARALLEL);
        try {
            Map<Integer, Way> result = new TreeMap<>();
            List<Future<Way>> answers = new ArrayList<>();
            for (int dc : DATACENTERS) {
                answers.add(workers.submit(() -> way(bridge.searchNow(dc))));
                if (answers.size() == 1) result.put(dc, get(answers.get(0)));
            }
            for (int i = 1; i < DATACENTERS.length; i++) {
                result.put(DATACENTERS[i], get(answers.get(i)));
            }
            return result;
        } finally {
            workers.shutdownNow();
        }
    }

    private static Way get(Future<Way> answer) throws InterruptedException {
        try {
            return answer.get();
        } catch (ExecutionException e) {
            return Way.CLOSED;
        }
    }

    private static Way way(TelegramBridge.Route route) {
        if (route == null) return Way.CLOSED;
        switch (route.kind) {
            case WEB:
            case WEB_FRONT: return Way.WEB;
            case DIRECT: return Way.DIRECT;
            default: return Way.SPARE;
        }
    }

    private static String describe(TelegramBridge.Quality quality) {
        switch (quality) {
            case GOOD: return "отвечает";
            case WEAK: return "обрывается";
            default: return "молчит";
        }
    }

    /** Отчёт о путях каждого вида, для разработки. */
    public static List<String> report(EngineConfig config, DnsResolver resolver,
            StrategyStore store) {
        List<String> lines = new ArrayList<>();
        for (int dc : DATACENTERS) {
            TelegramBridge bridge = new TelegramBridge(config, resolver, null,
                    new StrategyMemory(store));
            List<TelegramBridge.Route> routes = new ArrayList<>();
            bridge.plan(dc, 0, routes, new ArrayList<>());
            java.util.Set<TelegramBridge.Kind> kinds = new java.util.HashSet<>();
            for (TelegramBridge.Route route : routes) {
                if (!kinds.add(route.kind)) continue; // иначе отчёт идёт четверть часа
                long started = VpnEngine.now();
                lines.add("DC" + dc + " " + route + ": " + describe(bridge.probe(route, r -> {}))
                        + ", мс: " + (VpnEngine.now() - started));
            }
            bridge.close();
        }
        return lines;
    }
}
