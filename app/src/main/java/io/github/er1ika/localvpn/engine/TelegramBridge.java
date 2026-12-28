package io.github.er1ika.localvpn.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Проводит Telegram через его же веб-вход, когда адреса датацентров закрыты.
 *
 * <p>Приложение Telegram подключается к датацентру напрямую, а провайдеры закрывают эти адреса
 * целиком, и маскировка тут бессильна. Но у каждого датацентра есть и второй вход — для Telegram в
 * браузере: {@code kwsN.web.telegram.org}, обычный HTTPS. Данные те же, меняется только упаковка,
 * поэтому перехваченное соединение можно перенаправить туда незаметно для приложения.
 *
 * <p>Запасной путь — домены посторонних людей за Cloudflare, которые передают соединение в Telegram;
 * пользователь может его выключить. Список и сам приём взяты из проекта
 * https://github.com/Flowseal/tg-ws-proxy (лицензия MIT). Без него в России часто не открыть ничего,
 * кроме датацентров 2 и 4: из адресов Telegram там отвечает единственный.
 *
 * <p>И этот единственный адрес теряет часть новых соединений, а лишние одновременные — все. Поэтому
 * подключаемся с перехлёстом ({@link Dialer}) и понемногу, а по одной потере о пути не судим.
 *
 * <p>Путь ищет один поток на датацентр, а соединения ждут его ответа, ничего не отправляя. Telegram
 * переподключается без остановки, и если бы каждое соединение искало само, сотни попыток в минуту
 * забили бы сеть и DNS для всех остальных приложений.
 */
final class TelegramBridge {
    /** Сколько ждать последнюю из попыток подключиться и через сколько начинать следующую. */
    private static final long CONNECT_TIMEOUT_MS = 2_000;
    private static final long REDIAL_MS = 250;
    private static final int WEB_ATTEMPTS = 5;
    private static final long WEB_GAP_MS = 500;
    /** Меньше: на тот же адрес уже идёт {@link Kind#WEB}. */
    private static final int FRONT_ATTEMPTS = 3;
    private static final int DIRECT_ATTEMPTS = 2;
    /** Сколько подключений к одному веб-входу могут идти одновременно. */
    private static final int PARALLEL_DIALS = 3;
    private static final long ANSWER_TIMEOUT_MS = 3_000;
    private static final long PROBE_TIMEOUT_MS = 4_000;
    /** Сколько не трогать путь, который не ответил; с каждым разом вдвое больше. */
    private static final long PAUSE_MS = 15_000;
    private static final long MAX_PAUSE_MS = 2 * 60_000;
    /** Сбои, случившиеся почти сразу друг за другом, — это один сбой: пропала связь. */
    private static final long SAME_FAILURE_MS = 250;
    /** Пауза после безуспешного поиска; с каждым разом вдвое больше. */
    private static final long RETRY_MS = 5_000;
    private static final long MAX_RETRY_MS = 30_000;
    private static final long REMEMBER_ADDRESS_MS = 10 * 60_000;
    /** Сколько запасных доменов пробовать за один поиск. */
    private static final int SPARE_ATTEMPTS = 4;
    private static final long SPARE_GAP_MS = 400;
    /** Сколько раз просить занятый домен в одном соединении. */
    private static final int UPGRADE_TRIES = 8;
    private static final int PARALLEL_SEARCHES = 4;
    /** Сколько соединений могут одновременно подключаться. На уже открытые не влияет. */
    private static final int PARALLEL_CONNECTS = 6;
    private static final int MAX_TUNNELS = 150;
    private static final int FAILURE_LIMIT = 4;
    /** Не искать путь заново чаще: сбои случаются и на исправном. */
    private static final long SEARCH_INTERVAL_MS = 5_000;
    /** Найденный путь подвёл так скоро, что проверке на нём веры больше нет. */
    private static final long FRESH_MS = 60_000;
    /** Как часто искать замену пути, который обрывается после первых килобайтов. */
    private static final long WEAK_RETRY_MS = 3 * 60_000;

    /**
     * Фильтр замораживает соединение после 16–20 КБ, поэтому путь проверяем таким же объёмом. Датацентр
     * отвечает только на один вопрос за раз, а ответ с упаковкой и заголовками занимает в сети около
     * 180 байтов. В сети с большой задержкой хватит и того, что успеет прийти за отведённое время.
     */
    private static final int QUESTIONS = 130;
    private static final long SERIES_MS = 12_000;
    private static final long FROZEN_MS = 2_500;
    /** Как часто смотреть, не ответил ли уже кто-нибудь. */
    private static final long LOOK_MS = 100;
    /** Умершее соединение обнаруживает ядро: столько ждёт подтверждения от сервера. */
    private static final int LOST_MS = 10_000;
    private static final int KEEPALIVE_S = 60;
    /** Сколько ещё способов маскировки попробовать, если соединение обрывается. */
    private static final int WEAK_ATTEMPTS = 8;

    /** Сколько держать соединение, открытое про запас. */
    private static final long READY_MS = 45_000;
    private static final long PREPARE_DELAY_MS = 500;

    /**
     * Чужое имя для ClientHello вместо имени Telegram: веб-вход отвечает на любое, а фильтр видит
     * обычный российский сайт. Имя то же, что в tg-ws-proxy.
     */
    private static final String FRONT = "sprinthost.ru";

    /** Веб-входы датацентров: адрес и имя. В DNS есть не все. */
    private static final String[][] ENTRANCES = {
        {"149.154.174.100", "kws1", "149.154.174.200", "zws1", "149.154.175.209", "pluto"},
        {"149.154.167.220", "kws2", "149.154.167.99", "kws2"},
        {"149.154.174.100", "kws3", "149.154.174.200", "zws3", "149.154.175.209", "aurora"},
        {"149.154.167.220", "kws4", "149.154.167.99", "kws4"},
        {"149.154.170.100", "kws5", "149.154.170.200", "zws5", "149.154.170.96", "flora"},
    };

    /**
     * Любой из этих адресов Cloudflare обслуживает и запасные домены. Пригодятся, если закрыт адрес из
     * DNS или сам DNS.
     */
    private static final String[] CLOUDFLARE = {
        "104.16.0.1", "104.18.20.20", "104.20.5.5", "162.159.128.233", "172.66.40.40",
        "188.114.96.1", "188.114.98.224",
    };
    private static final int CLOUDFLARE_ATTEMPTS = 2;

    /** Записаны так же, как в tg-ws-proxy: буквы сдвинуты на длину имени, а .com значит .co.uk. */
    private static final String[] SPARE_DOMAINS = {
        "virkgj", "vmmzovy", "mkuosckvso", "zaewayzmplad", "twdmbzcm", "awzwsldi", "clngqrflngqin",
        "tjacxbqtj", "bxaxtxmrw", "dmohrsgmohcrwb", "vwbmtmoi", "khgrre", "ulihssf", "tmhqsdqmfpmk",
        "xwuwoqbm", "orgcnunpj", "zhkuldz", "zypoljnslxa", "efabnxaowuzs", "zaftuzsftqdq",
    };

    enum Kind {
        /** Веб-вход самого Telegram. */
        WEB("telegram.org"),
        /** То же, но в ClientHello стоит {@link #FRONT}. */
        WEB_FRONT(null),
        /** Запасной домен без TLS: имена этих доменов в TLS местами блокируют, а местами — порт 80. */
        SPARE_HTTP(null),
        SPARE_TLS("cloudflare.com"),
        DIRECT(null);

        /** Имя, под которым запоминается способ маскировки. */
        final String site;

        Kind(String site) {
            this.site = site;
        }
    }

    /** Один из способов добраться до датацентра. */
    static final class Route {
        final Kind kind;
        final int number;
        /** Только для запасного пути. */
        final String domain;
        /** Номер сети, в которой путь выбран: выводы о нём не годятся для следующей. */
        private final int network;

        private Route(Kind kind, int number, String domain, int network) {
            this.kind = kind;
            this.number = number;
            this.domain = domain;
            this.network = network;
        }

        boolean isWeb() {
            return kind == Kind.WEB || kind == Kind.WEB_FRONT;
        }

        String host(boolean media) {
            if (isWeb()) return webHost(ENTRANCES[number - 1][1], media);
            return kind == Kind.DIRECT ? null : "kws" + number + "." + domain;
        }

        private static String webHost(String name, boolean media) {
            return name + (media ? "-1" : "") + ".web.telegram.org";
        }

        /** У датацентров с общим адресом входа путь закрывают сразу для всех. */
        private String name() {
            if (isWeb()) return kind + " " + ENTRANCES[number - 1][0];
            return kind + " " + (kind == Kind.DIRECT ? number : domain);
        }

        @Override
        public String toString() {
            return kind == Kind.DIRECT ? "напрямую" : kind + " " + host(false);
        }
    }

    /** Куда подключалось приложение. */
    static final class Target {
        final int ip;
        final int port;
        /** Отрицательный — адрес для загрузки файлов. */
        final int datacenter;

        Target(int ip, int port, int datacenter) {
            this.ip = ip;
            this.port = port;
            this.datacenter = datacenter;
        }

        static Target main(int datacenter) {
            return new Target(Telegram.mainAddress(datacenter), 443, datacenter);
        }
    }

    /** До сервера дошли, но ответа нет: похоже на фильтр, стоит попробовать другую маскировку. */
    private static final class Interference extends IOException {
        final int method;

        Interference(int method, IOException cause) {
            super(cause);
            this.method = method;
        }
    }

    /** Что известно о пути к датацентру. Доступ — под замком моста. */
    private static final class Search {
        final int number;
        Route found;
        /** Путь обрывается после первых килобайтов, но лучшего пока нет. */
        boolean weak;
        /** Путь начал подводить: заменим его первым же ответившим. */
        boolean doubted;
        long startedAt = -SEARCH_INTERVAL_MS;
        long foundAt;
        /** Идущий поиск или null. */
        Future<?> running;
        int failures;
        long retryAt;

        Search(int number) {
            this.number = number;
        }
    }

    enum Quality {
        /** Не отвечает. */
        NONE,
        /** Отвечает, но обрывается после первых килобайтов. */
        WEAK,
        GOOD
    }

    /** Соединение, открытое заранее: Telegram часто переподключается, и ждать ему не придётся. */
    private static final class Ready {
        final Route route;
        final TelegramLink link;

        Ready(Route route, TelegramLink link) {
            this.route = route;
            this.link = link;
        }
    }

    private static final class Addresses {
        final List<byte[]> list;
        final long until = VpnEngine.now() + REMEMBER_ADDRESS_MS;

        Addresses(List<byte[]> list) {
            this.list = list;
        }
    }

    final TelegramStats stats = new TelegramStats();
    private final EngineConfig config;
    private final DnsResolver resolver;
    private final SocketControl control;
    private final StrategyMemory strategies;
    private final List<String> spareDomains = new ArrayList<>();
    private final Map<String, Addresses> resolved = new ConcurrentHashMap<>();

    // Под замком моста; сбрасывается при смене сети.
    private volatile int network;
    private final Map<Integer, Search> searches = new HashMap<>();
    /** Неработающие пути и время, до которого их не стоит пробовать. */
    private final Map<String, Long> paused = new HashMap<>();
    /** Сколько раз подряд путь не ответил. */
    private final Map<String, Integer> strikes = new HashMap<>();
    private final Map<String, Integer> failures = new HashMap<>();
    private final Map<String, Long> failedAt = new HashMap<>();
    /** Пути, выдержавшие проверку объёмом: у датацентров с общим входом второй раз она не нужна. */
    private final java.util.Set<String> solid = new java.util.HashSet<>();
    /** Пути, на которых уже ответили настоящие соединения приложения. */
    private final java.util.Set<String> realWorked = new java.util.HashSet<>();
    /** Запасной путь, который ответил последним. */
    private Route bestSpare;
    /** Ключ — датацентр, как в {@link Target}. */
    private final Map<Integer, Ready> ready = new HashMap<>();
    /** Датацентр -> поколение сети, для которого начата подготовка. */
    private final Map<Integer, Integer> preparing = new HashMap<>();

    private final Semaphore connecting = new Semaphore(PARALLEL_CONNECTS);
    private final Map<Integer, Dialer.Pace> paces = new ConcurrentHashMap<>();
    /** Ключ — первый адрес веб-входа. */
    private final Map<String, Semaphore> dialing = new ConcurrentHashMap<>();
    private final List<byte[]> cloudflare = new ArrayList<>();
    private final AtomicInteger tunnels = new AtomicInteger();
    private final ScheduledExecutorService timer =
            Executors.newSingleThreadScheduledExecutor(TelegramBridge::thread);
    private final ExecutorService workers = Executors.newCachedThreadPool(TelegramBridge::thread);
    private final ExecutorService searchers =
            Executors.newCachedThreadPool(TelegramBridge::thread);
    /** Занят, пока датацентр ещё не ответил; проверка найденного пути другим не мешает. */
    private final Semaphore searching = new Semaphore(PARALLEL_SEARCHES);

    private static Thread thread(Runnable task) {
        return Threads.create(task, "telegram");
    }

    TelegramBridge(EngineConfig config, DnsResolver resolver, SocketControl control,
            StrategyMemory strategies) {
        this.config = config;
        this.resolver = resolver;
        this.control = control;
        this.strategies = strategies;
        for (String name : SPARE_DOMAINS) spareDomains.add(decode(name));
        Collections.shuffle(spareDomains); // чтобы не нагружать всем первый в списке
        for (String ip : CLOUDFLARE) cloudflare.add(Packets.intToBytes(EngineConfig.ipToInt(ip)));
        Collections.shuffle(cloudflare);
    }

    static String decode(String name) {
        StringBuilder result = new StringBuilder();
        for (char c : name.toCharArray()) {
            result.append((char) ('a' + Math.floorMod(c - 'a' - name.length(), 26)));
        }
        return result + ".co.uk";
    }

    /** Телефон сменил сеть: там могут быть закрыты другие адреса. */
    synchronized void reset() {
        network++;
        resolved.clear();
        // Поиски в прежней сети бесполезны и только задержали бы новые.
        for (Search s : searches.values()) if (s.running != null) s.running.cancel(true);
        searches.clear();
        paused.clear();
        solid.clear();
        realWorked.clear();
        strikes.clear();
        failures.clear();
        failedAt.clear();
        bestSpare = null;
        paces.clear();
        preparing.clear();
        closeReady();
    }

    private void closeReady() {
        for (Ready r : ready.values()) r.link.close();
        ready.clear();
    }

    synchronized void close() {
        timer.shutdownNow();
        preparing.clear();
        closeReady();
        searchers.shutdownNow();
        workers.shutdown(); // соединения закончатся сами, когда движок закроет свои концы
    }

    /** Начинает обслуживать соединение и возвращает его конец для движка. */
    SocketChannel open(int serverIp, int serverPort, int datacenter) throws IOException {
        int current = tunnels.incrementAndGet();
        if (current > MAX_TUNNELS) {
            tunnels.decrementAndGet();
            throw new IOException("слишком много соединений");
        }
        SocketChannel[] pair = null;
        boolean submitted = false;
        try {
            pair = pair();
            TelegramTunnel tunnel = new TelegramTunnel(this, pair[1],
                    new Target(serverIp, serverPort, datacenter));
            try {
                workers.execute(() -> {
                    try {
                        tunnel.run();
                    } finally {
                        tunnels.decrementAndGet();
                    }
                });
                submitted = true;
            } catch (RejectedExecutionException closed) {
                throw new IOException("Telegram остановлен", closed);
            }
            return pair[0];
        } finally {
            if (!submitted) {
                if (pair != null) {
                    VpnEngine.closeQuietly(pair[0]);
                    VpnEngine.closeQuietly(pair[1]);
                }
                tunnels.decrementAndGet();
            }
        }
    }

    /** Два связанных сокета внутри телефона. */
    private static SocketChannel[] pair() throws IOException {
        SocketChannel ours = null;
        SocketChannel other = null;
        try (ServerSocketChannel server = ServerSocketChannel.open()) {
            server.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), 0));
            ours = SocketChannel.open(server.getLocalAddress());
            while (true) {
                other = server.accept();
                // Порт на миг виден всем приложениям: чужое соединение не принимаем.
                if (other.getRemoteAddress().equals(ours.getLocalAddress())) {
                    prepare(ours);
                    prepare(other);
                    SocketChannel accepted = other;
                    other = null; // оба конца перешли вызывающему коду
                    return new SocketChannel[] {ours, accepted};
                }
                other.close();
                other = null;
            }
        } catch (IOException e) {
            if (other != null) VpnEngine.closeQuietly(other);
            if (ours != null) VpnEngine.closeQuietly(ours);
            throw e;
        }
    }

    private static void prepare(SocketChannel channel) throws IOException {
        channel.configureBlocking(false);
        channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
    }

    // ---- Поиск пути ----

    /**
     * Рабочий путь или null, если он ещё не найден. Не ждёт; при необходимости начинает поиск.
     *
     * @param avoid путь, который только что подвёл: пока ему ищут замену, лучше подождать её
     */
    synchronized Route route(int datacenter, Route avoid) {
        Search s = searches.computeIfAbsent(Math.abs(datacenter), Search::new);
        if ((s.found == null || s.weak) && VpnEngine.now() >= s.retryAt) start(s);
        return s.running != null && s.found == avoid ? null : s.found;
    }

    /** Ищет в стороне. Прежний путь, если он есть, пока остаётся: он может быть и исправен. */
    private void start(Search s) {
        long now = VpnEngine.now();
        if (s.running != null || now < s.startedAt + SEARCH_INTERVAL_MS || searchers.isShutdown()) {
            return;
        }
        s.startedAt = now;
        int current = network;
        s.running = searchers.submit(() -> {
            Found result = new Found();
            AtomicBoolean waiting = new AtomicBoolean();
            Runnable release = () -> {
                if (waiting.compareAndSet(true, false)) searching.release();
            };
            try {
                searching.acquire();
                waiting.set(true);
                search(s.number, current, result, route -> {
                    suggest(s, route);
                    release.run();
                });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                release.run();
                finished(s, result);
            }
        });
    }

    /** Путь ответил. Годен ли он для больших объёмов, ещё неизвестно, но ждать этого незачем. */
    private synchronized void suggest(Search s, Route route) {
        if ((s.found != null && !s.doubted) || route.network != network) return;
        s.found = route;
        s.doubted = false;
        s.foundAt = VpnEngine.now();
    }

    private synchronized void finished(Search s, Found result) {
        s.running = null;
        s.found = result.route;
        s.weak = result.weak;
        s.doubted = false;
        s.foundAt = VpnEngine.now();
        s.failures = result.route != null ? 0 : s.failures + 1;
        s.retryAt = result.route == null
                ? s.foundAt + Math.min(MAX_RETRY_MS, RETRY_MS << Math.min(s.failures - 1, 4))
                : result.weak ? s.foundAt + WEAK_RETRY_MS : 0;
    }

    private static final class Found {
        Route route;
        boolean weak;
    }

    /** Ищет путь в этом потоке. */
    Route searchNow(int number) {
        int current;
        synchronized (this) {
            current = network;
        }
        Found result = new Found();
        search(number, current, result, route -> {});
        return result.route;
    }

    /**
     * Пробует пути с нарастающей задержкой: лучший получает фору, но не задерживает остальные.
     * Останавливается на первом, который выдержал проверку объёмом.
     */
    private void search(int number, int current, Found result, Consumer<Route> answered) {
        List<Route> routes = new ArrayList<>();
        List<Long> delays = new ArrayList<>();
        plan(number, current, routes, delays);
        java.util.Set<Route> promising = ConcurrentHashMap.newKeySet();
        Consumer<Route> candidate = route -> {
            promising.add(route);
            answered.accept(route);
        };
        CompletionService<Quality> answers = new ExecutorCompletionService<>(workers);
        Map<Future<Quality>, Route> running = new HashMap<>();
        long started = VpnEngine.now();
        int next = 0;
        int waiting = 0;
        try {
            while (next < routes.size() || waiting > 0) {
                long wait = next < routes.size()
                        ? started + delays.get(next) - VpnEngine.now() : Long.MAX_VALUE;
                // Пока ответивший путь проверяется объёмом, остальные не трогаем.
                if (next < routes.size() && (waiting == 0 || (wait <= 0 && promising.isEmpty()))) {
                    Route route = routes.get(next++);
                    running.put(answers.submit(() -> probe(route, candidate)), route);
                    waiting++;
                    continue;
                }
                Future<Quality> done = answers.poll(
                        Math.max(LOOK_MS, Math.min(wait, CONNECT_TIMEOUT_MS)), TimeUnit.MILLISECONDS);
                if (done == null) continue;
                waiting--;
                promising.remove(running.get(done));
                Quality quality;
                try {
                    quality = done.get();
                } catch (ExecutionException e) {
                    continue; // считаем, что путь не ответил
                }
                if (quality == Quality.NONE || (quality == Quality.WEAK && result.route != null)) {
                    continue;
                }
                result.route = running.get(done);
                result.weak = quality == Quality.WEAK;
                if (!result.weak) return;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (RejectedExecutionException closed) {
            // Движок остановлен.
        } finally {
            for (Future<Quality> f : running.keySet()) f.cancel(true);
        }
    }

    /** Какие пути пробовать и через сколько миллисекунд от начала поиска. */
    synchronized void plan(int number, int current, List<Route> routes, List<Long> delays) {
        List<Route> all = new ArrayList<>();
        List<Long> times = new ArrayList<>();
        if (number <= ENTRANCES.length) {
            add(all, times, new Route(Kind.WEB, number, null, current), 0);
            add(all, times, new Route(Kind.WEB_FRONT, number, null, current), 1_000);
        }
        add(all, times, new Route(Kind.DIRECT, number, null, current), 2_000);
        if (config.telegramSpare) {
            long time = 1_000;
            if (bestSpare != null) {
                add(all, times, new Route(bestSpare.kind, number, bestSpare.domain, current), 300);
                time = 2_000;
            }
            int added = 0;
            for (String domain : spareDomains) {
                Route tls = new Route(Kind.SPARE_TLS, number, domain, current);
                Route http = new Route(Kind.SPARE_HTTP, number, domain, current);
                if (isPaused(http) && isPaused(tls)) continue;
                // Где-то закрыт порт 80, где-то имена в TLS: сразу пробуем и то и другое.
                boolean even = added % 2 == 0;
                add(all, times, even ? tls : http, time);
                add(all, times, even ? http : tls, time + SPARE_ATTEMPTS * SPARE_GAP_MS);
                time += SPARE_GAP_MS;
                if (++added == SPARE_ATTEMPTS) break;
            }
        }
        // Недавно не ответившие пропускаем, но если других нет, всё-таки пробуем.
        boolean any = false;
        for (Route r : all) any |= !isPaused(r);
        long first = -1;
        for (int i = 0; i < all.size(); i++) {
            if (any && isPaused(all.get(i))) continue;
            routes.add(all.get(i));
            if (first < 0) first = times.get(i);
            delays.add(times.get(i) - first); // если лучшие пути пропущены, остальным ждать некого
        }
    }

    /** Вставляет по порядку времени. */
    private static void add(List<Route> routes, List<Long> times, Route route, long time) {
        int at = times.size();
        while (at > 0 && times.get(at - 1) > time) at--;
        routes.add(at, route);
        times.add(at, time);
    }

    private boolean isPaused(Route route) {
        Long until = paused.get(route.name());
        return until != null && VpnEngine.now() < until;
    }

    private synchronized void pause(Route route) {
        // Прерванная проба ничего не говорит о пути.
        if (route.network == network && !Thread.currentThread().isInterrupted()) {
            int times = strikes.merge(route.name(), 1, Integer::sum);
            paused.put(route.name(), VpnEngine.now()
                    + Math.min(MAX_PAUSE_MS, PAUSE_MS << Math.min(times - 1, 4)));
        }
    }

    /**
     * Отвечает ли датацентр на этом пути и не обрывается ли соединение после первых килобайтов. Для
     * веб-входа перебирает все способы маскировки.
     *
     * @param answered вызывается сразу, как только пришёл первый ответ
     */
    Quality probe(Route route, Consumer<Route> answered) {
        String site = route.kind.site;
        boolean enough;
        synchronized (this) {
            enough = solid.contains(route.name());
        }
        int attempts = route.kind == Kind.WEB ? Desync.AUTO_ORDER.length
                : route.kind == Kind.DIRECT ? 1 : route.kind == Kind.SPARE_TLS ? 6 : 2;
        int method = methodFor(site);
        int weak = -1; // способ, с которым соединение отвечает, но обрывается
        boolean[] weakMethods = new boolean[Desync.AUTO_ORDER.length];
        boolean[] tried = new boolean[Desync.AUTO_ORDER.length];
        Quality best = Quality.NONE;
        for (int i = 0; i < attempts && !Thread.currentThread().isInterrupted(); i++) {
            tried[method] = true;
            Quality quality = Quality.NONE;
            try (TelegramLink link = open(route, Target.main(route.number), method)) {
                if (link.method >= 0) method = link.method; // способ мог оказаться запасным
                quality = ask(link, enough, () -> answered.accept(route));
                if (quality == Quality.NONE && weak < 0) break;
            } catch (Interference e) {
                if (Thread.currentThread().isInterrupted()) return Quality.NONE;
                method = e.method;
                if (weak < 0) {
                    if (site != null) {
                        method = strategies.failed(site, method);
                    } else {
                        // У этого пути нет общего имени сервиса: память способа не нужна,
                        // но следующий способ всё равно должен быть пробован.
                        do {
                            method++;
                        } while (method < tried.length && tried[method]);
                        if (method == tried.length) break;
                    }
                    continue;
                }
            } catch (IOException e) {
                break;
            }
            if (quality == Quality.GOOD) {
                best = quality;
                if (site != null) {
                    for (int m = 0; m < weakMethods.length; m++) {
                        if (weakMethods[m]) strategies.reject(site, m);
                    }
                    if (enough) strategies.worked(site, method);
                    else strategies.proved(site, method);
                }
                break;
            }
            if (quality == Quality.WEAK) {
                if (site != null) weakMethods[method] = true;
                if (weak < 0) {
                    best = quality;
                    if (site == null) break;
                    strategies.worked(site, method);
                    weak = method;
                    attempts = Math.min(attempts, i + 1 + WEAK_ATTEMPTS);
                }
            }
            // Остальные способы пробуем, не трогая память: соединения пока идут прежним.
            for (method = 0; method < tried.length && tried[method]; ) method++;
            if (method == tried.length) break;
        }
        if (Thread.currentThread().isInterrupted() && best == Quality.NONE) return best;
        if (best == Quality.NONE) {
            pause(route);
            return best;
        }
        synchronized (this) {
            if (route.network != network) return Quality.NONE;
            paused.remove(route.name());
            strikes.remove(route.name());
            failures.remove(route.name());
            if (best == Quality.GOOD) solid.add(route.name());
            if (route.domain != null && best == Quality.GOOD) bestSpare = route;
        }
        return best;
    }

    /**
     * Задаёт вопрос, на который датацентр отвечает без входа в аккаунт, а затем ещё много таких же.
     *
     * @param enough хватит и одного ответа
     */
    private static Quality ask(TelegramLink link, boolean enough, Runnable answered)
            throws IOException {
        Telegram.Quiz quiz = new Telegram.Quiz();
        link.queue(quiz.start, 0, quiz.start.length);
        long started = VpnEngine.now();
        if (!Telegram.isReply(quiz.start, answer(link, PROBE_TIMEOUT_MS))) return Quality.NONE;
        answered.run();
        if (enough) return Quality.GOOD;
        try {
            for (int i = 0; i < QUESTIONS && VpnEngine.now() - started < SERIES_MS; i++) {
                byte[] question = quiz.questions(1);
                link.queue(question, 0, question.length);
                if (answer(link, FROZEN_MS).length < Telegram.REPLY) return Quality.WEAK;
            }
            return Quality.GOOD;
        } catch (IOException e) {
            return Quality.WEAK;
        }
    }

    /** Ждёт ответ на один вопрос. Он короче обещанного, если соединение закрылось или молчит. */
    private static byte[] answer(TelegramLink link, long timeout) throws IOException {
        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        long deadline = VpnEngine.now() + timeout;
        while (true) {
            link.flush();
            byte[] data = link.receive();
            if (data == null) return reply.toByteArray();
            reply.write(data, 0, data.length);
            if (reply.size() >= Telegram.REPLY) return reply.toByteArray();
            if (data.length > 0) {
                // Не даём непрерывному потоку обойти таймаут и прерывание.
                if (VpnEngine.now() >= deadline || Thread.currentThread().isInterrupted()) {
                    return reply.toByteArray();
                }
                continue; // остаток мог уже прийти: сеть о нём не сообщит
            }
            boolean sent = link.flush(); // после чтения: в очереди мог появиться ответ на «пинг»
            long left = deadline - VpnEngine.now();
            if (left <= 0 || Thread.currentThread().isInterrupted()) return reply.toByteArray();
            link.key().interestOps(SelectionKey.OP_READ | (sent ? 0 : SelectionKey.OP_WRITE));
            link.selector.selectedKeys().clear();
            link.selector.select(left);
        }
    }

    // ---- Подключение ----

    /**
     * Соединение для приложения: готовое или новое. Новое блокирует поток, пока путь не откроется или
     * не станет ясно, что он закрыт.
     */
    TelegramLink connect(Route route, Target target) throws IOException {
        TelegramLink link = takeReady(route, target.datacenter);
        if (link == null) {
            try {
                connecting.acquire();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException(e);
            }
            try {
                link = open(route, target);
            } finally {
                connecting.release();
            }
        }
        prepare(route, target);
        return link;
    }

    private TelegramLink takeReady(Route route, int datacenter) {
        Ready r;
        synchronized (this) {
            r = ready.remove(datacenter);
        }
        if (r == null) return null;
        try {
            boolean current = r.route.name().equals(route.name())
                    && r.link.method == methodFor(route.kind.site);
            if (current && r.link.receive() == TelegramLink.NOTHING) return r.link;
        } catch (IOException e) {
            // Успело закрыться.
        }
        r.link.close();
        return null;
    }

    /** Открывает следующее соединение заранее. */
    void prepare(Route route, Target target) {
        if (route.kind == Kind.DIRECT) return;
        int key = target.datacenter;
        synchronized (this) {
            if (route.network != network || ready.containsKey(key) || preparing.containsKey(key)
                    || timer.isShutdown()) return;
            preparing.put(key, route.network);
        }
        try {
            timer.schedule(() -> {
                try {
                    workers.execute(() -> {
                        TelegramLink link = null;
                        try {
                            if (isPreparing(key, route) && !isBusy(route)) link = open(route, target);
                        } catch (IOException | RuntimeException e) {
                            // Обойдёмся: о сбоях пути сообщат настоящие соединения.
                        }
                        keep(key, route, link);
                    });
                } catch (RejectedExecutionException closed) {
                    keep(key, route, null);
                }
            }, PREPARE_DELAY_MS, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException closed) {
            keep(key, route, null);
        }
    }

    /** Не даёт отложенной задаче прежней сети открыть соединение уже после reset(). */
    private synchronized boolean isPreparing(int key, Route route) {
        Integer expected = preparing.get(key);
        return expected != null && expected == route.network && route.network == network
                && !timer.isShutdown();
    }

    private synchronized void keep(int key, Route route, TelegramLink link) {
        Integer expected = preparing.get(key);
        if (expected == null || expected != route.network) {
            if (link != null) link.close(); // подготовка уже началась заново или сеть сменилась
            return;
        }
        preparing.remove(key);
        if (link == null) return;
        if (route.network != network || timer.isShutdown()) {
            link.close();
            return;
        }
        Ready r = new Ready(route, link);
        try {
            timer.schedule(() -> {
                synchronized (this) {
                    if (ready.remove(key, r)) link.close();
                }
            }, READY_MS, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException closed) {
            link.close();
            return;
        }
        ready.put(key, r);
    }

    /** Для путей без общего имени сервиса память способа не используется. */
    private int methodFor(String site) {
        return site == null ? 0 : strategies.startFor(site);
    }

    /** Одна попытка подключиться этим путём, с тем способом маскировки, который запомнен. */
    private TelegramLink open(Route route, Target target) throws IOException {
        String site = route.kind.site;
        int method = methodFor(site);
        try {
            TelegramLink link = open(route, target, method);
            if (site != null) strategies.worked(site, link.method);
            return link;
        } catch (IOException first) {
            if (route.domain == null) throw first;
            int tried = 0;
            for (String other : spareDomains) {
                if (other.equals(route.domain)) continue;
                Route spare = new Route(route.kind, route.number, other, route.network);
                if (isPaused(spare)) continue;
                try {
                    TelegramLink link = open(spare, target, method);
                    if (site != null) strategies.worked(site, link.method);
                    return link;
                } catch (IOException ignored) {
                    if (++tried >= 2) break;
                }
            }
            throw first;
        }
    }

    private TelegramLink open(Route route, Target target, int method) throws IOException {
        Selector selector = Selector.open();
        try {
            return open(route, target, method, selector);
        } catch (IOException | RuntimeException e) {
            VpnEngine.closeQuietly(selector);
            throw e;
        }
    }

    private TelegramLink open(Route route, Target target, int index, Selector selector)
            throws IOException {
        if (route.kind == Kind.DIRECT) {
            return new TelegramLink.Direct(watched(Dialer.connect(Collections.nCopies(DIRECT_ATTEMPTS,
                    Packets.intToBytes(target.ip)), target.port, 2 * REDIAL_MS, CONNECT_TIMEOUT_MS)),
                    selector);
        }
        boolean media = target.datacenter < 0;
        String host = route.host(media);
        SocketChannel channel;
        if (route.isWeb()) {
            channel = dialWeb(route);
            host = webHost(route, channel, media);
        } else {
            channel = watched(Dialer.connect(addresses(host),
                    route.kind == Kind.SPARE_HTTP ? 80 : 443, REDIAL_MS, CONNECT_TIMEOUT_MS));
        }
        // Способ, выбранный вручную, подбирали для сайтов: здесь он может только помешать.
        Desync desync = Desync.AUTO_ORDER[index];
        Wire wire = null;
        int status;
        TelegramLink.Web link;
        try {
            if (route.kind == Kind.SPARE_HTTP) {
                wire = new PlainClient(channel, selector, desync, control);
            } else {
                TlsClient tls = new TlsClient(channel, selector, host,
                        route.kind == Kind.WEB_FRONT ? FRONT : null);
                wire = tls;
                tls.handshake(desync, control, ANSWER_TIMEOUT_MS);
            }
            link = new TelegramLink.Web(wire, selector, target.datacenter);
            status = link.upgrade(host, ANSWER_TIMEOUT_MS, route.isWeb() ? 1 : UPGRADE_TRIES);
            if (status != 101 && route.isWeb() && media) {
                status = link.upgrade(webHost(route, channel, false), ANSWER_TIMEOUT_MS, 1);
            }
        } catch (IOException e) {
            if (wire != null) wire.close();
            VpnEngine.closeQuietly(channel);
            throw new Interference(sentIndex(wire, index), e);
        }
        if (status == 101) {
            link.method = sentIndex(wire, index);
            return link;
        }
        link.close();
        IOException refused = new IOException("HTTP " + status);
        // Без TLS так отвечает и сам фильтр: страницей о блокировке. Но не кодом «сервер занят».
        throw route.kind == Kind.SPARE_HTTP && status < 500
                ? new Interference(sentIndex(wire, index), refused) : refused;
    }

    /** Индекс способа, которым реально ушло рукопожатие, или запрошенный, если не ушло. */
    private static int sentIndex(Wire wire, int requested) {
        int sent = wire == null || wire.sentMethod == null
                ? -1 : StrategyMemory.indexOf(wire.sentMethod);
        return sent >= 0 ? sent : requested;
    }

    /** Подключается к веб-входу. */
    private SocketChannel dialWeb(Route route) throws IOException {
        String[] doors = ENTRANCES[route.number - 1];
        List<byte[]> attempts = new ArrayList<>();
        int count = route.kind == Kind.WEB ? WEB_ATTEMPTS : FRONT_ATTEMPTS;
        for (int i = 0; i < count; i++) {
            attempts.add(Packets.intToBytes(EngineConfig.ipToInt(doors[i * 2 % doors.length])));
        }
        Semaphore gate = dialing.computeIfAbsent(doors[0], ip -> new Semaphore(PARALLEL_DIALS, true));
        try {
            gate.acquire();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
        try {
            return watched(Dialer.connect(attempts, 443, WEB_GAP_MS, CONNECT_TIMEOUT_MS,
                    ip -> paces.computeIfAbsent(Packets.readInt(ip, 0), i -> new Dialer.Pace())));
        } finally {
            gate.release();
        }
    }

    /** Ждут ли подключения другие соединения: тогда открывать что-то про запас не время. */
    private boolean isBusy(Route route) {
        Semaphore gate = route.isWeb() ? dialing.get(ENTRANCES[route.number - 1][0]) : null;
        return gate != null && gate.availablePermits() < PARALLEL_DIALS;
    }

    /** Имя того входа, который ответил: чужое имя он не примет. */
    private static String webHost(Route route, SocketChannel channel, boolean media)
            throws IOException {
        String ip = ((InetSocketAddress) channel.getRemoteAddress()).getAddress().getHostAddress();
        String[] doors = ENTRANCES[route.number - 1];
        int i = 0;
        while (i < doors.length - 2 && !doors[i].equals(ip)) i += 2;
        return Route.webHost(doors[i + 1], media);
    }

    /** Адреса запасного домена: из DNS и ещё пара других адресов Cloudflare. */
    private List<byte[]> addresses(String host) {
        int currentNetwork;
        Addresses known;
        synchronized (this) {
            currentNetwork = network;
            known = resolved.get(host);
        }
        if (known != null && VpnEngine.now() < known.until) return known.list;
        List<byte[]> result = new ArrayList<>();
        try {
            result.addAll(DnsMessage.addresses(resolver.resolve(DnsMessage.query(host))));
        } catch (IOException e) {
            // Обойдёмся известными.
        }
        boolean answered = !result.isEmpty();
        if (result.size() > 2) result = new ArrayList<>(result.subList(0, 2));
        result.addAll(cloudflare.subList(0, CLOUDFLARE_ATTEMPTS));
        if (answered) {
            synchronized (this) {
                // reset() мог очистить кэш, пока DNS запрашивался в прежней сети.
                if (currentNetwork == network) resolved.put(host, new Addresses(result));
            }
        }
        return result;
    }

    /** Просит ядро следить, жив ли сервер. */
    private SocketChannel watched(SocketChannel channel) {
        if (control != null) {
            try {
                control.detectLoss(channel, KEEPALIVE_S, LOST_MS);
            } catch (IOException e) {
                // Обойдёмся: приложение и само заметит, только позже.
            }
        }
        return channel;
    }

    // ---- Что выяснилось, пока соединение работало ----

    synchronized void answered(Route route) {
        failures.remove(route.name());
        realWorked.add(route.name());
    }

    /**
     * Путь не сработал. После нескольких неудач подряд ищем его заново, но пока пользуемся прежним:
     * часть соединений рвётся и на исправном пути, и останавливать из-за этого всё нельзя.
     *
     * @param certainty 2 — соединение не открылось или оборвалось, 1 — сервер просто молчал
     */
    synchronized void failed(Route route, int certainty) {
        failed(route, certainty, true);
    }

    /** Не удалось даже подключиться: маскировка тут ни при чём, а путь мог потерять соединение. */
    synchronized void unreachable(Route route) {
        failed(route, 2, false);
    }

    private void failed(Route route, int certainty, boolean reached) {
        if (route.network != network) return;
        long now = VpnEngine.now();
        Long last = failedAt.get(route.name());
        if (last != null && now - last < SAME_FAILURE_MS) return;
        failedAt.put(route.name(), now);
        boolean workedBefore = realWorked.contains(route.name());
        int limit = workedBefore ? FAILURE_LIMIT * 2 : FAILURE_LIMIT;
        if (failures.merge(route.name(), certainty, Integer::sum) < limit) return;
        failures.remove(route.name());
        solid.remove(route.name());
        boolean deceptive = false;
        for (Search s : searches.values()) {
            if (s.found == null || !s.found.name().equals(route.name())) continue;
            deceptive |= s.running == null && now - s.foundAt < FRESH_MS;
        }
        if (deceptive && reached && !workedBefore) { // проба прошла, а соединения не работают
            if (route.kind == Kind.WEB) {
                strategies.failed(route.kind.site, strategies.startFor(route.kind.site));
            } else {
                pause(route);
            }
        }
        for (Search s : searches.values()) {
            if (s.found == null || !s.found.name().equals(route.name())) continue;
            s.doubted = true;
            start(s);
        }
    }

    /** Загрузка замерла на полуслове. */
    void frozen(Route route, TelegramLink link) {
        String site = route.kind.site;
        if (site != null) {
            // Соединение могло быть открыто ещё прежним способом: новый тут ни при чём.
            if (strategies.startFor(site) != link.method) return;
            strategies.stalled(site, link.method, 2);
        }
        failed(route, 2);
    }

    /** Передано столько, что заморозка соединения не коснулась. */
    void proved(Route route, TelegramLink link) {
        String site = route.kind.site;
        if (site != null && strategies.startFor(site) == link.method) {
            strategies.proved(site, link.method);
        }
    }

    /** Способ, которым открыто соединение, уже признан негодным после проверки объёмом. */
    boolean isRejected(Route route, TelegramLink link) {
        String site = route.kind.site;
        return site != null && strategies.isRejected(site, link.method);
    }
}
