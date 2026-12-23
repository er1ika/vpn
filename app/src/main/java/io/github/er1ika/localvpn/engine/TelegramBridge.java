package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Проводит Telegram через его же веб-вход, когда адреса датацентров закрыты.
 *
 * <p>Приложение Telegram подключается к датацентру напрямую, а провайдеры закрывают эти адреса
 * целиком, и маскировка тут бессильна. Но у каждого датацентра есть и второй вход — для Telegram в
 * браузере: {@code kwsN.web.telegram.org}, обычный HTTPS. Данные те же, меняется только упаковка,
 * поэтому перехваченное соединение можно перенаправить туда незаметно для приложения.
 *
 * <p>Запасной путь выключен, пока его не включит пользователь: это домены посторонних людей за
 * Cloudflare, которые передают соединение в Telegram. Список и сам приём взяты из проекта
 * https://github.com/Flowseal/tg-ws-proxy (лицензия MIT).
 */
final class TelegramBridge {
    static final int CONNECT_TIMEOUT_MS = 2_500;
    private static final long ANSWER_TIMEOUT_MS = 3_000;
    /** Сколько искать способ маскировки в одном соединении: дольше Telegram не ждёт. */
    private static final long SEARCH_MS = 6_000;
    private static final long PAUSE_MS = 2 * 60_000;
    private static final int SPARE_ATTEMPTS = 3;

    /** Адреса веб-входа. У DC2 и DC4 их два: в DNS есть только второй. */
    private static final String[][] ENTRANCES = {
        {"149.154.174.100"},
        {"149.154.167.220", "149.154.167.99"},
        {"149.154.174.100"},
        {"149.154.167.220", "149.154.167.99"},
        {"149.154.170.100"},
    };

    /** Записаны так же, как в tg-ws-proxy: буквы сдвинуты на длину имени, а .com значит .co.uk. */
    private static final String[] SPARE_DOMAINS = {
        "virkgj", "vmmzovy", "mkuosckvso", "zaewayzmplad", "twdmbzcm", "awzwsldi", "clngqrflngqin",
        "tjacxbqtj", "bxaxtxmrw", "dmohrsgmohcrwb", "vwbmtmoi", "khgrre", "ulihssf", "tmhqsdqmfpmk",
        "xwuwoqbm", "orgcnunpj", "zhkuldz", "zypoljnslxa", "efabnxaowuzs", "zaftuzsftqdq",
    };

    /** Один из способов добраться до датацентра. */
    static final class Route {
        /** null — напрямую, без веб-входа. */
        final String host;
        /** Пустой — узнать через DNS. */
        final List<byte[]> addresses;
        final int port;
        /** Номер датацентра для заголовка; 0 — не нужен. */
        final int datacenter;
        /** Имя, под которым запоминается способ маскировки. */
        final String site;
        /** Номер сети, в которой путь выбран: выводы о нём не годятся для следующей. */
        private final int network;

        private Route(String host, List<byte[]> addresses, int port, int datacenter, String site,
                int network) {
            this.host = host;
            this.addresses = addresses;
            this.port = port;
            this.datacenter = datacenter;
            this.site = site;
            this.network = network;
        }

        @Override
        public String toString() {
            return host == null ? "напрямую" : host;
        }
    }

    private final EngineConfig config;
    private final DnsResolver resolver;
    private final SocketControl control;
    private final StrategyMemory strategies;
    private final List<String> spareDomains = new ArrayList<>();
    /** Запасной домен, который ответил последним, — отдельно для каждого датацентра. */
    private final Map<Integer, String> bestSpare = new ConcurrentHashMap<>();
    /** Неработающие пути и время, до которого их не стоит пробовать. */
    private final Map<String, Long> paused = new ConcurrentHashMap<>();
    private final Map<String, Integer> failures = new ConcurrentHashMap<>();
    private volatile int network; // меняет только поток движка
    private final Map<String, Boolean> answered = new ConcurrentHashMap<>();
    private final ExecutorService workers = Executors.newCachedThreadPool(task -> {
        Thread t = new Thread(task, "telegram");
        t.setDaemon(true);
        return t;
    });

    TelegramBridge(EngineConfig config, DnsResolver resolver, SocketControl control,
            StrategyMemory strategies) {
        this.config = config;
        this.resolver = resolver;
        this.control = control;
        this.strategies = strategies;
        for (String name : SPARE_DOMAINS) spareDomains.add(decode(name));
        Collections.shuffle(spareDomains); // чтобы не нагружать всем первый в списке
    }

    static String decode(String name) {
        StringBuilder result = new StringBuilder();
        for (char c : name.toCharArray()) {
            result.append((char) ('a' + Math.floorMod(c - 'a' - name.length(), 26)));
        }
        return result + ".co.uk";
    }

    /** Телефон сменил сеть: там могут быть закрыты другие адреса. */
    void reset() {
        network++;
        paused.clear();
        failures.clear();
        answered.clear();
        bestSpare.clear();
    }

    void close() {
        workers.shutdown(); // потоки закончатся сами, когда движок закроет соединения
    }

    /** Начинает обслуживать соединение и возвращает его конец для движка. */
    SocketChannel open(int serverIp, int serverPort, int datacenter) throws IOException {
        SocketChannel[] pair = pair();
        workers.execute(new TelegramTunnel(this, pair[1], routes(serverIp, serverPort, datacenter)));
        return pair[0];
    }

    /** Два связанных сокета внутри телефона. */
    private static SocketChannel[] pair() throws IOException {
        SocketChannel ours = null;
        try (ServerSocketChannel server = ServerSocketChannel.open()) {
            server.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), 0));
            ours = SocketChannel.open(server.getLocalAddress());
            while (true) {
                SocketChannel other = server.accept();
                // Порт на миг виден всем приложениям: чужое соединение не принимаем.
                if (other.getRemoteAddress().equals(ours.getLocalAddress())) {
                    prepare(ours);
                    prepare(other);
                    return new SocketChannel[] {ours, other};
                }
                other.close();
            }
        } catch (IOException e) {
            if (ours != null) VpnEngine.closeQuietly(ours);
            throw e;
        }
    }

    private static void prepare(SocketChannel channel) throws IOException {
        channel.configureBlocking(false);
        channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
    }

    /** Пути до датацентра в том порядке, в котором их стоит пробовать. */
    List<Route> routes(int serverIp, int serverPort, int datacenter) {
        int number = Math.abs(datacenter);
        List<Route> all = new ArrayList<>();
        if (number <= ENTRANCES.length) {
            List<byte[]> addresses = new ArrayList<>();
            for (String ip : ENTRANCES[number - 1]) addresses.add(ipBytes(ip));
            all.add(new Route("kws" + number + (datacenter < 0 ? "-1" : "") + ".web.telegram.org",
                    addresses, 443, 0, "telegram.org", network));
        }
        if (config.telegramSpare) {
            List<String> domains = new ArrayList<>(spareDomains);
            String best = bestSpare.get(number);
            if (best != null) {
                domains.remove(best);
                domains.add(0, best);
            }
            int added = 0;
            for (String domain : domains) {
                String host = "kws" + number + "." + domain;
                if (isPaused(host)) continue;
                all.add(new Route(host, Collections.emptyList(), 443, datacenter,
                        "cloudflare.telegram", network));
                if (++added == SPARE_ATTEMPTS) break;
            }
        }
        all.add(new Route(null, Collections.singletonList(Packets.intToBytes(serverIp)), serverPort, 0,
                null, network));
        // Недавно не ответившие — в конец: совсем отказываться от них нельзя, вдруг других нет.
        List<Route> result = new ArrayList<>();
        for (Route r : all) if (!isPaused(name(r))) result.add(r);
        for (Route r : all) if (isPaused(name(r))) result.add(r);
        return result;
    }

    /** Адреса одного входа закрывают вместе, поэтому kws4 и kws4-1 — один и тот же путь. */
    private static String name(Route route) {
        if (route.host == null) return Arrays.toString(route.addresses.get(0)) + route.port;
        return route.host.replace("-1.", ".");
    }

    private boolean isPaused(String name) {
        Long until = paused.get(name);
        return until != null && VpnEngine.now() < until;
    }

    private void pause(Route route) {
        if (route.network != network) return;
        paused.put(name(route), VpnEngine.now() + PAUSE_MS);
        failures.remove(name(route));
    }

    /** Блокирует поток, пока путь не откроется или не станет ясно, что он закрыт. */
    TelegramLink connect(Route route, Selector selector) throws IOException {
        long deadline = VpnEngine.now() + SEARCH_MS;
        while (true) {
            SocketChannel channel;
            try {
                channel = connectAny(addresses(route), route.port);
            } catch (IOException e) {
                pause(route);
                throw e;
            }
            if (route.host == null) return new TelegramLink.Direct(channel, selector);
            boolean auto = config.desync == null;
            int index = auto ? strategies.startFor(route.site) : 0;
            Desync desync = auto ? Desync.AUTO_ORDER[index] : config.desync;
            TelegramLink.Web link = null;
            int status;
            try {
                TlsClient tls = new TlsClient(channel, selector, route.host);
                link = new TelegramLink.Web(tls, route.datacenter);
                tls.handshake(desync, control, ANSWER_TIMEOUT_MS);
                status = link.upgrade(route.host, ANSWER_TIMEOUT_MS);
            } catch (IOException e) {
                if (link != null) link.close();
                VpnEngine.closeQuietly(channel);
                if (!auto) {
                    pause(route);
                    throw e;
                }
                // Параллельные соединения пробуют один и тот же способ: считаем его один раз.
                boolean first = strategies.startFor(route.site) == index;
                strategies.failed(route.site, index);
                if (first && failures.merge(name(route), 1, Integer::sum)
                        >= Desync.AUTO_ORDER.length) {
                    pause(route);
                    throw e;
                }
                if (VpnEngine.now() >= deadline || Thread.currentThread().isInterrupted()) throw e;
                continue;
            }
            if (auto) strategies.worked(route.site, index);
            failures.remove(name(route));
            if (status == 101) return link;
            link.close();
            pause(route);
            throw new IOException("HTTP " + status);
        }
    }

    private List<byte[]> addresses(Route route) throws IOException {
        if (!route.addresses.isEmpty()) return route.addresses;
        List<byte[]> found = DnsMessage.addresses(resolver.resolve(DnsMessage.query(route.host)));
        if (found.isEmpty()) throw new IOException("нет адреса " + route.host);
        return found;
    }

    /** Подключается ко всем адресам сразу и оставляет ответивший первым. */
    private static SocketChannel connectAny(List<byte[]> addresses, int port) throws IOException {
        List<SocketChannel> attempts = new ArrayList<>();
        SocketChannel winner = null;
        try (Selector selector = Selector.open()) {
            int waiting = 0;
            for (byte[] address : addresses) {
                SocketChannel c = SocketChannel.open();
                attempts.add(c);
                prepare(c);
                c.register(selector, SelectionKey.OP_CONNECT);
                try {
                    if (c.connect(new InetSocketAddress(InetAddress.getByAddress(address), port))) {
                        winner = c;
                        break;
                    }
                    waiting++;
                } catch (IOException unreachable) {
                    c.close();
                }
            }
            long deadline = VpnEngine.now() + CONNECT_TIMEOUT_MS;
            for (long left; winner == null && waiting > 0
                    && (left = deadline - VpnEngine.now()) > 0; ) {
                if (selector.select(left) == 0 && Thread.currentThread().isInterrupted()) break;
                for (SelectionKey key : selector.selectedKeys()) {
                    SocketChannel c = (SocketChannel) key.channel();
                    try {
                        if (winner == null && c.finishConnect()) winner = c;
                    } catch (IOException refused) {
                        c.close();
                        waiting--;
                    }
                }
                selector.selectedKeys().clear();
            }
        } finally {
            for (SocketChannel c : attempts) if (c != winner) VpnEngine.closeQuietly(c);
        }
        if (winner == null) throw new IOException("адрес недоступен");
        return winner;
    }

    // ---- Что выяснилось, пока соединение работало ----

    void answered(Route route) {
        answered.put(name(route), true);
        if (route.datacenter != 0) {
            bestSpare.put(Math.abs(route.datacenter), route.host.substring(route.host.indexOf('.') + 1));
        }
    }

    /** Соединение открылось, но данные до Telegram не доходят. */
    void silent(Route route) {
        // Путь, который уже отвечал, скорее всего исправен: приложению могло быть просто нечего ждать.
        if (!answered.containsKey(name(route))) pause(route);
    }

    /** Загрузка замерла на полуслове. */
    void frozen(Route route) {
        if (route.host != null && config.desync == null) {
            strategies.stalled(route.site, strategies.startFor(route.site), 2);
        }
    }

    /** Передано столько, что заморозка соединения не коснулась. */
    void proved(Route route) {
        if (route.host != null && config.desync == null) {
            strategies.proved(route.site, strategies.startFor(route.site));
        }
    }

    private static byte[] ipBytes(String literal) {
        return Packets.intToBytes(EngineConfig.ipToInt(literal));
    }
}
