package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Подменяет закрытые адреса рабочими: у Meta (Instagram, Facebook, WhatsApp), YouTube, Discord и
 * сайтов Telegram — адресами тех же компаний, а у сайтов, закрытых для России, — {@link Relays}.
 *
 * <p>Провайдеры закрывают часть этих адресов целиком, и маскировка имени тут бессильна. Но серверы
 * этих компаний стоят по всему миру и взаимозаменяемы, а DNS выдаёт ближайшие. Неотвечающие из ответа
 * убираем, а если не ответил ни один, узнаём адреса, которые DNS выдал бы в других странах, и берём
 * самый быстрый. Это по-прежнему серверы самой компании: посредника нет, а подлинность, как обычно,
 * проверяет приложение по сертификату.
 *
 * <p>Видеосерверы YouTube (googlevideo.com) не взаимозаменяемы, ими занимается {@link AddressMemory}.
 */
public final class AddressFinder implements DnsResolver {
    private static final String[] DOMAINS = {
        "instagram.com", "cdninstagram.com", "threads.com", "threads.net", "facebook.com",
        "facebook.net", "fbcdn.net", "fbsbx.com", "whatsapp.com", "whatsapp.net",
    };
    /** Всё это отдаёт любой из общих серверов Google. */
    private static final String[] YOUTUBE_DOMAINS = {
        "youtube.com", "ytimg.com", "ggpht.com", "youtu.be", "youtube-nocookie.com",
        "youtubekids.com", "youtubei.googleapis.com", "youtube.googleapis.com",
        "jnn-pa.googleapis.com", "yt3.googleusercontent.com",
    };
    /** Их отдаёт любой из адресов Cloudflare, выделенных Discord. Серверы звонков сюда не входят. */
    private static final String[] DISCORD_DOMAINS = {
        "discord.com", "discordapp.com", "discordapp.net", "discord.media",
        "discordusercontent.com", "gateway.discord.gg",
    };
    /** Приглашения Discord используют те же серверы, но его голосовые поддомены — нет. */
    private static final Set<String> DISCORD_EXACT = Collections.singleton("discord.gg");
    /**
     * Все эти сайты Telegram отдаёт и адрес {@link Telegram#SPARE_WEBSITE}, а выданные DNS закрыты.
     * Список — как в файле hosts проекта https://github.com/Flowseal/zapret-discord-youtube.
     */
    private static final java.util.Set<String> TELEGRAM_SITES = new java.util.HashSet<>(Arrays.asList((
            "telegram.org t.me telegram.me telegram.dog telegram.space telesco.pe tg.dev "
            + "api.telegram.org core.telegram.org my.telegram.org desktop.telegram.org "
            + "macos.telegram.org td.telegram.org oauth.telegram.org oauth.tg.dev web.telegram.org "
            + "cdn.telesco.pe cdn1.telesco.pe cdn2.telesco.pe cdn3.telesco.pe cdn4.telesco.pe "
            + "cdn5.telesco.pe cdn6.telesco.pe kws2.web.telegram.org kws2-1.web.telegram.org "
            + "kws4.web.telegram.org kws4-1.web.telegram.org zws2.web.telegram.org "
            + "zws2-1.web.telegram.org zws4.web.telegram.org zws4-1.web.telegram.org "
            + "venus.web.telegram.org venus-1.web.telegram.org vesta.web.telegram.org "
            + "vesta-1.web.telegram.org").split(" ")));
    private static final String YOUTUBE = "www.youtube.com";
    private static final String DISCORD = "discord.com";
    private static final String INSTAGRAM = "scontent.cdninstagram.com";
    private static final String FACEBOOK_MEDIA = "scontent.xx.fbcdn.net";
    /** Эти имена обслуживают те же серверы, что и {@link #INSTAGRAM}. */
    private static final List<String> INSTAGRAM_HOSTS = Arrays.asList("instagram.com",
            "www.instagram.com", "i.instagram.com", "graph.instagram.com", "www.threads.com");

    /** По одной сети из разных стран: от имени этих сетей спрашиваем DNS. */
    private static final String[] NETWORKS = {
        "88.198.0.0", "83.0.0.0", "91.152.0.0", "78.64.0.0", "90.176.0.0", "80.108.0.0",
        "90.0.0.0", "81.2.69.0", "79.0.0.0", "78.160.0.0", "2.132.0.0", "145.97.0.0",
        "94.200.0.0", "126.0.0.0",
    };
    /** На случай, если Google DNS недоступен. */
    private static final Map<String, String[]> KNOWN = new HashMap<>();

    static {
        KNOWN.put(INSTAGRAM, new String[] {"57.144.244.192", "57.144.112.192", "57.144.254.192",
            "57.144.62.192", "157.240.0.63", "157.240.30.63", "31.13.84.52", "185.60.218.52"});
        KNOWN.put(FACEBOOK_MEDIA, new String[] {"57.144.244.128", "57.144.112.128",
            "57.144.254.128", "57.144.62.128", "157.240.0.6", "157.240.30.27", "185.60.218.24"});
        KNOWN.put(YOUTUBE, new String[] {"142.251.154.13", "142.251.147.6", "142.251.156.119",
            "142.251.150.4", "142.251.152.13", "142.251.145.6", "142.251.151.119", "172.217.113.4",
            "172.217.116.4", "172.217.119.4", "192.178.40.6", "192.178.41.6"});
        KNOWN.put(DISCORD, new String[] {"162.159.128.233", "162.159.129.233", "162.159.130.233",
            "162.159.133.234", "162.159.134.234", "162.159.135.232", "162.159.136.232",
            "162.159.137.232", "162.159.138.232"});
    }

    private static final int CONNECT_TIMEOUT_MS = 1_500;
    private static final long SEARCH_TIMEOUT_MS = 4_000;
    private static final long REMEMBER_MS = 5 * 60_000;
    private static final long REMEMBER_FAILURE_MS = 60_000;
    private static final long AVOID_MS = 10 * 60_000;
    /** Сколько после первого ответившего адреса ждать остальные. */
    private static final long GRACE_MS = 80;
    private static final int ANSWER_TTL_SECONDS = 300;

    /** Результат проверки и время, до которого ему можно верить. */
    private static final class Checked<T> {
        final T value;
        final long until;
        final long generation;

        Checked(T value, long lifetime, long generation) {
            this.value = value;
            this.generation = generation;
            until = VpnEngine.now() + lifetime;
        }

        boolean fresh(long expectedGeneration) {
            return generation == expectedGeneration && VpnEngine.now() < until;
        }
    }

    private final DnsResolver resolver;
    /** Должен учитывать сеть, от имени которой задан вопрос (EDNS Client Subnet). */
    private final DnsResolver worldwide;
    /** Посредники для сайтов, закрытых для России; null — пользователь их не хочет. */
    private final Relays relays;
    /** Проверка адреса отдельна от DNS, чтобы её можно было проверить без внешней сети. */
    interface Probe {
        boolean test(byte[] address) throws IOException;
    }

    private final Probe probe;
    private final Map<String, Checked<Boolean>> reachable = new ConcurrentHashMap<>();
    /** Рабочий адрес для имени; пустой массив — не нашёлся. */
    private final Map<String, Checked<byte[]>> found = new ConcurrentHashMap<>();
    /** Старые асинхронные probe-задачи не должны попадать в кэш новой сети. */
    private final AtomicLong generation = new AtomicLong();
    private final Map<String, Object> locks = new ConcurrentHashMap<>();
    private final ExecutorService workers = Executors.newCachedThreadPool(
            task -> Threads.create(task, "address"));

    public AddressFinder(DnsResolver resolver, Relays relays) {
        // Запасные адреса спрашиваем у Google с ECS-подсетями разных стран — так задумано (см. README):
        // выбранный DNS ради этих немногих имён не используется, остальные вопросы к Google не уходят.
        this(resolver, new DohResolver("https://8.8.8.8/dns-query", "https://8.8.4.4/dns-query"),
                relays);
    }

    public AddressFinder(DnsResolver resolver, DnsResolver worldwide, Relays relays) {
        this(resolver, worldwide, relays, AddressFinder::tcpConnect);
    }

    AddressFinder(DnsResolver resolver, DnsResolver worldwide, Relays relays, Probe probe) {
        this.resolver = resolver;
        this.worldwide = worldwide;
        this.relays = relays;
        this.probe = probe;
    }

    private static boolean tcpConnect(byte[] address) throws IOException {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(InetAddress.getByAddress(address), 443),
                    CONNECT_TIMEOUT_MS);
            return true;
        }
    }

    @Override
    public void reset() {
        generation.incrementAndGet();
        reachable.clear();
        found.clear();
        resolver.reset();
        if (worldwide != null && worldwide != resolver) worldwide.reset();
        if (relays != null) relays.reset();
    }

    @Override
    public void close() {
        workers.shutdownNow();
        resolver.close();
        if (worldwide != null && worldwide != resolver) worldwide.close();
        if (relays != null) relays.close();
    }

    @Override
    public void avoid(int ip) {
        byte[] address = Packets.intToBytes(ip);
        long ownGeneration = generation.get();
        String key = Arrays.toString(address);
        putIfNewer(reachable, key, new Checked<>(false, AVOID_MS, ownGeneration));
        found.values().removeIf(c -> c.generation == ownGeneration
                && Arrays.equals(c.value, address));
        resolver.avoid(ip);
    }

    @Override
    public byte[] resolve(byte[] query) throws IOException {
        long ownGeneration = generation.get();
        String host = DnsMessage.addressQuestion(query);
        if (host != null && TELEGRAM_SITES.contains(host)) {
            checkGeneration(ownGeneration);
            return answer(query, Collections.singletonList(
                    Packets.intToBytes(Telegram.SPARE_WEBSITE)));
        }
        if (host != null && relays != null && Relays.covers(host)) {
            List<byte[]> addresses = relay(query, ownGeneration);
            checkGeneration(ownGeneration);
            if (!addresses.isEmpty()) return answer(query, addresses);
        }
        if (host == null || !covers(host)) {
            byte[] response = resolver.resolve(query);
            checkGeneration(ownGeneration);
            return response;
        }
        String source = sourceFor(host);
        Checked<byte[]> known = found.get(source);
        if (known != null && known.fresh(ownGeneration) && known.value.length > 0) {
            return answer(query, withAlternatives(known.value, source, ownGeneration));
        }
        byte[] response = null;
        IOException failure = null;
        try {
            response = resolver.resolve(query);
            checkGeneration(ownGeneration);
            List<byte[]> addresses = DnsMessage.addresses(response);
            if (!addresses.isEmpty()) {
                List<byte[]> live = reachable(addresses, ownGeneration);
                checkGeneration(ownGeneration);
                if (!live.isEmpty()) return answer(query, live);
            }
        } catch (IOException e) {
            // Даже если DNS целиком закрыт, у YouTube и Discord есть известные адреса.
            // Для остальных покрытых сервисов попробуем ответ из других стран.
            failure = e;
        }
        byte[] other = findOther(source, ownGeneration);
        checkGeneration(ownGeneration);
        if (other.length > 0) return answer(query, withAlternatives(other, source, ownGeneration));
        if (response != null) return response;
        throw failure == null ? new IOException("DNS не дал адреса") : failure;
    }

    private void checkGeneration(long expected) throws IOException {
        if (generation.get() != expected) throw new IOException("сеть изменилась");
    }

    /** Отвечающие посредники; пусто — без них. */
    private List<byte[]> relay(byte[] query, long ownGeneration) {
        try {
            return reachable(DnsMessage.addresses(relays.resolve(query)), ownGeneration);
        } catch (IOException e) {
            return Collections.emptyList();
        }
    }

    private static byte[] answer(byte[] query, List<byte[]> addresses) {
        return DnsMessage.answer(query, addresses, ANSWER_TTL_SECONDS);
    }

    /**
     * Если обычный DNS мёртв, отдаём проверенные запасные адреса, исключая закрытые и
     * помеченные через {@link #avoid(int)}.
     */
    private List<byte[]> withAlternatives(byte[] first, String source, long ownGeneration) {
        List<byte[]> result = new ArrayList<>();
        result.add(first);
        if (!source.equals(YOUTUBE) && !source.equals(DISCORD)) return result;
        Set<String> seen = new LinkedHashSet<>();
        seen.add(Arrays.toString(first));
        for (String ip : KNOWN.getOrDefault(source, new String[0])) {
            byte[] candidate = ipBytes(ip);
            String key = Arrays.toString(candidate);
            Checked<Boolean> status = reachable.get(key);
            if (status != null && status.fresh(ownGeneration) && status.value && seen.add(key)) {
                result.add(candidate);
            }
            if (result.size() == 4) break;
        }
        return result;
    }

    static boolean covers(String host) {
        return belongs(host, DOMAINS) || belongs(host, YOUTUBE_DOMAINS)
                || belongs(host, DISCORD_DOMAINS) || DISCORD_EXACT.contains(host);
    }

    private static boolean belongs(String host, String[] domains) {
        for (String domain : domains) {
            if (host.equals(domain) || host.endsWith("." + domain)) return true;
        }
        return false;
    }

    /**
     * Имя, по которому искать замену. Имена вроде scontent-arn2-1 привязаны к одному месту, и DNS
     * отвечает на них одинаково из любой страны, поэтому спрашиваем про общее имя тех же серверов.
     */
    static String sourceFor(String host) {
        if (belongs(host, YOUTUBE_DOMAINS)) return YOUTUBE;
        if (belongs(host, DISCORD_DOMAINS) || DISCORD_EXACT.contains(host)) return DISCORD;
        if (host.endsWith(".cdninstagram.com") || INSTAGRAM_HOSTS.contains(host)) return INSTAGRAM;
        return host.endsWith(".fbcdn.net") ? FACEBOOK_MEDIA : host;
    }

    /** Ищет одновременно только один поток на каждый сервис: остальным нужен тот же ответ. */
    private byte[] findOther(String source, long ownGeneration) {
        synchronized (locks.computeIfAbsent(source, k -> new Object())) {
            if (generation.get() != ownGeneration) return new byte[0];
            Checked<byte[]> known = found.get(source);
            if (known != null && known.fresh(ownGeneration)) return known.value;
            List<byte[]> spare = new ArrayList<>();
            for (String ip : KNOWN.getOrDefault(source, new String[0])) spare.add(ipBytes(ip));
            // Эти серверы известны заранее, и спрашивать о них весь мир обычно незачем.
            boolean spareFirst = source.equals(YOUTUBE) || source.equals(DISCORD);
            byte[] address = first(reachable(spareFirst ? spare : worldwide(source), ownGeneration));
            if (address == null) {
                address = first(reachable(spareFirst ? worldwide(source) : spare, ownGeneration));
            }
            if (generation.get() != ownGeneration) return new byte[0];
            boolean success = address != null;
            putIfNewer(found, source, new Checked<>(success ? address : new byte[0],
                    success ? REMEMBER_MS : REMEMBER_FAILURE_MS, ownGeneration));
            return success ? address : new byte[0];
        }
    }

    /** Адреса, которые DNS выдаёт в разных странах; пусто, если искать их незачем. */
    private List<byte[]> worldwide(String host) {
        if (worldwide == null) return Collections.emptyList();
        CompletionService<List<byte[]>> answers = new ExecutorCompletionService<>(workers);
        for (String network : NETWORKS) {
            byte[] query = DnsMessage.query(host, ipBytes(network));
            answers.submit(() -> DnsMessage.addresses(worldwide.resolve(query)));
        }
        List<byte[]> result = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        long deadline = VpnEngine.now() + SEARCH_TIMEOUT_MS;
        for (int i = 0; i < NETWORKS.length; i++) {
            List<byte[]> addresses = next(answers, deadline);
            if (addresses == null) continue;
            for (byte[] a : addresses) if (seen.add(Arrays.toString(a))) result.add(a);
        }
        return result;
    }

    private static byte[] first(List<byte[]> addresses) {
        return addresses.isEmpty() ? null : addresses.get(0);
    }

    /**
     * Подключается ко всем сразу и возвращает ответившие, начиная с самого быстрого. Отстающих почти
     * не ждёт, но их результат пригодится в следующий раз.
     */
    private List<byte[]> reachable(Collection<byte[]> addresses, long ownGeneration) {
        List<byte[]> live = new ArrayList<>();
        List<byte[]> unknown = new ArrayList<>();
        for (byte[] address : addresses) {
            Checked<Boolean> c = reachable.get(Arrays.toString(address));
            if (c == null || !c.fresh(ownGeneration)) unknown.add(address);
            else if (c.value) live.add(address);
        }
        CompletionService<byte[]> attempts = new ExecutorCompletionService<>(workers);
        for (byte[] address : unknown) {
            attempts.submit(() -> {
                boolean ok = false;
                try {
                    ok = probe.test(address);
                } catch (IOException unavailable) {
                    // Адрес не отвечает; кэш ниже не будет дёргать его снова.
                } finally {
                    putIfNewer(reachable, Arrays.toString(address),
                            new Checked<>(ok, ok ? REMEMBER_MS : REMEMBER_FAILURE_MS,
                                    ownGeneration));
                }
                return ok ? address : null;
            });
        }
        long deadline = VpnEngine.now() + (live.isEmpty() ? CONNECT_TIMEOUT_MS + 500 : 0);
        for (int i = 0; i < unknown.size(); i++) {
            byte[] address = next(attempts, deadline);
            if (address == null) continue;
            if (live.isEmpty()) deadline = Math.min(deadline, VpnEngine.now() + GRACE_MS);
            live.add(address);
        }
        return live;
    }

    /** Не даём завершившейся задаче прежней сети перезаписать результат новой. */
    private <T> void putIfNewer(Map<String, Checked<T>> map, String key, Checked<T> value) {
        map.compute(key, (k, existing) -> {
            if (generation.get() != value.generation) return existing; // reset уже очистил кэш
            return existing != null && existing.generation > value.generation ? existing : value;
        });
    }

    /** Следующий готовый результат; null — попытка не удалась или время вышло. */
    private static <T> T next(CompletionService<T> source, long deadline) {
        try {
            Future<T> f = source.poll(Math.max(0, deadline - VpnEngine.now()), TimeUnit.MILLISECONDS);
            return f == null ? null : f.get();
        } catch (ExecutionException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    private static byte[] ipBytes(String literal) {
        return Packets.intToBytes(EngineConfig.ipToInt(literal));
    }
}
