package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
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

/**
 * Подменяет заблокированные адреса серверов Meta (Instagram, Facebook, WhatsApp) рабочими.
 *
 * <p>Провайдеры закрывают часть этих адресов целиком, и маскировка имени тут бессильна. Но серверы
 * Meta стоят по всему миру и взаимозаменяемы, а DNS выдаёт ближайший. Если он не отвечает, узнаём
 * адреса, которые DNS выдал бы в других странах, и берём тот, что ответил первым. Это по-прежнему
 * серверы самой Meta: посредника нет, а подлинность, как обычно, проверяет приложение по сертификату.
 */
public final class AddressFinder implements DnsResolver {
    private static final String[] DOMAINS = {
        "instagram.com", "cdninstagram.com", "threads.com", "threads.net", "facebook.com",
        "facebook.net", "fbcdn.net", "fbsbx.com", "whatsapp.com", "whatsapp.net",
    };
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
    }

    private static final int CONNECT_TIMEOUT_MS = 1_500;
    private static final long SEARCH_TIMEOUT_MS = 4_000;
    private static final long REMEMBER_MS = 5 * 60_000;
    private static final long REMEMBER_FAILURE_MS = 60_000;
    private static final int ANSWER_TTL_SECONDS = 300;

    /** Результат проверки и время, до которого ему можно верить. */
    private static final class Checked<T> {
        final T value;
        final long until;

        Checked(T value, long lifetime) {
            this.value = value;
            until = VpnEngine.now() + lifetime;
        }

        boolean fresh() {
            return VpnEngine.now() < until;
        }
    }

    private final DnsResolver resolver;
    /** Должен учитывать сеть, от имени которой задан вопрос (EDNS Client Subnet). */
    private final DnsResolver worldwide;
    private final Map<String, Checked<Boolean>> reachable = new ConcurrentHashMap<>();
    /** Рабочий адрес для имени; пустой массив — не нашёлся. */
    private final Map<String, Checked<byte[]>> found = new ConcurrentHashMap<>();
    private final ExecutorService workers = Executors.newCachedThreadPool(task -> {
        Thread t = new Thread(task, "address");
        t.setDaemon(true);
        return t;
    });

    public AddressFinder(DnsResolver resolver) {
        this(resolver, new DohResolver("https://8.8.8.8/dns-query", "https://8.8.4.4/dns-query"));
    }

    public AddressFinder(DnsResolver resolver, DnsResolver worldwide) {
        this.resolver = resolver;
        this.worldwide = worldwide;
    }

    @Override
    public void reset() {
        resolver.reset();
        reachable.clear();
        found.clear();
    }

    @Override
    public byte[] resolve(byte[] query) throws IOException {
        String host = DnsMessage.addressQuestion(query);
        if (host == null || !covers(host)) return resolver.resolve(query);
        String source = sourceFor(host);
        Checked<byte[]> known = found.get(source);
        if (known != null && known.fresh() && known.value.length > 0) {
            return DnsMessage.answer(query, known.value, ANSWER_TTL_SECONDS);
        }
        byte[] response = resolver.resolve(query);
        List<byte[]> addresses = DnsMessage.addresses(response);
        if (addresses.isEmpty() || firstReachable(addresses) != null) return response;
        byte[] other = findOther(source);
        return other.length == 0 ? response
                : DnsMessage.answer(query, other, ANSWER_TTL_SECONDS);
    }

    static boolean covers(String host) {
        for (String domain : DOMAINS) {
            if (host.equals(domain) || host.endsWith("." + domain)) return true;
        }
        return false;
    }

    /**
     * Имя, по которому искать замену. Имена вроде scontent-arn2-1 привязаны к одному месту, и DNS
     * отвечает на них одинаково из любой страны, поэтому спрашиваем про общее имя тех же серверов.
     */
    static String sourceFor(String host) {
        if (host.endsWith(".cdninstagram.com") || INSTAGRAM_HOSTS.contains(host)) return INSTAGRAM;
        return host.endsWith(".fbcdn.net") ? FACEBOOK_MEDIA : host;
    }

    /** Ищет одновременно только один поток: остальным нужен тот же ответ. */
    private synchronized byte[] findOther(String source) {
        Checked<byte[]> known = found.get(source);
        if (known != null && known.fresh()) return known.value;
        byte[] address = firstReachable(worldwide(source));
        if (address == null && KNOWN.containsKey(source)) {
            List<byte[]> spare = new ArrayList<>();
            for (String ip : KNOWN.get(source)) spare.add(ipBytes(ip));
            address = firstReachable(spare);
        }
        boolean success = address != null;
        found.put(source, new Checked<>(success ? address : new byte[0],
                success ? REMEMBER_MS : REMEMBER_FAILURE_MS));
        return success ? address : new byte[0];
    }

    /** Адреса, которые DNS выдаёт в разных странах. */
    private List<byte[]> worldwide(String host) {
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

    /** Подключается ко всем сразу и возвращает самый быстрый адрес; null — не ответил никто. */
    private byte[] firstReachable(Collection<byte[]> addresses) {
        List<byte[]> unknown = new ArrayList<>();
        for (byte[] address : addresses) {
            Checked<Boolean> c = reachable.get(Arrays.toString(address));
            if (c == null || !c.fresh()) unknown.add(address);
            else if (c.value) return address;
        }
        CompletionService<byte[]> attempts = new ExecutorCompletionService<>(workers);
        for (byte[] address : unknown) {
            attempts.submit(() -> {
                boolean ok = false;
                try (Socket socket = new Socket()) {
                    socket.connect(new InetSocketAddress(InetAddress.getByAddress(address), 443),
                            CONNECT_TIMEOUT_MS);
                    ok = true;
                } finally {
                    reachable.put(Arrays.toString(address),
                            new Checked<>(ok, ok ? REMEMBER_MS : REMEMBER_FAILURE_MS));
                }
                return address;
            });
        }
        long deadline = VpnEngine.now() + CONNECT_TIMEOUT_MS + 500;
        for (int i = 0; i < unknown.size(); i++) {
            byte[] address = next(attempts, deadline);
            if (address != null) return address;
        }
        return null;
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
