package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Отвечает на DNS-запросы приложений: из кэша в памяти или через {@link DnsResolver}. */
final class DnsService {
    interface Reply {
        /** Может прийти из любого потока. */
        void send(byte[] response);
    }

    private static final int TYPE_AAAA = 28;
    private static final int TYPE_SVCB = 64;
    private static final int TYPE_HTTPS = 65;
    private static final int WORKERS = 16;
    private static final int CACHE_SIZE = 1000;
    private static final long MAX_TTL_SECONDS = 3600;
    /** Столько времени отвечаем и устаревшим, одновременно узнавая новое: приложение не ждёт. */
    private static final long STALE_SECONDS = 3600;
    /** А столько — если новое узнать не удалось: старый адрес лучше, чем никакого (RFC 8767). */
    private static final long EMERGENCY_SECONDS = 24 * 3600;
    private static final int STALE_TTL_SECONDS = 10;

    private static final class CachedAnswer {
        byte[] response;
        int[] ttlOffsets;
        long storedAt;
        long ttl;
    }

    private final DnsResolver resolver;
    private final ThreadPoolExecutor workers;
    private final Map<String, CachedAnswer> cache =
            new LinkedHashMap<String, CachedAnswer>(64, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, CachedAnswer> eldest) {
                    return size() > CACHE_SIZE;
                }
            };

    /** Кто ждёт ответа на вопрос, который уже задан. */
    private final Map<String, List<Waiting>> pending = new HashMap<>();

    private static final class Waiting {
        final byte[] query;
        final Reply reply;

        Waiting(byte[] query, Reply reply) {
            this.query = query;
            this.reply = reply;
        }
    }

    volatile long queries;
    /** Сколько запросов подряд не удалось выполнить: по нему видно, что DNS недоступен. */
    volatile int failuresInRow;

    DnsService(DnsResolver resolver) {
        this.resolver = resolver;
        workers = new ThreadPoolExecutor(WORKERS, WORKERS, 10, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(256), task -> {
                    Thread t = new Thread(task, "dns");
                    t.setDaemon(true);
                    return t;
                });
        workers.allowCoreThreadTimeOut(true);
    }

    void handle(byte[] query, Reply reply) {
        int questionEnd = DnsMessage.questionEnd(query);
        if (questionEnd < 0) return;
        queries++;
        int type = DnsMessage.questionType(query, questionEnd);
        // Туннель работает по IPv4. Записи HTTPS скрываем из-за ключей ECH: соединения с ECH сами
        // по себе блокируются, а обычные движок умеет маскировать.
        if (type == TYPE_AAAA || type == TYPE_HTTPS || type == TYPE_SVCB) {
            reply.send(DnsMessage.empty(query, questionEnd));
            return;
        }
        String key = DnsMessage.key(query, questionEnd);
        byte[] cached = fromCache(key, query, 0);
        if (cached != null) {
            reply.send(cached);
            return;
        }
        byte[] stale = fromCache(key, query, STALE_SECONDS);
        if (stale != null) reply.send(stale);
        List<Waiting> waiting;
        synchronized (pending) {
            waiting = pending.get(key);
            boolean asked = waiting != null;
            if (!asked) pending.put(key, waiting = new ArrayList<>());
            if (stale == null) waiting.add(new Waiting(query, reply));
            if (asked) return;
        }
        List<Waiting> own = waiting;
        try {
            workers.execute(() -> finish(key, own, lookup(key, query, questionEnd, own)));
        } catch (RejectedExecutionException overloaded) {
            finish(key, own, DnsMessage.serverFailure(query, questionEnd));
        }
    }

    private void finish(String key, List<Waiting> waiting, byte[] response) {
        synchronized (pending) {
            pending.remove(key, waiting);
        }
        for (Waiting w : waiting) {
            byte[] own = response.clone();
            Packets.writeShort(own, 0, Packets.readShort(w.query, 0));
            w.reply.send(own);
        }
    }

    private byte[] lookup(String key, byte[] query, int questionEnd, List<Waiting> waiting) {
        try {
            byte[] response = resolver.resolve(query);
            if (response.length < 12) throw new IOException("короткий ответ DNS");
            failuresInRow = 0;
            synchronized (pending) {
                // После смены сети ответ из прежней не нужен.
                if (pending.get(key) == waiting) store(key, response);
            }
            return response;
        } catch (IOException | RuntimeException e) {
            failuresInRow++;
            byte[] old = fromCache(key, query, EMERGENCY_SECONDS);
            return old != null ? old : DnsMessage.serverFailure(query, questionEnd);
        }
    }

    private void store(String key, byte[] response) {
        int[] offsets = DnsMessage.ttlOffsets(response);
        if (offsets == null) return;
        CachedAnswer e = new CachedAnswer();
        e.ttl = MAX_TTL_SECONDS;
        for (int off : offsets) {
            e.ttl = Math.min(e.ttl, Packets.readInt(response, off) & 0xffffffffL);
        }
        if (e.ttl == 0) return;
        e.response = response.clone();
        e.ttlOffsets = offsets;
        e.storedAt = System.nanoTime();
        synchronized (cache) {
            cache.put(key, e);
        }
    }

    /** Ответ, срок которого истёк не больше чем extra секунд назад. */
    private byte[] fromCache(String key, byte[] query, long extra) {
        CachedAnswer e;
        synchronized (cache) {
            e = cache.get(key);
        }
        if (e == null) return null;
        long age = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - e.storedAt);
        if (age >= e.ttl + extra) return null;
        byte[] r = e.response.clone();
        Packets.writeShort(r, 0, Packets.readShort(query, 0));
        for (int off : e.ttlOffsets) {
            Packets.writeInt(r, off, age >= e.ttl ? STALE_TTL_SECONDS
                    : Packets.readInt(r, off) - (int) age);
        }
        return r;
    }

    /** Адрес закрыт: в следующий раз спросим о нём заново. */
    void avoid(int ip) {
        resolver.avoid(ip);
        byte[] address = Packets.intToBytes(ip);
        synchronized (cache) {
            cache.values().removeIf(e -> {
                for (byte[] a : DnsMessage.addresses(e.response)) {
                    if (Arrays.equals(a, address)) return true;
                }
                return false;
            });
        }
    }

    /** Телефон сменил сеть. Вопросы, оставшиеся без ответа, задаёт заново: прежняя сеть не ответит. */
    void clearCache() {
        resolver.reset();
        synchronized (cache) {
            cache.clear();
        }
        List<Waiting> again = new ArrayList<>();
        synchronized (pending) {
            for (List<Waiting> waiting : pending.values()) again.addAll(waiting);
            pending.clear();
        }
        for (Waiting w : again) handle(w.query, w.reply);
    }

    void close() {
        workers.shutdownNow();
    }
}
