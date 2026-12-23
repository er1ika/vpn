package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.util.LinkedHashMap;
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
    private static final int WORKERS = 8;
    private static final int CACHE_SIZE = 1000;
    private static final long MAX_TTL_SECONDS = 3600;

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
        byte[] cached = fromCache(key, query);
        if (cached != null) {
            reply.send(cached);
            return;
        }
        try {
            workers.execute(() -> reply.send(lookup(key, query, questionEnd)));
        } catch (RejectedExecutionException overloaded) {
            reply.send(DnsMessage.serverFailure(query, questionEnd));
        }
    }

    private byte[] lookup(String key, byte[] query, int questionEnd) {
        try {
            byte[] response = resolver.resolve(query);
            if (response.length < 12) throw new IOException("короткий ответ DNS");
            Packets.writeShort(response, 0, Packets.readShort(query, 0));
            failuresInRow = 0;
            store(key, response);
            return response;
        } catch (IOException | RuntimeException e) {
            failuresInRow++;
            return DnsMessage.serverFailure(query, questionEnd);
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

    private byte[] fromCache(String key, byte[] query) {
        CachedAnswer e;
        synchronized (cache) {
            e = cache.get(key);
        }
        if (e == null) return null;
        long age = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - e.storedAt);
        if (age >= e.ttl) return null;
        byte[] r = e.response.clone();
        Packets.writeShort(r, 0, Packets.readShort(query, 0));
        for (int off : e.ttlOffsets) Packets.writeInt(r, off, Packets.readInt(r, off) - (int) age);
        return r;
    }

    void clearCache() {
        resolver.reset();
        synchronized (cache) {
            cache.clear();
        }
    }

    void close() {
        workers.shutdownNow();
    }
}
