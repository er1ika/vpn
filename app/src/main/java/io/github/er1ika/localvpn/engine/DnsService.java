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

        /** Тот же ответ с поколением сети, к которому он относится. */
        default void send(byte[] response, long generation) {
            send(response);
        }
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
    /** Поколение сети; старые worker'ы не должны отвечать после clearCache(). */
    private long generation;

    private static final class Waiting {
        final byte[] query;
        final Reply reply;
        final long generation;

        Waiting(byte[] query, Reply reply, long generation) {
            this.query = query;
            this.reply = reply;
            this.generation = generation;
        }
    }

    volatile long queries;
    /** Сколько запросов подряд не удалось выполнить: по нему видно, что DNS недоступен. */
    volatile int failuresInRow;

    DnsService(DnsResolver resolver) {
        this.resolver = resolver;
        workers = new ThreadPoolExecutor(WORKERS, WORKERS, 10, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(256), task -> Threads.create(task, "dns"));
        workers.allowCoreThreadTimeOut(true);
    }

    void handle(byte[] query, Reply reply) {
        int questionEnd = DnsMessage.questionEnd(query);
        if (questionEnd < 0) {
            // Молчание здесь заставляет приложение ждать собственного тайм-аута.
            queries++;
            reply.send(DnsMessage.malformedFailure(query), currentGeneration());
            return;
        }
        queries++;
        int type = DnsMessage.questionType(query, questionEnd);
        // Туннель работает по IPv4. Записи HTTPS скрываем из-за ключей ECH: соединения с ECH сами
        // по себе блокируются, а обычные движок умеет маскировать.
        if (type == TYPE_AAAA || type == TYPE_HTTPS || type == TYPE_SVCB) {
            reply.send(DnsMessage.empty(query, questionEnd), currentGeneration());
            return;
        }
        String key = DnsMessage.key(query, questionEnd);
        List<Waiting> waiting;
        long ownGeneration;
        synchronized (pending) {
            // Кэш и список ожидающих изменяются вместе с поколением сети. Так clearCache()
            // не оставляет worker'у возможность записать или отправить ответ прежней сети.
            byte[] cached = fromCache(key, query, 0);
            if (cached != null) {
                reply.send(cached, generation);
                return;
            }
            byte[] stale = fromCache(key, query, STALE_SECONDS);
            if (stale != null) reply.send(stale, generation);
            waiting = pending.get(key);
            boolean asked = waiting != null;
            if (!asked) pending.put(key, waiting = new ArrayList<>());
            ownGeneration = generation;
            if (stale == null) waiting.add(new Waiting(query, reply, ownGeneration));
            if (asked) return;
        }
        List<Waiting> own = waiting;
        try {
            workers.execute(() -> finish(key, own, ownGeneration,
                    lookup(key, query, questionEnd, own, ownGeneration)));
        } catch (RejectedExecutionException overloaded) {
            finish(key, own, ownGeneration, DnsMessage.serverFailure(query, questionEnd));
        }
    }

    private void finish(String key, List<Waiting> waiting, long generation, byte[] response) {
        if (response == null) return; // поколение сменилось, пока resolver работал
        synchronized (pending) {
            if (this.generation != generation) return;
            pending.remove(key, waiting);
            // Отправка тоже под замком: clearCache() либо уже завершилось, либо не допустит
            // ответ прежнего поколения после своего возврата.
            for (Waiting w : waiting) {
                if (w.generation != generation) continue;
                byte[] own = response.clone();
                Packets.writeShort(own, 0, Packets.readShort(w.query, 0));
                w.reply.send(own, generation);
            }
        }
    }

    private byte[] lookup(String key, byte[] query, int questionEnd, List<Waiting> waiting,
            long generation) {
        try {
            byte[] response = resolver.resolve(query);
            if (response.length < 12) throw new IOException("короткий ответ DNS");
            synchronized (pending) {
                if (this.generation != generation) return null;
                failuresInRow = 0;
                // После смены сети ответ из прежней не нужен.
                if (pending.get(key) == waiting) store(key, response);
            }
            return response;
        } catch (IOException | RuntimeException e) {
            synchronized (pending) {
                if (this.generation != generation) return null;
                failuresInRow++;
            }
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
        List<Waiting> again = new ArrayList<>();
        synchronized (pending) {
            generation++;
            synchronized (cache) {
                cache.clear();
            }
            for (List<Waiting> waiting : pending.values()) again.addAll(waiting);
            pending.clear();
            // Новый handle не должен стартовать до завершения сброса resolver'а.
            resolver.reset();
        }
        for (Waiting w : again) handle(w.query, w.reply);
    }

    long currentGeneration() {
        synchronized (pending) {
            return generation;
        }
    }

    boolean isCurrent(long generation) {
        synchronized (pending) {
            return this.generation == generation;
        }
    }

    void close() {
        workers.shutdownNow();
        resolver.close();
    }
}
