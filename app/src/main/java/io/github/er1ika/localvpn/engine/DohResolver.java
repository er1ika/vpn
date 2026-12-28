package io.github.er1ika.localvpn.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * DNS поверх HTTPS (RFC 8484). Адреса обычно заданы числами, поэтому для подключения обычный DNS не
 * нужен, а подлинность сервера подтверждает сертификат, выданный на IP-адрес.
 */
public final class DohResolver implements DnsResolver {
    private static final int TIMEOUT_MS = 4000;
    private static final int MAX_RESPONSE = 65535;
    /**
     * Сколько ждать один сервер, прежде чем спросить параллельно следующий. Провайдеры часто
     * блокируют часть серверов, и ждать полный тайм-аут на каждом было бы слишком долго.
     */
    private static final long HEDGE_MS = 800;
    private static final long DEADLINE_MS = 9_000;

    private final long deadlineMs;
    private final String[] urls;
    /** С какого адреса начинать: последний, который ответил. */
    private volatile int preferred;
    private final ExecutorService workers = Executors.newCachedThreadPool(
            task -> Threads.create(task, "doh"));

    public DohResolver(String... urls) {
        this(DEADLINE_MS, urls);
    }

    DohResolver(long deadlineMs, String... urls) {
        this.deadlineMs = deadlineMs;
        this.urls = urls;
    }

    @Override
    public byte[] resolve(byte[] query) throws IOException {
        byte[] anonymous = query.clone();
        Packets.writeShort(anonymous, 0, 0); // RFC 8484 рекомендует нулевой идентификатор
        int start = preferred;
        Map<Future<byte[]>, Integer> requests = new HashMap<>();
        CompletionService<byte[]> answers = new ExecutorCompletionService<>(workers);
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(deadlineMs);
        int asked = 0;
        int failed = 0;
        Throwable last = null;
        try {
            while (failed < urls.length) {
                boolean more = asked < urls.length;
                if (more) {
                    int index = (start + asked++) % urls.length;
                    requests.put(answers.submit(() -> post(urls[index], anonymous)), index);
                }
                Future<byte[]> answer = answers.poll(more ? HEDGE_MS
                        : TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()),
                        TimeUnit.MILLISECONDS);
                if (answer == null) {
                    if (more) continue;
                    break;
                }
                try {
                    byte[] response = answer.get();
                    preferred = requests.get(answer);
                    return response;
                } catch (ExecutionException e) {
                    failed++;
                    last = e.getCause();
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            last = e;
        }
        throw new IOException("DNS не ответил", last);
    }

    @Override
    public void reset() {
        preferred = 0;
    }

    @Override
    public void close() {
        workers.shutdownNow();
    }

    private static byte[] post(String url, byte[] query) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(TIMEOUT_MS);
        c.setReadTimeout(TIMEOUT_MS);
        c.setUseCaches(false);
        c.setInstanceFollowRedirects(false);
        c.setRequestMethod("POST");
        c.setRequestProperty("Content-Type", "application/dns-message");
        c.setRequestProperty("Accept", "application/dns-message");
        c.setDoOutput(true);
        c.setFixedLengthStreamingMode(query.length);
        try {
            try (OutputStream out = c.getOutputStream()) {
                out.write(query);
            }
            if (c.getResponseCode() != 200) throw new IOException("HTTP " + c.getResponseCode());
            ByteArrayOutputStream body = new ByteArrayOutputStream(512);
            // Дочитываем до конца и закрываем поток, чтобы соединение вернулось в пул.
            try (InputStream in = c.getInputStream()) {
                byte[] buffer = new byte[2048];
                for (int n; (n = in.read(buffer)) > 0; ) {
                    body.write(buffer, 0, n);
                    if (body.size() > MAX_RESPONSE) throw new IOException("слишком длинный ответ");
                }
            }
            return body.toByteArray();
        } catch (IOException e) {
            c.disconnect();
            throw e;
        }
    }
}
