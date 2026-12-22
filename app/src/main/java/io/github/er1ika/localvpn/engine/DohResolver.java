package io.github.er1ika.localvpn.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * DNS поверх HTTPS (RFC 8484). Адреса заданы числами, поэтому для подключения обычный DNS не нужен,
 * а подлинность сервера подтверждает сертификат, выданный на IP-адрес.
 */
public final class DohResolver implements DnsResolver {
    private static final int TIMEOUT_MS = 4000;
    private static final int MAX_RESPONSE = 65535;

    private final String[] urls;
    /** С какого адреса начинать: последний, который ответил. */
    private volatile int preferred;

    public DohResolver(String... urls) {
        this.urls = urls;
    }

    @Override
    public byte[] resolve(byte[] query) throws IOException {
        byte[] anonymous = query.clone();
        Packets.writeShort(anonymous, 0, 0); // RFC 8484 рекомендует нулевой идентификатор
        int start = preferred;
        IOException last = null;
        for (int i = 0; i < urls.length; i++) {
            int index = (start + i) % urls.length;
            try {
                byte[] response = post(urls[index], anonymous);
                preferred = index;
                return response;
            } catch (IOException e) {
                last = e;
            }
        }
        throw last;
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
