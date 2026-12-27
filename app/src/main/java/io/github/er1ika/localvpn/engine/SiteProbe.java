package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * Проверяет, открывается ли страница выбранным способом: настоящее соединение с проверкой
 * сертификата и загрузкой, как в браузере. Работает и при выключенном VPN.
 */
public final class SiteProbe {
    private SiteProbe() {}

    public enum Result {
        OK,
        /** Не удалось узнать адрес. */
        NO_DNS,
        /** Сервер недоступен ещё до того, как названо имя сайта: маскировка тут не поможет. */
        NO_CONNECTION,
        /** Нет правильного ответа на ClientHello. */
        NO_ANSWER,
        /** Ответ есть, но загрузка оборвалась. */
        FROZEN,
        /** Открывается, но сайт видит российский адрес и не пускает. */
        REFUSED,
        /** Обход работает, но сайт просит обращаться пореже. */
        BUSY
    }

    /** Страница Cloudflare, на которой видно, из какой страны пришёл запрос. */
    public static final String TRACE = "/cdn-cgi/trace";
    private static final String FROM_RUSSIA = "loc=RU";

    private static final long CONNECT_TIMEOUT_MS = 4_000;
    private static final long ANSWER_TIMEOUT_MS = 3_500;
    private static final long CUT_TIMEOUT_MS = 4_000;
    /** Больше, чем фильтр пропускает до заморозки (16 КБ). */
    private static final int ENOUGH_BYTES = 32_768;
    static final String AGENT = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36";

    /** Способы в том порядке, в каком их стоит пробовать. */
    public static List<Desync> candidates() {
        return Arrays.asList(Desync.AUTO_ORDER);
    }

    /** Имя, под которым способ для этого сайта хранится в {@link StrategyStore}. */
    public static String siteOf(String host) {
        return StrategyMemory.siteOf(host);
    }

    /** Блокирует поток; прерывание потока останавливает проверку. */
    public static Result check(String host, String path, Desync desync, DnsResolver resolver,
            SocketControl control) {
        List<byte[]> addresses;
        try {
            addresses = DnsMessage.addresses(resolver.resolve(DnsMessage.query(host)));
        } catch (IOException e) {
            return Result.NO_DNS;
        }
        if (addresses.isEmpty()) return Result.NO_DNS;
        int limit = Math.min(addresses.size(), 3);
        for (int i = 0; i < limit; i++) {
            byte[] address = addresses.get(i);
            try (SocketChannel channel = SocketChannel.open(); Selector selector = Selector.open()) {
                Result r = load(channel, selector, address, host, path, desync, control);
                if (r != Result.NO_CONNECTION) return r;
            } catch (IOException ignored) {
            }
            if (address.length == 4) resolver.avoid(Packets.readInt(address, 0));
        }
        return Result.NO_CONNECTION;
    }

    private static Result load(SocketChannel channel, Selector selector, byte[] address, String host,
            String path, Desync desync, SocketControl control) throws IOException {
        channel.configureBlocking(false);
        channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
        channel.register(selector, SelectionKey.OP_CONNECT);
        if (!channel.connect(new InetSocketAddress(InetAddress.getByAddress(address), 443))
                && !(selector.select(CONNECT_TIMEOUT_MS) > 0 && channel.finishConnect())) {
            return Result.NO_CONNECTION;
        }
        boolean answered = false;
        try (TlsClient tls = new TlsClient(channel, selector, host)) {
            tls.handshake(desync, control, ANSWER_TIMEOUT_MS);
            answered = true;
            // «Connection: close» — чтобы конец страницы был виден по закрытию соединения.
            tls.send(("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + AGENT
                    + "\r\nAccept: text/html,*/*\r\nAccept-Encoding: identity\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII),
                    ANSWER_TIMEOUT_MS);
            int received = 0;
            StringBuilder text = new StringBuilder();
            while (received < ENOUGH_BYTES) {
                int n = tls.read(received == 0 ? ANSWER_TIMEOUT_MS : CUT_TIMEOUT_MS);
                if (n == 0) return Result.FROZEN;
                if (n < 0) {
                    return received == 0 ? Result.FROZEN
                            : text.indexOf(FROM_RUSSIA) >= 0 ? Result.REFUSED : Result.OK;
                }
                if (received == 0) {
                    String start = StandardCharsets.US_ASCII.decode(
                            tls.plain.duplicate()).toString();
                    if (start.startsWith("HTTP/1.1 429")) return Result.BUSY;
                }
                received += n;
                if (path.equals(TRACE)) text.append(StandardCharsets.US_ASCII.decode(tls.plain));
            }
            return Result.OK;
        } catch (IOException e) {
            return answered ? Result.FROZEN : Result.NO_ANSWER;
        }
    }
}
