package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

/**
 * Проверяет, открывается ли страница выбранным способом: настоящее соединение с проверкой
 * сертификата и загрузкой, как в браузере. Работает и при выключенном VPN.
 */
public final class SiteProbe {
    public enum Result {
        OK,
        /** Не удалось узнать адрес. */
        NO_DNS,
        /** Сервер недоступен ещё до того, как названо имя сайта: маскировка тут не поможет. */
        NO_CONNECTION,
        /** Нет правильного ответа на ClientHello. */
        NO_ANSWER,
        /** Ответ есть, но загрузка оборвалась. */
        FROZEN
    }

    private static final long CONNECT_TIMEOUT_MS = 5_000;
    private static final long ANSWER_TIMEOUT_MS = 4_000;
    private static final long CUT_TIMEOUT_MS = 5_000;
    /** Больше, чем фильтр пропускает до заморозки. */
    private static final int ENOUGH_BYTES = 100_000;
    private static final String AGENT = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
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
        try (SocketChannel channel = SocketChannel.open(); Selector selector = Selector.open()) {
            return new SiteProbe(channel, selector, host).run(addresses.get(0), path, desync, control);
        } catch (IOException e) {
            return Result.NO_CONNECTION;
        }
    }

    private final SocketChannel channel;
    private final Selector selector;
    private final String host;
    private SelectionKey key;
    private SSLEngine tls;
    private ByteBuffer incoming; // зашифрованное, готово к чтению
    private ByteBuffer outgoing;
    private ByteBuffer plain;
    private boolean ended;

    private SiteProbe(SocketChannel channel, Selector selector, String host) {
        this.channel = channel;
        this.selector = selector;
        this.host = host;
    }

    private Result run(byte[] address, String path, Desync desync, SocketControl control)
            throws IOException {
        channel.configureBlocking(false);
        channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
        key = channel.register(selector, SelectionKey.OP_CONNECT);
        if (!channel.connect(new InetSocketAddress(InetAddress.getByAddress(address), 443))
                && !(await(SelectionKey.OP_CONNECT, CONNECT_TIMEOUT_MS) && channel.finishConnect())) {
            return Result.NO_CONNECTION;
        }
        HelloSender sender = null;
        int received = 0;
        boolean answered = false;
        try {
            createTls();
            tls.beginHandshake();
            tls.wrap(ByteBuffer.allocate(0), outgoing);
            byte[] hello = Arrays.copyOf(outgoing.array(), outgoing.position());
            outgoing.clear();
            ClientHello parsed = ClientHello.parse(hello, hello.length);
            if (parsed == null) return Result.NO_ANSWER;
            sender = new HelloSender(channel, control, desync.plan(hello, parsed));
            while (sender.advance()) Thread.sleep(HelloSender.PAUSE_MS);

            handshake();
            answered = true;
            // «Connection: close» — чтобы конец страницы был виден по закрытию соединения.
            send("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + AGENT
                    + "\r\nAccept: text/html,*/*\r\nAccept-Encoding: identity\r\n"
                    + "Connection: close\r\n\r\n");
            while (received < ENOUGH_BYTES) {
                int n = receive(received == 0 ? ANSWER_TIMEOUT_MS : CUT_TIMEOUT_MS);
                if (n < 0) return received == 0 ? Result.FROZEN : Result.OK;
                received += n;
            }
            return Result.OK;
        } catch (IOException e) {
            return answered ? Result.FROZEN : Result.NO_ANSWER;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Result.NO_ANSWER;
        } finally {
            if (sender != null) sender.close();
        }
    }

    private void createTls() throws IOException {
        try {
            tls = SSLContext.getDefault().createSSLEngine(host, 443);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        tls.setUseClientMode(true);
        SSLParameters parameters = tls.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        parameters.setServerNames(Arrays.asList(new javax.net.ssl.SNIHostName(host)));
        tls.setSSLParameters(parameters);
        int packet = Math.max(32768, tls.getSession().getPacketBufferSize());
        incoming = ByteBuffer.allocate(packet);
        incoming.flip();
        outgoing = ByteBuffer.allocate(packet);
        plain = ByteBuffer.allocate(Math.max(32768, tls.getSession().getApplicationBufferSize()));
    }

    private boolean await(int operation, long timeout) throws IOException {
        key.interestOps(operation);
        selector.selectedKeys().clear();
        return selector.select(timeout) > 0;
    }

    private void handshake() throws IOException {
        while (true) {
            switch (tls.getHandshakeStatus()) {
                case NEED_TASK:
                    for (Runnable task; (task = tls.getDelegatedTask()) != null; ) task.run();
                    break;
                case NEED_WRAP:
                    tls.wrap(ByteBuffer.allocate(0), outgoing);
                    flush();
                    break;
                case FINISHED:
                case NOT_HANDSHAKING:
                    return;
                default: // NEED_UNWRAP; в новых версиях Java есть и другие «нужно прочитать»
                    if (unwrap(ANSWER_TIMEOUT_MS) < 0) throw new IOException("соединение закрыто");
                    break;
            }
        }
    }

    private void send(String request) throws IOException {
        ByteBuffer data = ByteBuffer.wrap(request.getBytes(StandardCharsets.US_ASCII));
        while (data.hasRemaining()) {
            tls.wrap(data, outgoing);
            flush();
        }
    }

    private void flush() throws IOException {
        outgoing.flip();
        while (outgoing.hasRemaining()) {
            if (channel.write(outgoing) == 0 && !await(SelectionKey.OP_WRITE, ANSWER_TIMEOUT_MS)) {
                throw new IOException("сервер не принимает данные");
            }
        }
        outgoing.clear();
    }

    /** Возвращает число расшифрованных байтов страницы или -1 в конце. */
    private int receive(long timeout) throws IOException {
        int n;
        do {
            n = unwrap(timeout);
            if (tls.getHandshakeStatus() != SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING) handshake();
        } while (n == 0);
        return n;
    }

    private int unwrap(long timeout) throws IOException {
        while (true) {
            plain.clear();
            SSLEngineResult result = tls.unwrap(incoming, plain);
            if (result.getStatus() == SSLEngineResult.Status.CLOSED) return -1;
            if (result.getStatus() == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                throw new SSLException("слишком большая запись");
            }
            if (result.getStatus() == SSLEngineResult.Status.OK) return result.bytesProduced();
            if (ended) return -1;
            incoming.compact();
            try {
                int n = channel.read(incoming);
                if (n == 0 && await(SelectionKey.OP_READ, timeout)) n = channel.read(incoming);
                if (n == 0) throw new IOException("тайм-аут");
                if (n < 0) ended = true;
            } finally {
                incoming.flip();
            }
        }
    }
}
