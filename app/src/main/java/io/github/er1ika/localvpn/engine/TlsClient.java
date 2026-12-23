package io.github.er1ika.localvpn.engine;

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.Arrays;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

/**
 * TLS поверх уже подключённого неблокирующего сокета, с проверкой сертификата и маскировкой
 * ClientHello. Обычный SSLSocket не подходит: он не даёт вмешаться в отправку ClientHello.
 */
final class TlsClient implements Closeable {
    private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);
    /** Внутренний ответ {@link #unwrap}: данных пока нет. */
    private static final int NOTHING = -2;

    final SelectionKey key;
    /** Расшифрованное последним вызовом {@link #read}. */
    final ByteBuffer plain;
    private final SocketChannel channel;
    private final Selector selector;
    private final SSLEngine tls;
    private final ByteBuffer incoming; // зашифрованное, готово к чтению
    private final ByteBuffer outgoing; // зашифрованное, готово к дозаписи
    private HelloSender sender;
    private boolean ended;

    TlsClient(SocketChannel channel, Selector selector, String host) throws IOException {
        this.channel = channel;
        this.selector = selector;
        SelectionKey existing = channel.keyFor(selector);
        key = existing != null ? existing : channel.register(selector, 0);
        try {
            tls = SSLContext.getDefault().createSSLEngine(host, 443);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        tls.setUseClientMode(true);
        SSLParameters parameters = tls.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        parameters.setServerNames(Arrays.asList(new SNIHostName(host)));
        tls.setSSLParameters(parameters);
        int packet = Math.max(32768, tls.getSession().getPacketBufferSize());
        incoming = ByteBuffer.allocate(packet);
        incoming.flip();
        outgoing = ByteBuffer.allocate(packet);
        plain = ByteBuffer.allocate(Math.max(32768, tls.getSession().getApplicationBufferSize()));
    }

    /** Блокирует поток до конца рукопожатия. */
    void handshake(Desync desync, SocketControl control, long timeout) throws IOException {
        tls.beginHandshake();
        tls.wrap(EMPTY, outgoing);
        byte[] hello = Arrays.copyOf(outgoing.array(), outgoing.position());
        outgoing.clear();
        ClientHello parsed = ClientHello.parse(hello, hello.length);
        if (parsed == null) throw new SSLException("непонятный ClientHello");
        sender = new HelloSender(channel, control, desync.plan(hello, parsed));
        try {
            while (sender.advance()) Thread.sleep(HelloSender.PAUSE_MS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
        while (true) {
            switch (tls.getHandshakeStatus()) {
                case NEED_TASK:
                    runTasks();
                    break;
                case NEED_WRAP:
                    tls.wrap(EMPTY, outgoing);
                    flush(timeout);
                    break;
                case FINISHED:
                case NOT_HANDSHAKING:
                    return;
                default: // NEED_UNWRAP; в новых версиях Java есть и другие «нужно прочитать»
                    if (unwrap(timeout) < 0) throw new IOException("нет ответа на рукопожатие");
                    break;
            }
        }
    }

    private void runTasks() {
        for (Runnable task; (task = tls.getDelegatedTask()) != null; ) task.run();
    }

    private boolean await(int operation, long timeout) throws IOException {
        if (timeout <= 0) return false;
        key.interestOps(operation);
        selector.selectedKeys().clear();
        return selector.select(timeout) > 0;
    }

    /** Шифрует и отправляет всё, при необходимости дожидаясь места в буфере сокета. */
    void send(byte[] data, long timeout) throws IOException {
        ByteBuffer left = ByteBuffer.wrap(data);
        while (left.hasRemaining()) {
            offer(left);
            flush(timeout);
        }
    }

    /** Шифрует столько, сколько помещается в буфер. Ничего не отправляет. */
    void offer(ByteBuffer data) throws IOException {
        while (data.hasRemaining() && outgoing.remaining() >= tls.getSession().getPacketBufferSize()) {
            if (tls.wrap(data, outgoing).getStatus() != SSLEngineResult.Status.OK) {
                throw new SSLException("соединение закрыто");
            }
        }
    }

    /** Отправляет без ожидания; true — буфер пуст. */
    boolean flush() throws IOException {
        outgoing.flip();
        channel.write(outgoing);
        outgoing.compact();
        return outgoing.position() == 0;
    }

    private void flush(long timeout) throws IOException {
        while (!flush()) {
            if (!await(SelectionKey.OP_WRITE, timeout)) {
                throw new IOException("сервер не принимает данные");
            }
        }
    }

    /**
     * Читает в {@link #plain}. Возвращает число байтов, 0 — за это время ничего не пришло, -1 —
     * соединение закрыто. С нулевым timeout не ждёт.
     */
    int read(long timeout) throws IOException {
        while (true) {
            int n = unwrap(timeout);
            if (n > 0) {
                plain.flip();
                return n;
            }
            if (n == NOTHING) return 0;
            if (n < 0) return -1;
            // Служебное сообщение TLS: новый билет сессии или смена ключа.
            HandshakeStatus status = tls.getHandshakeStatus();
            if (status == HandshakeStatus.NEED_TASK) {
                runTasks();
            } else if (status == HandshakeStatus.NEED_WRAP) {
                tls.wrap(EMPTY, outgoing);
                flush();
            }
        }
    }

    /** Пришла только часть TLS-записи. */
    boolean incomplete() {
        return incoming.hasRemaining();
    }

    private int unwrap(long timeout) throws IOException {
        while (true) {
            plain.clear();
            SSLEngineResult result = tls.unwrap(incoming, plain);
            switch (result.getStatus()) {
                case OK:
                    return result.bytesProduced();
                case CLOSED:
                    return -1;
                case BUFFER_OVERFLOW:
                    throw new SSLException("слишком большая запись");
                default:
                    break;
            }
            if (ended) return -1;
            incoming.compact();
            try {
                int n = channel.read(incoming);
                if (n == 0 && await(SelectionKey.OP_READ, timeout)) n = channel.read(incoming);
                if (n == 0) return NOTHING;
                if (n < 0) ended = true;
            } finally {
                incoming.flip();
            }
        }
    }

    @Override
    public void close() {
        if (sender != null) sender.close();
        VpnEngine.closeQuietly(channel);
    }
}
