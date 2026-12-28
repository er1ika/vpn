package io.github.er1ika.localvpn.engine;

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
final class TlsClient extends Wire {
    private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);
    /** Внутренний ответ {@link #unwrap}: данных пока нет. */
    private static final int NOTHING = -2;

    private final SSLEngine tls;
    private final ByteBuffer incoming; // зашифрованное, готово к чтению
    private final ByteBuffer outgoing; // зашифрованное, готово к дозаписи
    private HelloSender sender;
    private boolean ended;

    TlsClient(SocketChannel channel, Selector selector, String host) throws IOException {
        this(channel, selector, host, null);
    }

    /**
     * @param front имя для ClientHello вместо настоящего. Сертификат тогда проверяется без имени,
     *     поэтому годится только для того, что зашифровано и само
     */
    TlsClient(SocketChannel channel, Selector selector, String host, String front)
            throws IOException {
        super(channel, selector);
        try {
            // Имя здесь — ещё и ключ к прежним сессиям, а продолженная сессия называет своё имя.
            tls = SSLContext.getDefault().createSSLEngine(front == null ? host : front, 443);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        tls.setUseClientMode(true);
        SSLParameters parameters = tls.getSSLParameters();
        if (front == null) parameters.setEndpointIdentificationAlgorithm("HTTPS");
        String name = front == null ? host : front;
        if (name == null || name.isEmpty()) throw new IOException("не задано имя для TLS");
        try {
            parameters.setServerNames(Arrays.asList(new SNIHostName(name)));
        } catch (IllegalArgumentException invalid) {
            // В SNI не должно быть IP-адреса; прочие невалидные имена не допустят и так.
            if (!isIpLiteral(name)) throw new IOException("неверное имя для TLS: " + name, invalid);
        }
        tls.setSSLParameters(parameters);
        int packet = Math.max(32768, tls.getSession().getPacketBufferSize());
        incoming = ByteBuffer.allocate(packet);
        incoming.flip();
        outgoing = ByteBuffer.allocate(packet);
        plain = ByteBuffer.allocate(Math.max(32768, tls.getSession().getApplicationBufferSize()));
    }

    private static boolean isIpLiteral(String name) {
        if (name.indexOf(':') >= 0) return true; // IPv6
        String[] parts = name.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return false;
            for (int i = 0; i < part.length(); i++) {
                if (!Character.isDigit(part.charAt(i))) return false;
            }
            if (Integer.parseInt(part) > 255) return false;
        }
        return true;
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
        sentMethod = sender.method;
        send(sender);
        sentMethod = sender.method; // HelloSender мог понизить способ уже на проводе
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

    /** Шифрует и отправляет всё, при необходимости дожидаясь места в буфере сокета. */
    void send(byte[] data, long timeout) throws IOException {
        ByteBuffer left = ByteBuffer.wrap(data);
        while (left.hasRemaining()) {
            offer(left);
            flush(timeout);
        }
    }

    @Override
    void request(byte[] request, String host, long timeout) throws IOException {
        send(request, timeout);
    }

    @Override
    void offer(ByteBuffer data) throws IOException {
        while (data.hasRemaining() && outgoing.remaining() >= tls.getSession().getPacketBufferSize()) {
            if (tls.wrap(data, outgoing).getStatus() != SSLEngineResult.Status.OK) {
                throw new SSLException("соединение закрыто");
            }
        }
    }

    @Override
    boolean flush() throws IOException {
        outgoing.flip();
        try {
            channel.write(outgoing);
        } finally {
            outgoing.compact(); // сохраняем непереданные байты даже при ошибке сокета
        }
        return outgoing.position() == 0;
    }

    /** Пытается освободить outgoing; при нулевом timeout просто сообщает, что данных ещё осталось. */
    private boolean flushPending(long timeout) throws IOException {
        long deadline = timeout > 0 ? VpnEngine.now() + timeout : 0;
        while (true) {
            if (flush()) return true;
            if (timeout <= 0) return false;
            long left = deadline - VpnEngine.now();
            if (left <= 0 || !await(SelectionKey.OP_WRITE, left)) {
                throw new IOException("сервер не принимает данные");
            }
        }
    }

    private void flush(long timeout) throws IOException {
        if (!flushPending(timeout)) throw new IOException("сервер не принимает данные");
    }

    @Override
    int read(long timeout) throws IOException {
        // Ответ на пост-рукопожатие не должен оставаться в outgoing навсегда. Но при timeout == 0
        // недописанный outgoing не должен запрещать чтение входящих данных: иначе TelegramTunnel
        // сочтёт туннель замороженным, хотя сервер уже ответил.
        if (timeout > 0) {
            if (!flushPending(timeout)) return 0;
        } else {
            flush();
        }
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
                if (!flushPending(timeout)) return 0;
            }
        }
    }

    /** Пришла только часть TLS-записи. */
    @Override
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
