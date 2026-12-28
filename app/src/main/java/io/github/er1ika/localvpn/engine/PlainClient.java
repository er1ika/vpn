package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;

/**
 * Соединение без TLS: часть фильтров узнаёт запрещённое имя только в ClientHello. Имя в запросе HTTP
 * всё равно маскируем. Переписку Telegram шифрует сам, TLS для неё — лишь вторая обёртка.
 */
final class PlainClient extends Wire {
    private final Desync desync;
    private final SocketControl control;
    private HelloSender sender;
    /** Буфер сокета полон. */
    private boolean full;

    PlainClient(SocketChannel channel, Selector selector, Desync desync, SocketControl control)
            throws IOException {
        super(channel, selector);
        this.desync = desync;
        this.control = control;
        plain = ByteBuffer.allocate(32 * 1024);
    }

    @Override
    void request(byte[] request, String host, long timeout) throws IOException {
        if (sender != null) sender.close(); // запрос повторяется
        int nameAt = new String(request, StandardCharsets.US_ASCII).indexOf(host);
        // Имени в запросе может не быть (повтор с другим именем): резать негде — шлём как есть.
        Desync.Plan plan = nameAt >= 0
                ? desync.planHttp(request, nameAt, nameAt + host.length() / 2)
                : Desync.NONE.planHttp(request, 0, request.length / 2);
        sender = new HelloSender(channel, control, plan);
        sentMethod = plan.method;
        send(sender);
        sentMethod = sender.method; // HelloSender мог понизить способ уже на проводе
    }

    @Override
    void offer(ByteBuffer data) throws IOException {
        channel.write(data);
        full = data.hasRemaining();
    }

    @Override
    boolean flush() {
        return !full; // offer() отправляет сразу
    }

    @Override
    int read(long timeout) throws IOException {
        plain.clear();
        int n = channel.read(plain);
        if (n == 0 && await(SelectionKey.OP_READ, timeout)) n = channel.read(plain);
        plain.flip();
        return n;
    }

    @Override
    boolean incomplete() {
        return false;
    }

    @Override
    public void close() {
        if (sender != null) sender.close();
        VpnEngine.closeQuietly(channel);
    }
}
