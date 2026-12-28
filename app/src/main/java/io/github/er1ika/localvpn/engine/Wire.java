package io.github.er1ika.localvpn.engine;

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;

/** Соединение с сервером, поверх которого работает WebSocket: с шифрованием или без. */
abstract class Wire implements Closeable {
    final SocketChannel channel;
    final SelectionKey key;
    private final Selector selector;
    /** Полученное последним вызовом {@link #read}. */
    ByteBuffer plain;
    /** Способ, которым реально отправили рукопожатие или запрос; null — ещё не отправляли. */
    Desync sentMethod;

    Wire(SocketChannel channel, Selector selector) throws IOException {
        this.channel = channel;
        this.selector = selector;
        SelectionKey existing = channel.keyFor(selector);
        key = existing != null ? existing : channel.register(selector, 0);
    }

    /** Отправляет запрос HTTP, с которого начинается соединение. */
    abstract void request(byte[] request, String host, long timeout) throws IOException;

    /** Забирает столько, сколько помещается в буфер. Ничего не отправляет. */
    abstract void offer(ByteBuffer data) throws IOException;

    /** Отправляет без ожидания; true — буфер пуст. */
    abstract boolean flush() throws IOException;

    /**
     * Читает в {@link #plain}. Возвращает число байтов, 0 — за это время ничего не пришло, -1 —
     * соединение закрыто. С нулевым timeout не ждёт.
     */
    abstract int read(long timeout) throws IOException;

    /** Данные оборвались посередине. */
    abstract boolean incomplete();

    @Override
    public abstract void close();

    final boolean await(int operation, long timeout) throws IOException {
        if (timeout <= 0) return false;
        key.interestOps(operation);
        selector.selectedKeys().clear();
        return selector.select(timeout) > 0;
    }

    static void send(HelloSender sender) throws IOException {
        try {
            while (sender.advance()) Thread.sleep(HelloSender.PAUSE_MS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
    }
}
