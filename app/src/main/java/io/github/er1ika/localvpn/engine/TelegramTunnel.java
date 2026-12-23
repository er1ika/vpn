package io.github.er1ika.localvpn.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.List;

/** Одно соединение Telegram. Работает в своём потоке, с движком связано локальным сокетом. */
final class TelegramTunnel implements Runnable {
    private static final long START_TIMEOUT_MS = 10_000;
    /** Сколько ждать первого ответа, прежде чем перейти на другой путь. */
    private static final long FIRST_ANSWER_MS = 5_500;
    private static final long CUT_TIMEOUT_MS = 6_000;
    private static final int PROVED_BYTES = 64 * 1024;
    /** Больше этого для повторной отправки не храним. */
    private static final int MAX_REPLAY = 256 * 1024;

    private final TelegramBridge bridge;
    private final SocketChannel app;
    private final List<TelegramBridge.Route> routes;
    private final ByteBuffer buffer = ByteBuffer.allocate(32 * 1024);
    /** Всё, что отправило приложение до первого ответа; null — повторять уже нельзя. */
    private ByteArrayOutputStream replay = new ByteArrayOutputStream();

    TelegramTunnel(TelegramBridge bridge, SocketChannel app, List<TelegramBridge.Route> routes) {
        this.bridge = bridge;
        this.app = app;
        this.routes = routes;
    }

    @Override
    public void run() {
        try (Selector selector = Selector.open()) {
            SelectionKey key = app.register(selector, SelectionKey.OP_READ);
            while (replay.size() < Telegram.HEADER) {
                selector.selectedKeys().clear();
                if (selector.select(START_TIMEOUT_MS) == 0 || !readApp(null)) return;
            }
            for (int i = 0; i < routes.size() && replay != null; i++) {
                TelegramBridge.Route route = routes.get(i);
                key.interestOps(0);
                try (TelegramLink link = bridge.connect(route, selector)) {
                    if (pump(route, link, selector, key, i == routes.size() - 1)) return;
                } catch (IOException next) {
                    // Путь закрыт или оборвался. Если ответа ещё не было, пробуем следующий.
                }
            }
        } catch (IOException | RuntimeException e) {
            // Закрываем соединение: приложение откроет новое.
        } finally {
            VpnEngine.closeQuietly(app);
        }
    }

    /** Возвращает false, если приложение закрыло соединение. */
    private boolean readApp(TelegramLink link) throws IOException {
        buffer.clear();
        int n = app.read(buffer);
        if (n < 0) return false;
        if (link != null) link.queue(buffer.array(), 0, n);
        if (replay != null) {
            replay.write(buffer.array(), 0, n);
            if (link != null && replay.size() > MAX_REPLAY) replay = null;
        }
        return true;
    }

    /** Возвращает false, если сервер так и не ответил и стоит попробовать другой путь. */
    private boolean pump(TelegramBridge.Route route, TelegramLink link, Selector selector,
            SelectionKey key, boolean last) throws IOException {
        byte[] start = replay.toByteArray();
        link.queue(start, 0, start.length);
        ByteBuffer toApp = ByteBuffer.allocate(0);
        long received = 0;
        long lastData = VpnEngine.now();
        while (true) {
            link.flush();
            if (toApp.hasRemaining()) app.write(toApp);
            if (!toApp.hasRemaining()) {
                byte[] data = link.receive();
                if (data == null) return received > 0;
                if (data.length > 0) {
                    if (received == 0) {
                        replay = null;
                        bridge.answered(route);
                    }
                    if (received < PROVED_BYTES && received + data.length >= PROVED_BYTES) {
                        bridge.proved(route);
                    }
                    received += data.length;
                    lastData = VpnEngine.now();
                    toApp = ByteBuffer.wrap(data);
                    continue;
                }
            }
            boolean sent = link.flush(); // после чтения: на «пинг» сервера нужно ответить сразу
            long wait = 0; // без ограничения
            boolean waitsForServer = !toApp.hasRemaining();
            if (received == 0 && !last && replay != null) {
                wait = lastData + FIRST_ANSWER_MS - VpnEngine.now();
                if (wait <= 0) {
                    bridge.silent(route);
                    return false;
                }
            } else if (waitsForServer && link.incomplete()) {
                wait = lastData + CUT_TIMEOUT_MS - VpnEngine.now();
                if (wait <= 0) {
                    bridge.frozen(route);
                    return true;
                }
            }
            key.interestOps((sent ? SelectionKey.OP_READ : 0)
                    | (toApp.hasRemaining() ? SelectionKey.OP_WRITE : 0));
            link.key().interestOps((sent ? 0 : SelectionKey.OP_WRITE)
                    | (waitsForServer ? SelectionKey.OP_READ : 0));
            selector.selectedKeys().clear();
            selector.select(wait);
            if (!waitsForServer) lastData = VpnEngine.now(); // медлит приложение, а не сервер
            if (sent && !readApp(link)) return true;
        }
    }
}
