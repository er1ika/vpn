package io.github.er1ika.localvpn.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;

/** Одно соединение Telegram. Работает в своём потоке, с движком связано локальным сокетом. */
final class TelegramTunnel {
    private static final long START_TIMEOUT_MS = 10_000;
    private static final long CHECK_ROUTE_MS = 250;
    private static final long CUT_TIMEOUT_MS = 6_000;
    /** Если приложение ушло, прождав столько без ответа, виноват, скорее всего, путь. */
    private static final long SILENCE_MS = 5_000;
    private static final int ATTEMPTS = 4;
    private static final int PROVED_BYTES = 64 * 1024;
    /** Больше этого для повторной отправки не храним. */
    private static final int MAX_REPLAY = 256 * 1024;

    private final TelegramBridge bridge;
    private final SocketChannel app;
    private final TelegramBridge.Target target;
    private final ByteBuffer buffer = ByteBuffer.allocate(32 * 1024);
    /** Всё, что отправило приложение до первого ответа; null — повторять уже нельзя. */
    private ByteArrayOutputStream replay = new ByteArrayOutputStream();

    TelegramTunnel(TelegramBridge bridge, SocketChannel app, TelegramBridge.Target target) {
        this.bridge = bridge;
        this.app = app;
        this.target = target;
    }

    void run() {
        try (Selector selector = Selector.open()) {
            SelectionKey key = app.register(selector, SelectionKey.OP_READ);
            while (replay.size() < Telegram.HEADER) {
                selector.selectedKeys().clear();
                if (selector.select(START_TIMEOUT_MS) == 0 || !readApp(null)) return;
            }
            for (int i = 0; i < ATTEMPTS && replay != null; i++) {
                TelegramBridge.Route route = waitForRoute(selector, key);
                if (route == null) return;
                key.interestOps(0);
                try (TelegramLink link = bridge.connect(route, target, selector)) {
                    if (pump(route, link, selector, key)) return;
                } catch (IOException e) {
                    // Путь закрыт или оборвался. Если ответа ещё не было, пробуем снова.
                }
                bridge.failed(route, 2);
            }
        } catch (IOException | RuntimeException e) {
            // Закрываем соединение: приложение откроет новое.
        } finally {
            VpnEngine.closeQuietly(app);
        }
    }

    /**
     * Ждёт, пока путь найдётся, сколько бы ни ждало приложение: если закрыть соединение сразу, оно
     * тут же откроет новое. Возвращает null, если приложение ушло.
     */
    private TelegramBridge.Route waitForRoute(Selector selector, SelectionKey key)
            throws IOException {
        while (true) {
            TelegramBridge.Route route = bridge.route(target.datacenter);
            if (route != null) return route;
            // Лишнее не читаем: пусть подождёт в сокете.
            key.interestOps(SelectionKey.OP_READ);
            selector.selectedKeys().clear();
            if (selector.select(CHECK_ROUTE_MS) > 0
                    && (!readApp(null) || replay.size() > MAX_REPLAY)) {
                return null;
            }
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

    /** Возвращает false, если соединение оборвалось до первого ответа. */
    private boolean pump(TelegramBridge.Route route, TelegramLink link, Selector selector,
            SelectionKey key) throws IOException {
        byte[] start = replay.toByteArray();
        link.queue(start, 0, start.length);
        ByteBuffer toApp = ByteBuffer.allocate(0);
        long received = 0;
        long started = VpnEngine.now();
        long lastData = started;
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
            if (waitsForServer && link.incomplete()) {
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
            if (sent && !readApp(link)) {
                if (received == 0 && VpnEngine.now() - started > SILENCE_MS) bridge.failed(route, 1);
                return true;
            }
        }
    }
}
