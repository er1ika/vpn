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
    /** Столько ждём первого ответа, пока запрос ещё можно повторить другим соединением. */
    private static final long FIRST_ANSWER_MS = 6_000;
    /** Без движения Cloudflare закрывает соединение примерно через 92 секунды. */
    private static final long IDLE_PING_MS = 45_000;
    /** Приложение ждёт ответа: проверяем, жив ли сервер. */
    private static final long WAITING_PING_MS = 3_000;
    private static final long PONG_MS = 8_000;
    /** То же, когда перед «пингом» в очереди стоит отправляемый файл. */
    private static final long SLOW_PONG_MS = 30_000;
    private static final int LARGE_UPLOAD = 32 * 1024;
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
                if (selector.select(START_TIMEOUT_MS) == 0 || readApp(null) < 0) return;
            }
            TelegramBridge.Route failed = null;
            for (int i = 0; i < ATTEMPTS && replay != null; i++) {
                TelegramBridge.Route route = waitForRoute(selector, key, failed);
                if (route == null) return;
                key.interestOps(0);
                try (TelegramLink link = bridge.connect(route, target)) {
                    if (pump(route, link)) return;
                } catch (IOException e) {
                    // Путь закрыт или оборвался. Если ответа ещё не было, пробуем снова.
                }
                bridge.failed(route, 2);
                failed = route;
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
    private TelegramBridge.Route waitForRoute(Selector selector, SelectionKey key,
            TelegramBridge.Route failed) throws IOException {
        while (true) {
            TelegramBridge.Route route = bridge.route(target.datacenter, failed);
            if (route != null) return route;
            // Лишнее не читаем: пусть подождёт в сокете.
            key.interestOps(SelectionKey.OP_READ);
            selector.selectedKeys().clear();
            if (selector.select(CHECK_ROUTE_MS) > 0
                    && (readApp(null) < 0 || replay.size() > MAX_REPLAY)) {
                return null;
            }
        }
    }

    /** Возвращает число байтов; -1 — приложение закрыло соединение. */
    private int readApp(TelegramLink link) throws IOException {
        buffer.clear();
        int n = app.read(buffer);
        if (n < 0) return n;
        if (link != null) link.queue(buffer.array(), 0, n);
        if (replay != null) {
            replay.write(buffer.array(), 0, n);
            if (link != null && replay.size() > MAX_REPLAY) replay = null;
        }
        return n;
    }

    /** Возвращает false, если соединение оборвалось до первого ответа. */
    private boolean pump(TelegramBridge.Route route, TelegramLink link) throws IOException {
        Selector selector = link.selector;
        SelectionKey key = app.register(selector, 0);
        byte[] start = replay.toByteArray();
        link.queue(start, 0, start.length);
        boolean pings = link.ping();
        ByteBuffer toApp = ByteBuffer.allocate(0);
        long received = 0;
        long started = VpnEngine.now();
        long lastData = started;
        long pingedAt = started;
        /** Отправлено с тех пор, как от сервера в последний раз что-то пришло. */
        long unanswered = start.length;
        long unansweredSince = started;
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
                        bridge.proved(route, link);
                    }
                    received += data.length;
                    lastData = VpnEngine.now();
                    unanswered = 0;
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
                    bridge.frozen(route, link);
                    return true;
                }
            }
            if (waitsForServer && pings) {
                long now = VpnEngine.now();
                long next;
                if (received == 0 && replay != null && link.heardAt < started) {
                    next = started + FIRST_ANSWER_MS;
                    if (now >= next) return false; // молчит даже на «пинг»
                } else if (link.heardAt < pingedAt) {
                    next = pingedAt + (unanswered > LARGE_UPLOAD ? SLOW_PONG_MS : PONG_MS);
                    if (now >= next && link.answersPings) {
                        // Соединение умерло молча. Закрываем, чтобы приложение не ждало зря.
                        bridge.failed(route, 1);
                        return true;
                    }
                    if (now >= next) next = now + IDLE_PING_MS;
                } else {
                    next = link.heardAt + IDLE_PING_MS;
                    if (unanswered > 0) {
                        next = Math.min(next,
                                Math.max(unansweredSince, pingedAt) + WAITING_PING_MS);
                    }
                    if (now >= next) {
                        link.ping();
                        pingedAt = now;
                        continue;
                    }
                }
                wait = wait == 0 ? next - now : Math.min(wait, next - now);
            }
            key.interestOps((sent ? SelectionKey.OP_READ : 0)
                    | (toApp.hasRemaining() ? SelectionKey.OP_WRITE : 0));
            link.key().interestOps((sent ? 0 : SelectionKey.OP_WRITE)
                    | (waitsForServer ? SelectionKey.OP_READ : 0));
            selector.selectedKeys().clear();
            selector.select(wait);
            if (!waitsForServer) { // медлит приложение, а не сервер
                lastData = VpnEngine.now();
                link.heardAt = lastData;
            }
            int read = sent ? readApp(link) : 0;
            if (read > 0) {
                if (unanswered == 0) unansweredSince = VpnEngine.now();
                unanswered += read;
            }
            if (read < 0) {
                if (received == 0 && VpnEngine.now() - started > SILENCE_MS) bridge.failed(route, 1);
                return true;
            }
        }
    }
}
