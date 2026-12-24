package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * Подключается с перехлёстом: не дождавшись ответа, открывает рядом ещё один сокет, и побеждает первый
 * ответивший.
 *
 * <p>Живой вход в Telegram фильтры пропускают не всегда: часть новых соединений теряется целиком. Ядро
 * повторяет запрос с того же порта, и он теряется снова, а новый сокет обычно проходит.
 */
final class Dialer {
    private Dialer() {}

    /** Ни один адрес не ответил: до маскировки и до сервера дело не дошло. */
    static final class Unreachable extends IOException {
        Unreachable() {
            super("адрес недоступен");
        }
    }

    /**
     * Темп подключений к одному адресу, общий для всех соединений. Часть фильтров глотает все новые
     * соединения, если их больше двух-трёх в секунду, а Telegram при запуске открывает сразу десяток.
     * Поэтому начинаем не спеша и ускоряемся, только если ничего не теряется.
     */
    static final class Pace {
        private static final long CAREFUL_MS = 350;
        private static final long FAST_MS = 30;
        /** Столько ответов подряд значит, что фильтра нет. */
        private static final int TRUST = 5;

        private long last = -CAREFUL_MS;
        private int passed;

        /** Возвращает 0, если подключаться можно сейчас, или сколько подождать. */
        synchronized long take(long now) {
            long wait = last + (passed >= TRUST ? FAST_MS : CAREFUL_MS) - now;
            if (wait > 0) return wait;
            last = now;
            return 0;
        }

        synchronized void answered() {
            passed++;
        }

        synchronized void lost() {
            passed = 0;
        }
    }

    /** Без ответа дольше этого — потерялось. */
    private static final long LOST_MS = 1_000;

    static SocketChannel connect(List<byte[]> attempts, int port, long gap, long patience)
            throws IOException {
        return connect(attempts, port, gap, patience, ip -> null);
    }

    /**
     * Блокирует поток.
     *
     * @param attempts адреса по порядку; могут повторяться
     * @param gap через сколько миллисекунд начинать следующую попытку
     * @param patience сколько ждать после последней
     * @param paces темп для адреса или null
     */
    static SocketChannel connect(List<byte[]> attempts, int port, long gap, long patience,
            Function<byte[], Pace> paces) throws IOException {
        List<SocketChannel> opened = new ArrayList<>();
        List<Long> times = new ArrayList<>();
        SocketChannel winner = null;
        long nextAt = VpnEngine.now();
        long deadline = Long.MAX_VALUE;
        int waiting = 0;
        int judged = 0; // о скольких попытках уже известно, что они потерялись или ответили
        try (Selector selector = Selector.open()) {
            while (winner == null && !Thread.currentThread().isInterrupted()) {
                long now = VpnEngine.now();
                while (judged < opened.size() && now >= times.get(judged) + LOST_MS) {
                    Pace pace = paces.apply(attempts.get(judged));
                    if (pace != null && opened.get(judged).isOpen()) pace.lost();
                    judged++;
                }
                int next = opened.size();
                boolean more = next < attempts.size();
                if (more && (waiting == 0 || now >= nextAt)) {
                    Pace pace = paces.apply(attempts.get(next));
                    long wait = pace == null ? 0 : pace.take(now);
                    if (wait == 0) {
                        SocketChannel c = SocketChannel.open();
                        opened.add(c);
                        times.add(now);
                        nextAt = now + gap;
                        if (opened.size() == attempts.size()) deadline = now + patience;
                        c.configureBlocking(false);
                        c.setOption(StandardSocketOptions.TCP_NODELAY, true);
                        c.register(selector, SelectionKey.OP_CONNECT);
                        try {
                            if (c.connect(new InetSocketAddress(
                                    InetAddress.getByAddress(attempts.get(next)), port))) {
                                winner = c;
                            }
                            waiting++;
                        } catch (IOException unreachable) {
                            c.close();
                        }
                        continue;
                    }
                    nextAt = now + wait;
                }
                if (now >= deadline || (waiting == 0 && !more)) break;
                selector.select(Math.max(1, (more ? nextAt : deadline) - now));
                for (SelectionKey key : selector.selectedKeys()) {
                    SocketChannel c = (SocketChannel) key.channel();
                    try {
                        if (winner == null && c.finishConnect()) winner = c;
                    } catch (IOException refused) {
                        c.close();
                        waiting--;
                    }
                }
                selector.selectedKeys().clear();
            }
        } finally {
            for (SocketChannel c : opened) if (c != winner) VpnEngine.closeQuietly(c);
        }
        if (winner == null) throw new Unreachable();
        Pace pace = paces.apply(attempts.get(opened.indexOf(winner)));
        if (pace != null) pace.answered();
        return winner;
    }
}
