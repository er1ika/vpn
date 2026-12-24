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
     * Блокирует поток.
     *
     * @param attempts адреса по порядку; могут повторяться
     * @param gap через сколько миллисекунд начинать следующую попытку
     * @param patience сколько ждать после последней
     */
    static SocketChannel connect(List<byte[]> attempts, int port, long gap, long patience)
            throws IOException {
        List<SocketChannel> opened = new ArrayList<>();
        SocketChannel winner = null;
        long started = VpnEngine.now();
        long deadline = started + gap * (attempts.size() - 1) + patience;
        try (Selector selector = Selector.open()) {
            int waiting = 0;
            while (winner == null && !Thread.currentThread().isInterrupted()) {
                long now = VpnEngine.now();
                int next = opened.size();
                boolean more = next < attempts.size();
                if (more && (waiting == 0 || now >= started + next * gap)) {
                    SocketChannel c = SocketChannel.open();
                    opened.add(c);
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
                if (now >= deadline || waiting == 0) break;
                selector.select(Math.max(1, (more ? Math.min(deadline, started + next * gap)
                        : deadline) - now));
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
        return winner;
    }
}
