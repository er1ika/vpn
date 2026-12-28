package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Узнаёт, какой TTL дать подделке, чтобы её увидели все фильтры по дороге, но не сам сервер.
 * Подключается к нему одновременно с разными TTL: соединения с меньшим, чем нужно, не открываются.
 */
final class HopMeter {
    private static final int MIN_TTL = 3;
    /** Фильтры стоят у оператора, то есть недалеко; дальше подделке лететь незачем. */
    private static final int MAX_TTL = 11;
    private static final long MIN_WAIT_MS = 400;
    private static final long MAX_WAIT_MS = 900; // раньше, чем ядро повторит запрос на подключение
    private static final int MAX_NETWORKS = 200;

    private final SocketControl control;
    /** Подходящий TTL для сети /24. */
    private final Map<Integer, Integer> known = new ConcurrentHashMap<>();
    private final Set<Integer> measuring = ConcurrentHashMap.newKeySet();

    HopMeter(SocketControl control) {
        this.control = control;
    }

    /** 0, если ещё не измерено. */
    int fakeTtl(int ip) {
        Integer ttl = known.get(ip >>> 8);
        return ttl == null ? 0 : ttl;
    }

    void clear() {
        known.clear();
    }

    /** Измеряет в отдельном потоке. Повторные вызовы для той же сети ничего не делают. */
    void measure(int ip, int port, long connectTime) {
        int network = ip >>> 8;
        if (control == null || known.containsKey(network) || !measuring.add(network)) return;
        Threads.create(() -> {
            try {
                int nearest = nearest(ip, port,
                        Math.max(MIN_WAIT_MS, Math.min(MAX_WAIT_MS, 3 * connectTime + 200)));
                // 12 — служебное значение «ни один TTL не ответил», а не измеренный TTL.
                // Закрытый порт не должен превращаться в постоянный fake TTL=11.
                if (nearest <= MAX_TTL) {
                    if (known.size() >= MAX_NETWORKS) known.clear();
                    known.put(network, nearest - 1);
                }
            } catch (IOException e) {
                // Не вышло — останутся обычные значения.
            } finally {
                measuring.remove(network);
            }
        }, "hops").start();
    }

    /** Наименьший TTL, с которым сервер отвечает. */
    private int nearest(int ip, int port, long wait) throws IOException {
        int nearest = MAX_TTL + 1;
        List<SocketChannel> channels = new ArrayList<>();
        try (Selector selector = Selector.open()) {
            InetSocketAddress server = new InetSocketAddress(
                    InetAddress.getByAddress(Packets.intToBytes(ip)), port);
            for (int ttl = MIN_TTL; ttl <= MAX_TTL; ttl++) {
                SocketChannel channel = SocketChannel.open();
                channels.add(channel);
                channel.configureBlocking(false);
                control.setTtl(channel, ttl);
                channel.register(selector, SelectionKey.OP_CONNECT, ttl);
                channel.connect(server);
            }
            long deadline = VpnEngine.now() + wait;
            for (long left; (left = deadline - VpnEngine.now()) > 0; ) {
                selector.select(left);
                for (SelectionKey key : selector.selectedKeys()) {
                    int ttl = (Integer) key.attachment();
                    try {
                        if (((SocketChannel) key.channel()).finishConnect()) {
                            nearest = Math.min(nearest, ttl);
                        }
                    } catch (IOException unreachable) {
                        // Маршрутизатор ответил, что TTL кончился по дороге.
                    }
                    key.cancel();
                }
                selector.selectedKeys().clear();
            }
        } finally {
            for (SocketChannel channel : channels) VpnEngine.closeQuietly(channel);
        }
        return nearest;
    }
}
