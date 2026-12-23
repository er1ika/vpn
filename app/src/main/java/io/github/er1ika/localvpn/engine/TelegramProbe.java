package io.github.er1ika.localvpn.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** Проверяет, какие датацентры Telegram отвечают в этой сети, — теми же путями, что и сам VPN. */
public final class TelegramProbe {
    private static final long ANSWER_TIMEOUT_MS = 5_000;
    private static final int[] DATACENTERS = {1, 2, 3, 4, 5, Telegram.MEDIA_DATACENTER};
    /** Один перебор способов может не уложиться в одну попытку соединения. */
    private static final int ATTEMPTS = 4;

    private TelegramProbe() {}

    /**
     * Блокирует поток; прерывание останавливает проверку. Возвращает номера датацентров, которые не
     * ответили. Полный список — {@link #total()}.
     */
    public static Set<Integer> unreachable(EngineConfig config, DnsResolver resolver,
            SocketControl control, StrategyStore store) throws InterruptedException {
        StrategyMemory strategies = new StrategyMemory(store);
        strategies.reload();
        TelegramBridge bridge = new TelegramBridge(config, resolver, control, strategies);
        ExecutorService workers = Executors.newFixedThreadPool(DATACENTERS.length);
        try {
            List<Future<Boolean>> answers = new ArrayList<>();
            for (int dc : DATACENTERS) answers.add(workers.submit(() -> reaches(bridge, dc)));
            Set<Integer> result = new TreeSet<>();
            for (int i = 0; i < DATACENTERS.length; i++) {
                try {
                    if (!answers.get(i).get()) result.add(DATACENTERS[i]);
                } catch (ExecutionException e) {
                    result.add(DATACENTERS[i]);
                }
            }
            return result;
        } finally {
            workers.shutdownNow();
            bridge.close();
        }
    }

    public static int total() {
        return DATACENTERS.length;
    }

    private static boolean reaches(TelegramBridge bridge, int datacenter) {
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            for (TelegramBridge.Route route
                    : bridge.routes(Telegram.mainAddress(datacenter), 443, datacenter)) {
                if (Thread.currentThread().isInterrupted()) return false;
                if (ask(bridge, route)) return true;
            }
        }
        return false;
    }

    /** Отвечает ли датацентр на этом пути. */
    static boolean ask(TelegramBridge bridge, TelegramBridge.Route route) {
        byte[] hello = Telegram.hello();
        try (Selector selector = Selector.open();
                TelegramLink link = bridge.connect(route, selector)) {
            link.queue(hello, 0, hello.length);
            ByteArrayOutputStream reply = new ByteArrayOutputStream();
            long deadline = VpnEngine.now() + ANSWER_TIMEOUT_MS;
            while (true) {
                link.flush();
                byte[] data = link.receive();
                if (data == null) return false;
                reply.write(data, 0, data.length);
                if (reply.size() >= Telegram.REPLY) return Telegram.isReply(hello, reply.toByteArray());
                boolean sent = link.flush(); // в том числе ответ на «пинг»
                long left = deadline - VpnEngine.now();
                if (left <= 0) {
                    bridge.silent(route);
                    return false;
                }
                link.key().interestOps(SelectionKey.OP_READ | (sent ? 0 : SelectionKey.OP_WRITE));
                selector.selectedKeys().clear();
                if (selector.select(left) == 0 && Thread.currentThread().isInterrupted()) return false;
            }
        } catch (IOException e) {
            return false;
        }
    }

    /** Отчёт обо всех путях по отдельности, для разработки. */
    public static List<String> report(EngineConfig config, DnsResolver resolver,
            StrategyStore store) {
        List<String> lines = new ArrayList<>();
        for (int dc : new int[] {1, -1, 2, -2, 3, 4, -4, 5, -5, Telegram.MEDIA_DATACENTER}) {
            TelegramBridge bridge = new TelegramBridge(config, resolver, null,
                    new StrategyMemory(store));
            for (TelegramBridge.Route route
                    : bridge.routes(Telegram.mainAddress(dc), 443, dc)) {
                long started = VpnEngine.now();
                lines.add("DC" + dc + " " + route + ": " + (ask(bridge, route) ? "отвечает" : "молчит")
                        + ", мс: " + (VpnEngine.now() - started));
            }
        }
        return lines;
    }
}
