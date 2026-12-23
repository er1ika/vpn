package io.github.er1ika.localvpn.engine;

import java.lang.reflect.*;
import java.nio.channels.SelectionKey;
import java.util.*;
import java.util.concurrent.*;

public final class Experiment {
    static TelegramBridge bridge;
    static final List<String> out = Collections.synchronizedList(new ArrayList<>());
    static Method open;

    static TelegramLink open(TelegramBridge.Route r) throws Exception {
        return (TelegramLink) open.invoke(bridge, r, TelegramBridge.Target.main(r.number));
    }

    /** Байты за время; closed[0] — закрыто. */
    static int read(TelegramLink l, long ms, int enough, boolean[] closed) throws Exception {
        long end = VpnEngine.now() + ms; int n = 0;
        while (n < enough) {
            boolean sent = l.flush();
            byte[] d = l.receive();
            if (d == null) { closed[0] = true; break; }
            n += d.length;
            if (d.length > 0) continue;
            long left = end - VpnEngine.now();
            if (left <= 0) break;
            l.key().interestOps(SelectionKey.OP_READ | (sent ? 0 : SelectionKey.OP_WRITE));
            l.selector.selectedKeys().clear();
            l.selector.select(left);
        }
        return n;
    }

    static void frame(TelegramLink l, int code, byte[] data) throws Exception {
        Method f = l.getClass().getDeclaredMethod("frame", int.class, byte[].class, int.class);
        f.setAccessible(true); f.invoke(l, code, data, data.length);
    }

    interface Body { String run(TelegramLink l, Telegram.Quiz q, boolean[] closed) throws Exception; }

    static void test(ExecutorService pool, String name, TelegramBridge.Route r, Body b) {
        pool.execute(() -> {
            long t = VpnEngine.now(); String s; boolean[] c = {false};
            try (TelegramLink l = open(r)) { s = b.run(l, new Telegram.Quiz(), c); }
            catch (Throwable e) { Throwable x = e.getCause() == null ? e : e.getCause(); s = "ERR " + x; }
            out.add("DC" + r.number + " " + r.kind + " " + name + ": " + s + (c[0] ? " ЗАКРЫТО" : "") + " " + (VpnEngine.now() - t) + "мс");
        });
    }

    public static void main(String[] a) throws Exception {
        open = TelegramBridge.class.getDeclaredMethod("open", TelegramBridge.Route.class, TelegramBridge.Target.class);
        open.setAccessible(true);
        bridge = new TelegramBridge(new EngineConfig(null, true, true), new DohResolver("https://1.1.1.1/dns-query"), null,
                new StrategyMemory(new StrategyStore() {
                    public Map<String, Desync> load() { return new HashMap<>(); }
                    public void save(String s, Desync d) {}
                }));
        ExecutorService pool = Executors.newFixedThreadPool(8);
        for (int dc : new int[] {2, 5}) {
            List<TelegramBridge.Route> all = new ArrayList<>();
            bridge.plan(dc, 0, all, new ArrayList<>());
            Set<TelegramBridge.Kind> seen = new HashSet<>();
            for (TelegramBridge.Route r : all) {
                if (!seen.add(r.kind) || r.kind == TelegramBridge.Kind.SPARE_TLS) continue;
                for (int n : new int[] {5, 20, 60, 150, 330}) {
                    test(pool, "сразу " + n, r, (l, q, c) -> {
                        l.queue(q.start, 0, q.start.length);
                        int first = read(l, 4000, 41, c);
                        byte[] m = q.questions(n); l.queue(m, 0, m.length);
                        return first + "+" + read(l, 4000, 1 << 20, c);
                    });
                }
                test(pool, "по одному", r, (l, q, c) -> {
                    l.queue(q.start, 0, q.start.length);
                    int total = read(l, 4000, 41, c), k = 1; long t = VpnEngine.now();
                    while (!c[0] && VpnEngine.now() - t < 12000) {
                        byte[] m = q.questions(1); l.queue(m, 0, m.length);
                        int g = read(l, 3000, 41, c); if (g == 0) break; total += g; k++;
                    }
                    return k + " ответов, " + total + " байт";
                });
                test(pool, "по 10", r, (l, q, c) -> {
                    l.queue(q.start, 0, q.start.length);
                    int total = read(l, 4000, 41, c), k = 1; long t = VpnEngine.now();
                    while (!c[0] && VpnEngine.now() - t < 12000) {
                        byte[] m = q.questions(10); l.queue(m, 0, m.length);
                        int g = read(l, 3000, 700, c); if (g == 0) break; total += g; k += 10;
                    }
                    return k + " вопросов, " + total + " байт";
                });
                test(pool, "простой 110с после вопроса", r, (l, q, c) -> {
                    l.queue(q.start, 0, q.start.length); int f = read(l, 4000, 41, c);
                    long t = VpnEngine.now(); read(l, 110000, 1, c);
                    long idle = VpnEngine.now() - t; if (c[0]) return "умерло через " + idle;
                    byte[] m = q.questions(1); l.queue(m, 0, m.length);
                    return f + ", потом " + read(l, 4000, 41, c);
                });
                if (r.kind == TelegramBridge.Kind.DIRECT) continue;
                for (int s : new int[] {20, 45, 110}) test(pool, "заготовка " + s + "с", r, (l, q, c) -> {
                    long t = VpnEngine.now(); read(l, s * 1000L, 1, c);
                    long idle = VpnEngine.now() - t; if (c[0]) return "умерло через " + idle;
                    l.queue(q.start, 0, q.start.length); return "ответ " + read(l, 4000, 41, c);
                });
                for (int code : new int[] {9, 10}) for (int size : new int[] {0, 4}) for (boolean before : new boolean[] {true, false})
                    test(pool, (code == 9 ? "ping " : "pong ") + size + (before ? " до" : " после"), r, (l, q, c) -> {
                        if (before) { frame(l, code, new byte[size]); read(l, 1500, 1, c); if (c[0]) return "сразу"; }
                        l.queue(q.start, 0, q.start.length); int f = read(l, 3000, 41, c);
                        if (!before) { frame(l, code, new byte[size]); read(l, 1500, 1, c); }
                        String p = l.answersPings ? " pong есть " : " pong нет ";
                        if (c[0]) return f + p;
                        byte[] m = q.questions(1); l.queue(m, 0, m.length);
                        return f + p + read(l, 3000, 41, c);
                    });
            }
        }
        pool.shutdown(); pool.awaitTermination(15, TimeUnit.MINUTES);
        Collections.sort(out);
        for (String s : out) System.out.println(s);
        System.exit(0);
    }
}
