package io.github.er1ika.localvpn.engine;

import java.io.Closeable;
import java.io.IOException;
import java.nio.channels.SelectableChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Сердце приложения. Читает IP-пакеты из туннеля, завершает TCP и UDP прямо на телефоне и
 * открывает вместо приложений обычные сокеты к тем же серверам. Промежуточного сервера нет.
 *
 * <p>Все соединения обслуживает один поток, поэтому блокировок в них нет. Отдельный поток читает
 * туннель, ещё несколько ждут ответов DNS.
 */
public final class VpnEngine {
    public interface Listener {
        /** Туннель закрылся сам, без вызова {@link #stop()}. */
        void onTunnelLost(Throwable cause);
    }

    interface Selectable {
        void onSelected(int readyOps, long now);

        /** В этом соединении случилась ошибка: закрыть его, не трогая остальных. */
        void abort();
    }

    private static final class Packet {
        final byte[] data = new byte[EngineConfig.MTU];
        int length;
    }

    private static final int QUEUED_PACKETS = 128;
    private static final int MAX_TCP = 1000;
    private static final int MAX_UDP = 500;
    private static final long NEVER = Long.MAX_VALUE;

    final EngineConfig config;
    /** null, если платформа не даёт управлять сокетом. */
    final SocketControl control;
    final StrategyMemory strategies;
    final AddressMemory addresses;
    final HopMeter hops;
    final TelegramBridge telegram;
    /** Общий буфер чтения; им пользуется только поток движка. */
    final byte[] scratch = new byte[65536];

    private final TunDevice tun;
    private final Listener listener;
    private volatile Thread reader;
    private final DnsService dns;
    private final Selector selector;
    private final Ipv6 ipv6 = new Ipv6();
    private final int dnsIp = EngineConfig.ipToInt(EngineConfig.DNS_ADDRESS);

    private final ArrayBlockingQueue<Packet> inbox = new ArrayBlockingQueue<>(QUEUED_PACKETS);
    private final ArrayBlockingQueue<Packet> pool = new ArrayBlockingQueue<>(QUEUED_PACKETS);
    private final Queue<Runnable> tasks = new ConcurrentLinkedQueue<>();
    private final AtomicBoolean sleeping = new AtomicBoolean();

    private final Map<FlowKey, TcpConnection> tcp = new HashMap<>();
    private final Map<FlowKey, UdpSession> udp = new HashMap<>();
    private final ArrayDeque<TcpConnection> pendingAcks = new ArrayDeque<>();

    private volatile boolean running;
    private long nextTick = NEVER;
    private volatile long bytesUp;
    private volatile long bytesDown;
    private volatile int connections;

    public VpnEngine(TunDevice tun, EngineConfig config, DnsResolver resolver,
            SocketControl control, StrategyStore store, Listener listener) throws IOException {
        this.tun = tun;
        this.config = config;
        this.control = control;
        strategies = new StrategyMemory(store);
        tasks.add(strategies::reload);
        addresses = new AddressMemory(strategies, this::avoid);
        hops = new HopMeter(control);
        telegram = new TelegramBridge(config, resolver, control, strategies);
        this.listener = listener;
        dns = new DnsService(resolver);
        selector = Selector.open();
    }

    public void start() {
        running = true;
        startThread("vpn-engine", this::run);
        reader = startThread("vpn-reader", this::readTunnel);
    }

    private static Thread startThread(String name, Runnable body) {
        Thread t = Threads.create(body, name);
        t.setPriority(Thread.MAX_PRIORITY - 2); // на загруженном телефоне трафик не должен ждать
        t.start();
        return t;
    }

    /** Останавливает движок и закрывает туннель. Повторный вызов безвреден. */
    public void stop() {
        running = false;
        Thread reader = this.reader;
        if (reader != null && reader != Thread.currentThread()) reader.interrupt();
        dns.close();
        telegram.close();
        closeQuietly(tun);
        selector.wakeup();
    }

    /** Телефон сменил сеть: старые соединения мертвы, приложениям нужно открыть новые. */
    public void onNetworkChanged() {
        post(() -> {
            for (TcpConnection c : new ArrayList<>(tcp.values())) c.reset();
            for (UdpSession s : new ArrayList<>(udp.values())) closeUdp(s);
            strategies.reload(); // у другого оператора могут работать другие способы
            addresses.clear();
            hops.clear();
            dns.clearCache();
            ipv6.clear();
            telegram.reset();
        });
    }

    /** Сохранённые способы изменились снаружи. */
    public void reloadStrategies() {
        post(() -> {
            strategies.reload();
            addresses.clear();
        });
    }

    private void avoid(int ip) {
        dns.avoid(ip);
    }

    /** false и после {@link #stop}, и если туннель пропал. */
    public boolean isRunning() {
        return running;
    }

    public long bytesUp() {
        return bytesUp;
    }

    public long bytesDown() {
        return bytesDown;
    }

    /** Проверяет Telegram внутри работающего VPN: темп подключений у них общий. Блокирует поток. */
    public Map<Integer, TelegramProbe.Way> checkTelegram() throws InterruptedException {
        return TelegramProbe.check(telegram);
    }

    /** Соединения самого приложения Telegram с момента включения VPN. */
    public TelegramStats telegramStats() {
        return telegram.stats;
    }

    public int connections() {
        return connections;
    }

    public long dnsQueries() {
        return dns.queries;
    }

    public boolean dnsFailing() {
        return dns.failuresInRow >= 3;
    }

    // ---- Поток чтения туннеля ----

    private void readTunnel() {
        Throwable cause = null;
        try {
            while (running) {
                Packet p = pool.poll();
                if (p == null) p = new Packet();
                p.length = tun.read(p.data);
                if (p.length < 0) break;
                // Переполнение притормаживает чтение, но после stop() очередь больше никто
                // не освобождает: ждать put() навсегда нельзя.
                while (running && !inbox.offer(p, 100, TimeUnit.MILLISECONDS)) {
                    // Ждём места или остановки.
                }
                if (!running) break;
                if (sleeping.compareAndSet(true, false)) selector.wakeup();
            }
        } catch (IOException | InterruptedException | RuntimeException e) {
            cause = e;
        }
        lost(cause);
    }

    private void lost(Throwable cause) {
        if (!running) return;
        stop();
        listener.onTunnelLost(cause);
    }

    // ---- Поток движка ----

    private void run() {
        try {
            while (running) {
                for (Runnable task; (task = tasks.poll()) != null; ) {
                    try {
                        task.run();
                    } catch (RuntimeException e) {
                        unexpected(e); // один callback не должен останавливать весь туннель
                    }
                }
                long now = now();
                Packet p;
                for (int i = 0; i < QUEUED_PACKETS && (p = inbox.poll()) != null; i++) {
                    try {
                        handlePacket(p.data, p.length, now);
                    } catch (RuntimeException e) {
                        unexpected(e); // один странный пакет не должен ронять весь VPN
                    }
                    pool.offer(p);
                }
                for (TcpConnection c; (c = pendingAcks.poll()) != null; ) {
                    try {
                        c.sendPendingAck();
                    } catch (RuntimeException e) {
                        unexpected(e); // одно соединение не должно останавливать весь туннель
                    }
                }
                waitForEvents();
                now = now();
                Iterator<SelectionKey> it = selector.selectedKeys().iterator();
                while (it.hasNext()) {
                    SelectionKey key = it.next();
                    it.remove();
                    Selectable owner = (Selectable) key.attachment();
                    try {
                        if (key.isValid()) owner.onSelected(key.readyOps(), now);
                    } catch (RuntimeException e) {
                        unexpected(e);
                        owner.abort();
                    }
                }
                if (now >= nextTick) tick(now);
            }
        } catch (IOException | RuntimeException e) {
            lost(e);
        } finally {
            for (TcpConnection c : new ArrayList<>(tcp.values())) c.close();
            for (UdpSession s : new ArrayList<>(udp.values())) closeUdp(s);
            ipv6.clear();
            closeQuietly(selector);
        }
    }

    private void waitForEvents() throws IOException {
        sleeping.set(true);
        long timeout = nextTick == NEVER ? 0 : Math.max(1, nextTick - now()); // 0 — без ограничения
        if (inbox.isEmpty() && tasks.isEmpty() && pendingAcks.isEmpty() && running) {
            selector.select(timeout);
        } else {
            selector.selectNow();
        }
        sleeping.set(false);
    }

    private void tick(long now) {
        nextTick = NEVER;
        for (TcpConnection c : new ArrayList<>(tcp.values())) {
            try {
                wakeAt(c.tick(now));
            } catch (RuntimeException e) {
                unexpected(e);
                c.abort();
            }
        }
        for (UdpSession s : new ArrayList<>(udp.values())) {
            long expires = s.lastActive + UdpSession.IDLE_TIMEOUT_MS;
            if (now >= expires) closeUdp(s);
            else wakeAt(expires);
        }
    }

    private static void unexpected(RuntimeException e) {
        java.util.logging.Logger.getLogger("vpn").log(java.util.logging.Level.WARNING,
                "ошибка в одном соединении", e);
    }

    void wakeAt(long time) {
        nextTick = Math.min(nextTick, time);
    }

    private void post(Runnable task) {
        tasks.add(task);
        if (sleeping.compareAndSet(true, false)) selector.wakeup();
    }

    static long now() {
        return System.nanoTime() / 1_000_000;
    }

    // ---- Разбор пакетов ----

    private void handlePacket(byte[] p, int length, long now) {
        if (length >= Ipv6.HEADER && (p[0] & 0xf0) == 0x60) {
            byte[] reject = Ipv6.unreachable(p, length);
            if (reject != null) {
                writeTun(reject);
                return;
            }
            length = ipv6.toIpv4(p, length);
        }
        if (length < Packets.IP_HEADER || p[0] >>> 4 != 4) return;
        int header = (p[0] & 0x0f) * 4;
        int total = Packets.readShort(p, 2);
        // Фрагменты не собираем: TCP их не создаёт, а UDP длиннее MTU почти не встречается.
        boolean fragment = (Packets.readShort(p, 6) & 0x3fff) != 0;
        if (header < Packets.IP_HEADER || total > length || fragment) return;
        int src = Packets.readInt(p, 12);
        int dst = Packets.readInt(p, 16);
        int protocol = p[9] & 0xff;
        if (protocol == Packets.PROTO_TCP && total >= header + Packets.TCP_HEADER) {
            handleTcp(p, header, total, src, dst, now);
        } else if (protocol == Packets.PROTO_UDP && total >= header + Packets.UDP_HEADER) {
            handleUdp(p, header, total, src, dst, now);
        }
    }

    private void handleTcp(byte[] p, int t, int total, int src, int dst, long now) {
        int data = t + (p[t + 12] >> 4 & 0x0f) * 4;
        if (data < t + Packets.TCP_HEADER || data > total) return;
        int flags = p[t + 13];
        FlowKey key = new FlowKey(src, Packets.readShort(p, t), dst, Packets.readShort(p, t + 2));
        TcpConnection c = tcp.get(key);
        boolean syn = (flags & (Packets.SYN | Packets.ACK | Packets.RST)) == Packets.SYN;
        if (syn && c != null && !c.isRetransmittedSyn(Packets.readInt(p, t + 4))) {
            // toIpv4() уже сохранил адреса нового SYN: старый flow их не должен стереть.
            c.closeForReplacement(); // приложение заново использовало тот же порт
            c = null;
        }
        if (c != null) {
            c.onPacket(p, t, data, total, now);
        } else if (syn && dst != dnsIp && (Telegram.covers(dst)
                || !addresses.isClosed(dst, key.serverPort, now))) {
            if (tcp.size() >= MAX_TCP) evictOldestTcp();
            c = new TcpConnection(this, key);
            tcp.put(key, c);
            connections = tcp.size();
            c.open(p, t, data, now);
        } else {
            try {
                if ((flags & Packets.RST) == 0) refuse(key, p, t, total - data, flags);
            } finally {
                // Соединения для отвергнутого IPv6-потока не будет: временные адреса больше не нужны.
                if (key.clientIp == Ipv6.CLIENT) ipv6.removeTcp(key);
            }
        }
    }

    /** RST в ответ на пакет несуществующего соединения (RFC 9293, 3.10.7.1). */
    private void refuse(FlowKey key, byte[] p, int t, int dataLength, int flags) {
        boolean hasAck = (flags & Packets.ACK) != 0;
        int seq = hasAck ? Packets.readInt(p, t + 8) : 0;
        int consumed = dataLength + ((flags & Packets.SYN) != 0 ? 1 : 0)
                + ((flags & Packets.FIN) != 0 ? 1 : 0);
        int ack = hasAck ? 0 : Packets.readInt(p, t + 4) + consumed;
        writeTun(Packets.tcp(key.serverIp, key.serverPort, key.clientIp, key.clientPort, seq, ack,
                hasAck ? Packets.RST : Packets.RST | Packets.ACK, 0, new byte[0], p, 0, 0));
    }

    private void handleUdp(byte[] p, int u, int total, int src, int dst, long now) {
        int srcPort = Packets.readShort(p, u);
        int dstPort = Packets.readShort(p, u + 2);
        int data = u + Packets.UDP_HEADER;
        int len = Packets.readShort(p, u + 4) - Packets.UDP_HEADER;
        if (len < 0 || data + len > total) return;
        if (dstPort == 53) {
            // Перехватываем DNS к любому адресу: некоторые приложения не спрашивают систему.
            byte[] query = java.util.Arrays.copyOfRange(p, data, data + len);
            dns.handle(query, new DnsService.Reply() {
                @Override
                public void send(byte[] response) {
                    send(response, dns.currentGeneration());
                }

                @Override
                public void send(byte[] response, long generation) {
                    post(() -> {
                        // clearCache() мог уже выполниться, а этот callback ждёт в очереди движка.
                        // Generation берётся у каждого ответа, включая повторную отправку вопроса.
                        if (running && dns.isCurrent(generation)) {
                            writeTun(Packets.udp(dst, 53, src, srcPort, response, response.length));
                        }
                    });
                }
            });
        } else if (dst == dnsIp || (dstPort == 443 && config.blockQuic)) {
            writeTun(Packets.portUnreachable(p, u));
        } else {
            sendUdp(p, data, len, src, srcPort, dst, dstPort, now);
        }
    }

    private void sendUdp(byte[] p, int off, int len, int src, int srcPort, int dst, int dstPort,
            long now) {
        FlowKey key = new FlowKey(src, srcPort, 0, 0);
        UdpSession s = udp.get(key);
        if (s == null) {
            if (udp.size() >= MAX_UDP) evictOldestUdp();
            try {
                s = new UdpSession(this, src, srcPort);
            } catch (IOException e) {
                return; // кончились сокеты; UDP допускает потерю пакета
            }
            udp.put(key, s);
            wakeAt(now + UdpSession.IDLE_TIMEOUT_MS);
        }
        s.send(p, off, len, dst, dstPort, now);
    }

    private void evictOldestTcp() {
        TcpConnection oldest = null;
        for (TcpConnection c : tcp.values()) {
            if (oldest == null || c.lastActive < oldest.lastActive) oldest = c;
        }
        if (oldest != null) oldest.reset();
    }

    private void evictOldestUdp() {
        UdpSession oldest = null;
        for (UdpSession s : udp.values()) {
            if (oldest == null || s.lastActive < oldest.lastActive) oldest = s;
        }
        if (oldest != null) closeUdp(oldest);
    }

    // ---- Для соединений ----

    SelectionKey register(SelectableChannel channel, int ops, Selectable owner) throws IOException {
        return channel.register(selector, ops, owner);
    }

    void scheduleAck(TcpConnection c) {
        pendingAcks.add(c);
    }

    void writeTun(byte[] packet) {
        try {
            packet = ipv6.fromIpv4(packet);
            tun.write(packet, packet.length);
        } catch (IOException e) {
            // TCP повторит отправку, UDP допускает потерю. Закрытие туннеля заметит поток чтения.
        }
    }

    void remove(FlowKey key, TcpConnection connection) {
        remove(key, connection, false);
    }

    void remove(FlowKey key, TcpConnection connection, boolean replacing) {
        // Старый flow не должен удалить уже новый с тем же портом или его IPv6-адреса.
        boolean removed = tcp.remove(key, connection);
        if (removed && !replacing && key.clientIp == Ipv6.CLIENT) ipv6.removeTcp(key);
        connections = tcp.size();
    }

    void closeUdp(UdpSession s) {
        // Старая сессия не должна удалить уже созданную замену с тем же клиентским портом.
        udp.remove(new FlowKey(s.clientIp(), s.clientPort(), 0, 0), s);
        s.close();
    }

    void countUp(int bytes) {
        bytesUp += bytes;
    }

    void countDown(int bytes) {
        bytesDown += bytes;
    }

    static void closeQuietly(Closeable c) {
        if (c == null) return;
        try {
            c.close();
        } catch (IOException ignored) {
            // Закрываем в любом случае, делать с ошибкой нечего.
        }
    }
}
