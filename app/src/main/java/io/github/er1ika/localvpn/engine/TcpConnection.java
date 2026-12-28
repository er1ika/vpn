package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.SocketChannel;
import java.util.ArrayDeque;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Одно TCP-соединение. С одной стороны — упрощённый TCP-стек, который общается с приложением
 * через туннель, с другой — обычный сокет к серверу.
 *
 * <p>До приложения данные идут внутри телефона, поэтому управление перегрузкой не нужно. Повторная
 * отправка всё же нужна: ядро может отбросить пакет при переполнении очереди.
 */
final class TcpConnection implements VpnEngine.Selectable {
    private static final int BUFFER = 256 * 1024;
    private static final int WINDOW_SHIFT = 3;
    private static final int READ_PER_EVENT = 256 * 1024;

    private static final long CONNECT_TIMEOUT_MS = 20_000;
    /**
     * Через сколько проверить, не закрыт ли адрес: если другие серверы отвечают, а этот нет, быстрый
     * отказ полезнее ожидания — приложение сразу перейдёт к следующему адресу.
     */
    private static final long SLOW_CONNECT_MS = 4_000;
    /** То же для Telegram: часть соединений там теряется целиком, а новое обычно проходит. */
    private static final long REDIAL_MS = 1_000;
    private static final long RECHECK_MS = 2_000;
    private static final long WEBSITE_CONNECT_MS = 10_000;
    private static final long HELLO_TIMEOUT_MS = 500;
    /** Сколько соединение с адресом Telegram может молчать, пока неясно, куда его направить. */
    private static final long UNDECIDED_TIMEOUT_MS = 60_000;
    /** Сколько ждать первого байта от сервера, прежде чем сменить способ. */
    private static final long MIN_RESPONSE_TIMEOUT_MS = 1_200;
    private static final long MAX_RESPONSE_TIMEOUT_MS = 3_000;
    /**
     * Фильтр может пропустить первые 15–20 КБ и заморозить соединение. Дальше этой границы
     * заморозку уже не ищем.
     */
    private static final int WATCHED_BYTES = 64 * 1024;
    /** Пауза посреди TLS-записи: сервер их так не делает. */
    private static final long CUT_TIMEOUT_MS = 4_000;
    /**
     * Нет ответа на запрос, хотя данных пришло примерно столько, сколько пропускает фильтр. Бывает
     * и у исправных сайтов, поэтому это лишь подозрение.
     */
    private static final long SILENCE_TIMEOUT_MS = 10_000;
    private static final int SILENCE_MIN_BYTES = 12 * 1024;
    private static final int SILENCE_MAX_BYTES = 32 * 1024;
    private static final long RTO_MS = 300;
    private static final int MAX_RETRANSMITS = 8;
    private static final long PROBE_MS = 1_000;
    private static final long MAX_PROBE_MS = 30_000;
    private static final long HALF_CLOSED_TIMEOUT_MS = 120_000;
    private static final long IDLE_TIMEOUT_MS = 2 * 60 * 60_000;

    private static final byte TLS_ALERT = 0x15;
    private static final byte[] NO_BYTES = new byte[0];

    /** Отправленный, но ещё не подтверждённый приложением пакет. */
    private static final class Segment {
        final byte[] packet;
        final int endSeq;

        Segment(byte[] packet, int endSeq) {
            this.packet = packet;
            this.endSeq = endSeq;
        }
    }

    private final VpnEngine engine;
    private final FlowKey key;
    long lastActive;
    private boolean closed;

    // Сторона приложения
    private int initialSeq;
    private int receiveNext;
    private int sendNext = ThreadLocalRandom.current().nextInt();
    private int sendUnacked = sendNext;
    private int clientWindow;
    private int clientShift;
    private boolean windowScaling;
    private int maxSegment = 536;
    private boolean accepted; // SYN-ACK отправлен
    private boolean clientFinished;
    private boolean ackPending;
    private int advertisedFree;
    private final ArrayDeque<Segment> unacked = new ArrayDeque<>();
    private int duplicateAcks;
    private int recoverUntil;
    private boolean recovering;
    private long retransmitAt;
    private long retransmitDelay = RTO_MS;
    private int retransmits;
    private long probeAt;
    private long probeDelay = PROBE_MS;

    // Сторона сервера
    private SocketChannel channel;
    private SelectionKey selection;
    private boolean connected;
    /**
     * Адрес принадлежит Telegram, и куда подключаться, станет ясно по первым данным: на тех же
     * адресах работают и датацентры, и сайты вроде t.me.
     */
    private boolean undecided;
    private long connectDeadline;
    private long connectCheckAt;
    /** Сколько раз подключение к адресу Telegram начато заново. */
    private int redials;
    private boolean outputShut;
    private boolean serverFinished;
    private boolean gotResponse;
    private final ArrayDeque<byte[]> toServer = new ArrayDeque<>();
    private int toServerOffset; // сколько байтов первого элемента уже отправлено
    private int toServerBytes;

    // Маскировка ClientHello
    private boolean helloHandled;
    /** До каких пор ждать остаток ClientHello; 0 — не ждём. */
    private long helloDeadline;
    /** Сервер мог попросить повторить ClientHello, и имя сайта в нём снова видно. */
    private boolean mayRepeatHello;
    /** ClientHello целиком — пока его ещё можно отправить заново другим способом. */
    private byte[] hello;
    private ClientHello helloInfo;
    private int strategyIndex;
    /** Способ, которым реально ушло рукопожатие: запасной вместо запрошенного, если основной не собрался. */
    private int effectiveIndex;
    private int strategiesTried;
    private Desync desync;
    private Desync effectiveDesync;
    /** Неотправленный остаток ChangeCipherSpec перед повторным ClientHello. */
    private ByteBuffer repeatedPrefix;
    private HelloSender sender;
    /** Когда продолжить отправку ClientHello; 0 — он уже отправлен. */
    private long senderAt;
    private long connectStarted;
    private long connectTime;
    private long responseDeadline;

    // Поиск заморозки после удачного начала
    /** null — следить уже не нужно. */
    private TlsRecords records;
    private int watchedBytes;
    private long lastServerData;
    /** Когда приложение отправило запрос, на который пока нет ответа; 0 — не ждём. */
    private long requestAt;
    private boolean clientReplied;

    TcpConnection(VpnEngine engine, FlowKey key) {
        this.engine = engine;
        this.key = key;
    }

    // ---- Открытие ----

    void open(byte[] p, int t, int optionsEnd, long now) {
        initialSeq = Packets.readInt(p, t + 4);
        receiveNext = initialSeq + 1;
        clientWindow = Packets.readShort(p, t + 14);
        readOptions(p, t + Packets.TCP_HEADER, optionsEnd);
        lastActive = now;
        if (Telegram.covers(key.serverIp)) {
            undecided = true;
            connectDeadline = now + UNDECIDED_TIMEOUT_MS;
            engine.wakeAt(connectDeadline);
            accept(now);
        } else {
            connect(now);
        }
    }

    private void readOptions(byte[] p, int off, int end) {
        while (off < end && p[off] != 0) {
            if (p[off] == 1) {
                off++;
                continue;
            }
            if (off + 1 >= end) return;
            int size = p[off + 1] & 0xff;
            if (size < 2 || off + size > end) return;
            if (p[off] == 2 && size == 4) {
                maxSegment = Math.max(64, Packets.readShort(p, off + 2));
            } else if (p[off] == 3 && size == 3) {
                windowScaling = true;
                clientShift = Math.min(14, p[off + 2]);
            }
            off += size;
        }
        maxSegment = Math.min(maxSegment,
                EngineConfig.MTU - Packets.IP_HEADER - Packets.TCP_HEADER);
    }

    boolean isRetransmittedSyn(int seq) {
        return seq == initialSeq;
    }

    private void connect(long now) {
        connected = false;
        connectStarted = now;
        connectDeadline = now + CONNECT_TIMEOUT_MS;
        dial(now);
    }

    private void dial(long now) {
        boolean telegram = Telegram.covers(key.serverIp);
        // На медленной связи ответ идёт дольше секунды, поэтому ждём с каждым разом дольше.
        connectCheckAt = now + (telegram ? REDIAL_MS << Math.min(redials, 3) : SLOW_CONNECT_MS);
        engine.wakeAt(connectCheckAt);
        int ip = telegram ? Telegram.website(key.serverIp, redials) : key.serverIp;
        try {
            channel = SocketChannel.open();
            channel.configureBlocking(false);
            channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
            selection = engine.register(channel, SelectionKey.OP_CONNECT, this);
            // Ответ приложению — только после настоящего подключения: иначе отказ сервера
            // выглядел бы как успешное соединение, которое сразу оборвалось.
            if (channel.connect(new InetSocketAddress(
                    InetAddress.getByAddress(Packets.intToBytes(ip)), key.serverPort))) {
                onConnected(now);
            }
        } catch (IOException e) {
            reset();
        }
    }

    private void onConnected(long now) throws IOException {
        connected = true;
        connectCheckAt = 0;
        connectTime = now - connectStarted;
        if (!accepted) accept(now);
        else if (hello != null) sendHello(now);
        flush(now);
        updateInterest();
    }

    private void accept(long now) {
        accepted = true;
        byte[] options = windowScaling
                ? new byte[] {2, 4, 0, 0, 1, 3, 3, WINDOW_SHIFT} : new byte[] {2, 4, 0, 0};
        Packets.writeShort(options, 2, EngineConfig.MTU - Packets.IP_HEADER - Packets.TCP_HEADER);
        send(Packets.SYN | Packets.ACK, options, NO_BYTES, 0, 0, now);
    }

    /** Решает по первым данным, куда направить соединение с адресом Telegram. */
    private void decide(long now) throws IOException {
        if (toServerBytes == 0) {
            if (clientFinished) reset();
            return;
        }
        byte[] start = queued();
        boolean tls = start.length >= 6 && ClientHello.looksLikeTls(start, start.length);
        boolean expired = helloDeadline != 0 && now >= helloDeadline;
        int needed = tls ? ClientHello.recordLength(start, start.length) : Telegram.HEADER;
        if (start.length < needed && !clientFinished && !expired) {
            if (helloDeadline == 0) helloDeadline = now + HELLO_TIMEOUT_MS;
            engine.wakeAt(helloDeadline);
            return;
        }
        undecided = false;
        helloDeadline = 0;
        int datacenter = tls || start.length < Telegram.HEADER || Telegram.framing(start) == 0
                ? 0 : Telegram.datacenter(key.serverIp, start);
        if (datacenter == 0) {
            if (!Telegram.isWebsite(start)) {
                engine.telegram.stats.unknown();
                reset();
                return;
            }
            connect(now); // сайт вроде t.me: подключаемся как обычно
            connectDeadline = Math.min(connectDeadline, now + WEBSITE_CONNECT_MS);
            engine.wakeAt(connectDeadline);
            return;
        }
        helloHandled = true; // маскировкой занимается TelegramBridge
        channel = engine.telegram.open(key.serverIp, key.serverPort, datacenter);
        selection = engine.register(channel, 0, this);
        onConnected(now);
    }

    private byte[] queued() {
        byte[] all = new byte[toServerBytes];
        int len = 0;
        for (byte[] chunk : toServer) {
            System.arraycopy(chunk, 0, all, len, chunk.length);
            len += chunk.length;
        }
        return all;
    }

    // ---- Пакеты от приложения ----

    void onPacket(byte[] p, int t, int data, int end, long now) {
        int flags = p[t + 13];
        int seq = Packets.readInt(p, t + 4);
        if ((flags & Packets.RST) != 0) {
            // Чужой RST с номером вне окна игнорируем.
            if (seq - receiveNext >= 0 && seq - receiveNext <= BUFFER) close();
            return;
        }
        if (!accepted) return; // повтор SYN, пока сервер ещё не ответил
        if ((flags & Packets.SYN) != 0) {
            retransmit(now); // SYN-ACK потерялся
            return;
        }
        if ((flags & Packets.ACK) == 0) return;
        lastActive = now;
        onAck(Packets.readInt(p, t + 8), Packets.readShort(p, t + 14) << clientShift,
                end == data && (flags & Packets.FIN) == 0, now);
        if (closed) return;
        if (end > data || (flags & Packets.FIN) != 0) {
            onData(p, seq, data, end - data, (flags & Packets.FIN) != 0, now);
        } else if (seq != receiveNext) {
            requestAck(); // проверка keepalive: без ответа ядро разорвёт соединение
        }
        if (!closed) finishIfDone();
        if (!closed) updateInterest();
    }

    private void onAck(int ack, int window, boolean pure, long now) {
        int advance = ack - sendUnacked;
        if (advance > 0 && ack - sendNext <= 0) {
            sendUnacked = ack;
            while (!unacked.isEmpty() && unacked.peek().endSeq - ack <= 0) unacked.poll();
            duplicateAcks = 0;
            retransmits = 0;
            retransmitDelay = RTO_MS;
            scheduleRetransmit(now);
            if (recovering) {
                if (ack - recoverUntil >= 0) recovering = false;
                else retransmit(now); // подтверждена часть: потерян и следующий пакет
            }
        } else if (advance == 0 && pure && window == clientWindow && !unacked.isEmpty()
                && ++duplicateAcks == 3 && !recovering) {
            recovering = true;
            recoverUntil = sendNext;
            retransmit(now);
        }
        clientWindow = window;
        if (window > 0) {
            probeAt = 0;
            probeDelay = PROBE_MS;
        }
    }

    private void onData(byte[] p, int seq, int data, int len, boolean fin, long now) {
        requestAck();
        int skip = receiveNext - seq;
        if (skip < 0 || skip > len || clientFinished) return; // дыра или полный повтор
        int fresh = len - skip;
        if (helloHandled && !connected) return; // переподключение: приложение пришлёт ещё раз
        // Принимаем только влезающее в окно: остаток приложение пришлёт снова, а FIN без него
        // последовательность образуется лишь после полного сегмента.
        int accepted = Math.min(fresh, freeSpace());
        if (accepted > 0) {
            if (records != null) onReplyToServer(p[data + skip], now);
            byte[] chunk = new byte[accepted];
            System.arraycopy(p, data + skip, chunk, 0, accepted);
            toServer.add(chunk);
            toServerBytes += accepted;
            receiveNext += accepted;
            engine.countUp(accepted);
            // После ClientHello ушло что-то ещё: повторить рукопожатие уже нельзя.
            if (helloHandled) forgetHello();
        }
        if (fin && accepted == fresh) {
            receiveNext++;
            clientFinished = true;
        }
        try {
            flush(now);
        } catch (IOException e) {
            serverFailed(now);
        }
    }

    /** Приложение отправило данные после первого ответа сервера. */
    private void onReplyToServer(byte first, long now) {
        if (!clientReplied) {
            clientReplied = true;
            if (first == TLS_ALERT && effectiveDesync().risky()) {
                // Подделка дошла до сервера, и ответил он на неё.
                engine.addresses.reject(helloInfo.host, key.serverIp, effectiveIndex);
                records = null;
                return;
            }
        }
        if (requestAt == 0) {
            requestAt = now;
            engine.wakeAt(now + SILENCE_TIMEOUT_MS);
        }
    }

    // ---- В сторону сервера ----

    private void flush(long now) throws IOException {
        if (undecided) {
            decide(now);
            return;
        }
        if (!connected || (!helloHandled && !handleHello(now)) || senderAt != 0
                || (mayRepeatHello && !handleRepeatedHello(now))) return;
        writeQueue();
        if (toServer.isEmpty() && clientFinished && !outputShut) {
            outputShut = true;
            channel.shutdownOutput();
        }
        updateInterest();
    }

    private void writeQueue() throws IOException {
        while (!toServer.isEmpty()) {
            byte[] chunk = toServer.peek();
            int written = channel.write(
                    ByteBuffer.wrap(chunk, toServerOffset, chunk.length - toServerOffset));
            toServerOffset += written;
            toServerBytes -= written;
            if (toServerOffset < chunk.length) break;
            toServer.poll();
            toServerOffset = 0;
        }
        // Окно было почти закрыто и снова открылось: сообщаем об этом приложению.
        if (advertisedFree < BUFFER / 4 && freeSpace() > BUFFER / 2 && accepted) requestAck();
    }

    /** Возвращает false, если нужно подождать остаток ClientHello. */
    private boolean handleHello(long now) throws IOException {
        if (toServerBytes == 0 && !clientFinished) return false;
        byte[] start = queued();
        int len = start.length;
        boolean tls = engine.config.desync != Desync.NONE && ClientHello.looksLikeTls(start, len);
        boolean complete = len >= ClientHello.recordLength(start, len);
        boolean expired = helloDeadline != 0 && now >= helloDeadline;
        if (tls && !complete && !clientFinished && !expired) {
            if (helloDeadline == 0) helloDeadline = now + HELLO_TIMEOUT_MS;
            engine.wakeAt(helloDeadline);
            return false;
        }
        helloHandled = true;
        helloDeadline = 0;
        helloInfo = tls && complete ? ClientHello.parse(start, len) : null;
        if (helloInfo == null) return true;
        toServer.clear();
        toServerBytes = 0;
        hello = start;
        if (isAuto()) strategyIndex = engine.addresses.startFor(helloInfo.host, key.serverIp);
        sendHello(now);
        return true;
    }

    /**
     * Если сервер не понял ключей приложения, он просит повторить ClientHello (RFC 8446, 4.1.4).
     * Отправляем его тем же способом, что и первый. Возвращает false, если нужно подождать остаток.
     */
    private boolean handleRepeatedHello(long now) throws IOException {
        if (toServerBytes == 0 || !gotResponse) return true;
        byte[] data = queued();
        // Перед ним обычно стоит пустое сообщение ChangeCipherSpec.
        int start = data[0] == 0x14 ? Math.min(6, data.length) : 0;
        byte[] rest = java.util.Arrays.copyOfRange(data, start, data.length);
        if (rest.length == 0) return true; // ClientHello ещё впереди
        boolean tls = ClientHello.looksLikeTls(rest, rest.length);
        boolean expired = helloDeadline != 0 && now >= helloDeadline;
        if (tls && rest.length < ClientHello.recordLength(rest, rest.length) && !clientFinished
                && !expired) {
            if (helloDeadline == 0) helloDeadline = now + HELLO_TIMEOUT_MS;
            engine.wakeAt(helloDeadline);
            return false;
        }
        helloDeadline = 0;
        mayRepeatHello = false;
        ClientHello repeated = tls ? ClientHello.parse(rest, rest.length) : null;
        if (repeated == null) return true;
        toServer.clear();
        toServerBytes = 0;
        toServerOffset = 0;
        sender = new HelloSender(channel, engine.control, plan(rest, repeated));
        if (start > 0) {
            // Префикс нельзя терять даже частично: остаток досылается перед повторным hello.
            repeatedPrefix = ByteBuffer.wrap(data, 0, start);
            if (!writeRepeatedPrefix()) {
                senderAt = now + HelloSender.PAUSE_MS;
                engine.wakeAt(senderAt);
                return false;
            }
            repeatedPrefix = null;
        }
        continueHello(now);
        return senderAt == 0;
    }

    private Desync.Plan plan(byte[] data, ClientHello info) {
        Desync.Plan plan = desync.plan(data, info, engine.hops.fakeTtl(key.serverIp));
        effectiveDesync = plan.method;
        if (isAuto()) {
            int index = StrategyMemory.indexOf(plan.method);
            if (index >= 0) effectiveIndex = index;
        }
        return plan;
    }

    private Desync effectiveDesync() {
        return effectiveDesync != null ? effectiveDesync : desync;
    }

    /** HelloSender мог понизить способ уже на проводе (например, не встал TTL для fake). */
    private void syncEffectiveFromSender() {
        if (sender == null || sender.method == null || sender.method == effectiveDesync) return;
        effectiveDesync = sender.method;
        if (isAuto()) {
            int index = StrategyMemory.indexOf(sender.method);
            if (index >= 0) effectiveIndex = index;
        }
    }

    private boolean isAuto() {
        return engine.config.desync == null;
    }

    private void sendHello(long now) throws IOException {
        desync = isAuto() ? Desync.AUTO_ORDER[strategyIndex] : engine.config.desync;
        effectiveDesync = desync;
        effectiveIndex = strategyIndex;
        strategiesTried++;
        sender = new HelloSender(channel, engine.control, plan(hello, helloInfo));
        continueHello(now);
    }

    private boolean writeRepeatedPrefix() throws IOException {
        while (repeatedPrefix.hasRemaining()) {
            if (channel.write(repeatedPrefix) == 0) return false;
        }
        return true;
    }

    private void continueHello(long now) throws IOException {
        if (repeatedPrefix != null) {
            if (!writeRepeatedPrefix()) {
                senderAt = now + HelloSender.PAUSE_MS;
                engine.wakeAt(senderAt);
                return;
            }
            repeatedPrefix = null;
        }
        if (sender == null) return;
        boolean more = sender.advance();
        syncEffectiveFromSender();
        if (more) {
            senderAt = now + HelloSender.PAUSE_MS;
            engine.wakeAt(senderAt);
            return;
        }
        senderAt = 0;
        if (gotResponse) return; // это был повтор
        if (isAuto()) {
            responseDeadline = now + responseTimeout();
            engine.wakeAt(responseDeadline);
        } else {
            forgetHello();
        }
    }

    /** Ждём дольше там, где сеть медленнее. */
    private long responseTimeout() {
        return Math.max(MIN_RESPONSE_TIMEOUT_MS,
                Math.min(MAX_RESPONSE_TIMEOUT_MS, 4 * connectTime + 1_000));
    }

    private void closeSender() {
        if (sender != null) sender.close();
        sender = null;
        senderAt = 0;
        repeatedPrefix = null;
    }

    private void forgetHello() {
        hello = null;
        responseDeadline = 0;
    }

    /** Переподключается и отправляет тот же ClientHello следующим способом. */
    private boolean tryNextStrategy(long now) {
        if (hello == null || !isAuto() || gotResponse || clientFinished) return false;
        // Запоминаем даже неудачу: если приложению надоест ждать, следующее соединение продолжит
        // с этого места, а не начнёт перебор сначала.
        int next = engine.addresses.failed(helloInfo.host, key.serverIp, key.serverPort,
                strategyIndex, now);
        if (next == AddressMemory.CLOSED) {
            reset(); // приложение сразу перейдёт к другому серверу
            return true;
        }
        // Несколько подключений сразу фильтр на входе в Telegram принимает за атаку.
        if (!Telegram.covers(key.serverIp)) {
            engine.hops.measure(key.serverIp, key.serverPort, connectTime);
        }
        if (strategiesTried >= Desync.AUTO_ORDER.length) {
            forgetHello();
            return false;
        }
        strategyIndex = next;
        responseDeadline = 0; // начнётся заново после подключения
        closeSender();
        VpnEngine.closeQuietly(channel);
        toServer.clear();
        toServerBytes = 0;
        toServerOffset = 0;
        connect(now);
        return true;
    }

    private void serverFailed(long now) {
        if (!tryNextStrategy(now)) reset();
    }

    // ---- События сокета ----

    @Override
    public void onSelected(int readyOps, long now) {
        try {
            if ((readyOps & SelectionKey.OP_CONNECT) != 0 && channel.finishConnect()) {
                onConnected(now);
            }
            if (!closed && (readyOps & SelectionKey.OP_WRITE) != 0) flush(now);
            if (!closed && (readyOps & SelectionKey.OP_READ) != 0) readServer(now);
            if (!closed) finishIfDone();
            if (!closed) updateInterest();
        } catch (IOException e) {
            serverFailed(now);
        }
    }

    private int sendRoom() {
        int inFlight = sendNext - sendUnacked;
        int room = Math.min(clientWindow, BUFFER) - inFlight;
        return room < maxSegment && inFlight > 0 ? 0 : Math.max(0, room);
    }

    private void readServer(long now) throws IOException {
        byte[] buffer = engine.scratch;
        for (int total = 0; total < READ_PER_EVENT; ) {
            int room = Math.min(sendRoom(), buffer.length);
            if (room == 0) return;
            int n = channel.read(ByteBuffer.wrap(buffer, 0, room));
            if (n == 0) return;
            lastActive = now;
            // Обрыв или TLS-ошибка вместо ответа: возможно, вмешался фильтр.
            boolean rejected = n < 0 || buffer[0] == TLS_ALERT;
            if (!gotResponse && rejected && tryNextStrategy(now)) return;
            if (n < 0) {
                serverFinished = true;
                send(Packets.FIN | Packets.ACK, NO_BYTES, NO_BYTES, 0, 0, now);
                return;
            }
            if (!gotResponse) {
                gotResponse = true;
                mayRepeatHello = helloInfo != null && !rejected;
                if (mayRepeatHello && isAuto()) {
                    engine.addresses.worked(helloInfo.host, key.serverIp, key.serverPort,
                            effectiveIndex, now);
                    records = new TlsRecords();
                } else {
                    engine.addresses.answered(now);
                }
                forgetHello();
                closeSender();
            }
            if (records != null) watch(buffer, n, now);
            engine.countDown(n);
            total += n;
            for (int off = 0; off < n; off += maxSegment) {
                int len = Math.min(maxSegment, n - off);
                int push = off + len == n ? Packets.PSH : 0;
                send(Packets.ACK | push, NO_BYTES, buffer, off, len, now);
            }
        }
    }

    private void watch(byte[] data, int n, long now) {
        records.accept(data, n);
        watchedBytes += n;
        lastServerData = now;
        if (watchedBytes >= WATCHED_BYTES) {
            engine.addresses.proved(helloInfo.host, key.serverIp, effectiveIndex);
            records = null;
        } else if (records.incomplete()) {
            engine.wakeAt(now + CUT_TIMEOUT_MS);
        } else if (requestAt != 0 && watchedBytes >= SILENCE_MIN_BYTES
                && watchedBytes <= SILENCE_MAX_BYTES) {
            engine.wakeAt(now + SILENCE_TIMEOUT_MS);
        }
    }

    /** Ищет заморозку; возвращает время следующей проверки. */
    private long checkFrozen(long now) {
        if (records.incomplete()) {
            if (sendRoom() == 0) lastServerData = now; // медлит приложение, а не сервер
            if (now < lastServerData + CUT_TIMEOUT_MS) return lastServerData + CUT_TIMEOUT_MS;
            // Обрыв заставит приложение подключиться заново — уже другим способом.
            boolean rejected = engine.addresses.stalled(helloInfo.host, key.serverIp,
                    effectiveIndex, 2);
            records = null;
            if (rejected) reset();
        } else if (requestAt != 0 && watchedBytes >= SILENCE_MIN_BYTES
                && watchedBytes <= SILENCE_MAX_BYTES) {
            long since = Math.max(requestAt, lastServerData);
            if (now < since + SILENCE_TIMEOUT_MS) return since + SILENCE_TIMEOUT_MS;
            boolean rejected = engine.addresses.stalled(helloInfo.host, key.serverIp,
                    effectiveIndex, 1);
            records = null;
            if (rejected) reset();
        }
        return Long.MAX_VALUE;
    }

    private void updateInterest() {
        if (closed || !connected || !selection.isValid()) return;
        int ops = 0;
        if (helloHandled && senderAt == 0 && helloDeadline == 0 && !toServer.isEmpty()) {
            ops |= SelectionKey.OP_WRITE;
        }
        if (!serverFinished) {
            if (sendRoom() > 0) {
                ops |= SelectionKey.OP_READ;
            } else if (unacked.isEmpty() && probeAt == 0) {
                // Окно закрыто, и подтверждений ждать не от чего: будем спрашивать сами.
                probeAt = VpnEngine.now() + probeDelay;
                engine.wakeAt(probeAt);
            }
        }
        if (selection.interestOps() != ops) selection.interestOps(ops);
    }

    // ---- В сторону приложения ----

    private int freeSpace() {
        int limit = windowScaling ? BUFFER : 65535;
        return Math.max(0, limit - toServerBytes);
    }

    private int window(boolean syn) {
        advertisedFree = freeSpace();
        // В пакете SYN окно не масштабируется.
        return syn || !windowScaling ? Math.min(65535, advertisedFree)
                : advertisedFree >> WINDOW_SHIFT;
    }

    private void send(int flags, byte[] options, byte[] data, int off, int len, long now) {
        boolean syn = (flags & Packets.SYN) != 0;
        byte[] packet = Packets.tcp(key.serverIp, key.serverPort, key.clientIp, key.clientPort,
                sendNext, receiveNext, flags, window(syn), options, data, off, len);
        sendNext += len + ((flags & (Packets.SYN | Packets.FIN)) != 0 ? 1 : 0);
        boolean first = unacked.isEmpty();
        unacked.add(new Segment(packet, sendNext));
        if (first) scheduleRetransmit(now);
        ackPending = false;
        engine.writeTun(packet);
    }

    private void requestAck() {
        if (ackPending) return;
        ackPending = true;
        engine.scheduleAck(this);
    }

    void sendPendingAck() {
        if (!ackPending || closed) return;
        ackPending = false;
        sendControl(Packets.ACK, sendNext);
    }

    private void sendControl(int flags, int seq) {
        engine.writeTun(Packets.tcp(key.serverIp, key.serverPort, key.clientIp, key.clientPort,
                seq, receiveNext, flags, window(false), NO_BYTES, NO_BYTES, 0, 0));
    }

    private void scheduleRetransmit(long now) {
        retransmitAt = unacked.isEmpty() ? 0 : now + retransmitDelay;
        if (retransmitAt != 0) engine.wakeAt(retransmitAt);
    }

    private void retransmit(long now) {
        Segment s = unacked.peek();
        if (s == null) return;
        boolean syn = (s.packet[Packets.IP_HEADER + 13] & Packets.SYN) != 0;
        Packets.updateTcp(s.packet, receiveNext, window(syn));
        engine.writeTun(s.packet);
        scheduleRetransmit(now);
    }

    // ---- Таймеры и закрытие ----

    /** Возвращает время, когда соединению снова понадобится внимание. */
    long tick(long now) {
        if (!connected && now >= connectDeadline) {
            serverFailed(now);
        } else if (!connected && connectCheckAt != 0 && now >= connectCheckAt
                && Telegram.covers(key.serverIp)) {
            redials++;
            VpnEngine.closeQuietly(channel);
            dial(now);
        } else if (!connected && connectCheckAt != 0 && now >= connectCheckAt) {
            connectCheckAt = now + RECHECK_MS;
            if (engine.addresses.unreachable(key.serverIp, key.serverPort, connectStarted, now)) {
                reset();
            }
        }
        if (!closed && helloDeadline != 0 && now >= helloDeadline) {
            try {
                flush(now);
            } catch (IOException e) {
                serverFailed(now);
            }
        }
        if (!closed && senderAt != 0 && now >= senderAt) {
            try {
                continueHello(now);
                flush(now); // приложение могло дописать что-то, пока мы отправляли по шагам
            } catch (IOException e) {
                serverFailed(now);
            }
        }
        if (!closed && responseDeadline != 0 && now >= responseDeadline) {
            responseDeadline = 0;
            tryNextStrategy(now); // если способы кончились, ждём дальше: вдруг сервер медленный
        }
        if (!closed && retransmitAt != 0 && now >= retransmitAt) {
            if (++retransmits > MAX_RETRANSMITS) {
                reset(); // приложение исчезло
            } else {
                retransmitDelay *= 2;
                recovering = true;
                recoverUntil = sendNext;
                retransmit(now);
            }
        }
        if (!closed && probeAt != 0 && now >= probeAt) {
            sendControl(Packets.ACK, sendNext - 1); // приложение ответит текущим размером окна
            probeDelay = Math.min(probeDelay * 2, MAX_PROBE_MS);
            probeAt = now + probeDelay;
        }
        long frozenAt = !closed && records != null ? checkFrozen(now) : Long.MAX_VALUE;
        long idleAt = lastActive
                + (clientFinished || serverFinished ? HALF_CLOSED_TIMEOUT_MS : IDLE_TIMEOUT_MS);
        if (!closed && connected && now >= idleAt) reset();
        if (closed) return Long.MAX_VALUE;

        long next = Math.min(frozenAt, connected ? idleAt : connectDeadline);
        if (connectCheckAt != 0) next = Math.min(next, connectCheckAt);
        if (senderAt != 0) next = Math.min(next, senderAt);
        if (helloDeadline != 0) next = Math.min(next, helloDeadline);
        if (responseDeadline != 0) next = Math.min(next, responseDeadline);
        if (retransmitAt != 0) next = Math.min(next, retransmitAt);
        if (probeAt != 0) next = Math.min(next, probeAt);
        return next;
    }

    private void finishIfDone() {
        if (clientFinished && serverFinished && unacked.isEmpty()) {
            sendPendingAck();
            close();
        }
    }

    /** Обрывает соединение и сообщает об этом приложению. */
    void reset() {
        if (closed) return;
        sendControl(Packets.RST | Packets.ACK, accepted ? sendNext : 0);
        close();
    }

    @Override
    public void abort() {
        try {
            reset();
        } finally {
            close();
        }
    }

    /** Закрывает старый flow, чьи адреса уже заменил новый SYN. */
    void closeForReplacement() {
        close(true);
    }

    void close() {
        close(false);
    }

    private void close(boolean replacing) {
        if (closed) return;
        closed = true;
        closeSender();
        if (channel != null) VpnEngine.closeQuietly(channel);
        unacked.clear();
        toServer.clear();
        engine.remove(key, this, replacing);
    }
}
