package io.github.er1ika.localvpn.engine;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SocketChannel;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Queue;

/**
 * Отправляет ClientHello по шагам {@link Desync.Step}. Сам не ждёт: пока {@link #advance} возвращает
 * true, вызывающий должен повторить вызов через {@link #PAUSE_MS} — либо нужна пауза после шага с
 * чужим TTL, либо шаг записался не полностью и нужно дослать остаток.
 *
 * <p>Подделка не требует root. sendfile() не копирует данные, а ставит в очередь TCP ссылку на
 * страницы файла. Когда пакет уже ушёл, меняем содержимое файла — и повторная передача, которую ядро
 * сделает само, отправит настоящие данные.
 */
final class HelloSender {
    /**
     * Пауза, за которую пакет успевает покинуть телефон. Повторная передача начинается не раньше чем
     * через 200 мс, поэтому запас есть в обе стороны.
     */
    static final long PAUSE_MS = 20;
    private static final int NORMAL_TTL = 64;

    private final SocketChannel channel;
    /** null, если платформа ничего из этого не умеет. */
    private final SocketControl control;
    private final Queue<Desync.Step> steps;
    /** Способ, который реально применяется этими шагами; null для пошаговых конструкторов. */
    Desync method;
    /** Запасной способ, если fake-шаг не удалось поставить из-за неудачного setTtl. */
    private final Desync fakeFallback;
    /** Шаг, после которого нужно вернуть всё как было. */
    private Desync.Step unfinished;
    /** Открыт до закрытия: ядро ссылается на его страницы, пока сервер не подтвердит данные. */
    private RandomAccessFile file;
    /** Остаток обычного шага, не поместившегося в буфер сокета с первой попытки. */
    private ByteBuffer pendingData;
    private Desync.Step pendingStep;
    private boolean pendingLost;
    /** Подделка, отправленная через sendfile не до конца. */
    private Desync.Step fakeStep;
    private long fakeSent;

    HelloSender(SocketChannel channel, SocketControl control, List<Desync.Step> steps) {
        this(channel, control, new ArrayDeque<>(steps), null, null);
    }

    HelloSender(SocketChannel channel, SocketControl control, Desync.Plan plan) {
        this(channel, control, new ArrayDeque<>(plan.steps), plan.method, plan.fallback);
    }

    private HelloSender(SocketChannel channel, SocketControl control, Queue<Desync.Step> steps,
            Desync method, Desync fakeFallback) {
        this.channel = channel;
        this.control = control;
        this.steps = steps;
        this.method = method;
        this.fakeFallback = fakeFallback;
    }

    /** Возвращает true, если нужна пауза или повтор, и false, если всё отправлено. */
    boolean advance() throws IOException {
        if (fakeStep != null) {
            if (!sendFakeMore()) return true;
            unfinished = fakeStep;
            fakeStep = null;
            fakeSent = 0;
            return true; // следующая пауза — перед восстановлением файла и TTL
        }
        if (pendingData != null) {
            if (!writePending()) return true;
            Desync.Step done = pendingStep;
            boolean lost = pendingLost;
            pendingData = null;
            pendingStep = null;
            pendingLost = false;
            if (lost) {
                unfinished = done;
                return true;
            }
        }
        if (unfinished != null) {
            if (unfinished.fake != null) writeFile(unfinished.data);
            control.setTtl(channel, NORMAL_TTL);
            unfinished = null;
        }
        for (Desync.Step step; (step = steps.poll()) != null; ) {
            boolean lost = step.ttl != 0 && changeTtl(step.ttl);
            if (step.fake != null && !lost && method != null && method.isFake()
                    && fakeFallback != null) {
                method = fakeFallback; // fake на проводе не появится: уйдут исходные байты
            }
            if (lost && step.fake != null) {
                fakeStep = step;
                fakeSent = 0;
                openFake(step);
                if (!sendFakeMore()) return true;
                unfinished = step;
                fakeStep = null;
                fakeSent = 0;
                return true;
            } else if (step.urgent && control != null) {
                if (lost) unfinished = step;
                sendUrgent(step.data);
            } else if (!writeStep(step, lost)) {
                return true;
            }
            if (lost) return true;
        }
        return false;
    }

    private boolean changeTtl(int ttl) {
        if (control == null) return false;
        try {
            control.setTtl(channel, ttl);
            return true;
        } catch (IOException e) {
            return false; // отправим без хитростей: это лучше, чем не отправить совсем
        }
    }

    /** Пишет шаг; false — остаток досылается следующим вызовом advance(). */
    private boolean writeStep(Desync.Step step, boolean lost) throws IOException {
        ByteBuffer buffer = ByteBuffer.wrap(step.data);
        channel.write(buffer);
        if (!buffer.hasRemaining()) {
            if (lost) unfinished = step;
            return true;
        }
        // Остаток уйдёт с тем же TTL; unfinished поставим только после полной дозаписи в advance().
        pendingData = buffer;
        pendingStep = step;
        pendingLost = lost;
        return false;
    }

    private boolean writePending() throws IOException {
        while (pendingData.hasRemaining()) {
            if (channel.write(pendingData) == 0) return false;
        }
        return true;
    }

    private void sendUrgent(byte[] data) throws IOException {
        byte[] extended = java.util.Arrays.copyOf(data, data.length + 1);
        extended[data.length] = 'a';
        control.sendUrgent(channel, extended);
    }

    private void openFake(Desync.Step step) throws IOException {
        File path = File.createTempFile("hello", null, control.temporaryDirectory());
        try {
            file = new RandomAccessFile(path, "rw");
        } finally {
            path.delete(); // открытый файл продолжает существовать без имени
        }
        writeFile(step.fake);
    }

    /** Досылает подделку через sendfile по offset; false — вызов нужно повторить. */
    private boolean sendFakeMore() throws IOException {
        long sent = file.getChannel().transferTo(fakeSent, fakeStep.fake.length - fakeSent, channel);
        fakeSent += sent;
        return fakeSent == fakeStep.fake.length;
    }

    private void writeFile(byte[] data) throws IOException {
        FileChannel target = file.getChannel();
        ByteBuffer source = ByteBuffer.wrap(data);
        while (source.hasRemaining()) target.write(source, source.position());
    }

    void close() {
        if (file != null) VpnEngine.closeQuietly(file);
        file = null;
        pendingData = null;
        pendingStep = null;
        pendingLost = false;
        fakeStep = null;
        fakeSent = 0;
    }
}
