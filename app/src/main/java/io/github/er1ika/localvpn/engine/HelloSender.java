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
 * true, вызывающий должен повторить вызов через {@link #PAUSE_MS}.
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
    /** Шаг, после которого нужно вернуть всё как было. */
    private Desync.Step unfinished;
    /** Открыт до закрытия: ядро ссылается на его страницы, пока сервер не подтвердит данные. */
    private RandomAccessFile file;

    HelloSender(SocketChannel channel, SocketControl control, List<Desync.Step> steps) {
        this.channel = channel;
        this.control = control;
        this.steps = new ArrayDeque<>(steps);
    }

    /** Возвращает true, если нужна пауза, и false, если всё отправлено. */
    boolean advance() throws IOException {
        if (unfinished != null) {
            if (unfinished.fake != null) writeFile(unfinished.data);
            control.setTtl(channel, NORMAL_TTL);
            unfinished = null;
        }
        for (Desync.Step step; (step = steps.poll()) != null; ) {
            boolean lost = step.ttl != 0 && changeTtl(step.ttl);
            if (lost) unfinished = step;
            if (lost && step.fake != null) sendFake(step.fake);
            else if (step.urgent && control != null) sendUrgent(step.data);
            else write(step.data);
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

    private void write(byte[] data) throws IOException {
        // Соединение только что открыто, и его буфер пуст: ClientHello помещается целиком.
        if (channel.write(ByteBuffer.wrap(data)) != data.length) {
            throw new IOException("ClientHello не поместился в буфер");
        }
    }

    private void sendUrgent(byte[] data) throws IOException {
        byte[] extended = java.util.Arrays.copyOf(data, data.length + 1);
        extended[data.length] = 'a';
        control.sendUrgent(channel, extended);
    }

    private void sendFake(byte[] fake) throws IOException {
        File path = File.createTempFile("hello", null, control.temporaryDirectory());
        try {
            file = new RandomAccessFile(path, "rw");
        } finally {
            path.delete(); // открытый файл продолжает существовать без имени
        }
        writeFile(fake);
        if (file.getChannel().transferTo(0, fake.length, channel) != fake.length) {
            throw new IOException("подделка не поместилась в буфер");
        }
    }

    private void writeFile(byte[] data) throws IOException {
        FileChannel target = file.getChannel();
        ByteBuffer source = ByteBuffer.wrap(data);
        while (source.hasRemaining()) target.write(source, source.position());
    }

    void close() {
        if (file != null) VpnEngine.closeQuietly(file);
        file = null;
    }
}
