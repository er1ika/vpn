package io.github.er1ika.localvpn.engine;

import java.io.File;
import java.io.IOException;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SocketChannel;

/** Возможности сокета, которых нет в стандартной Java. */
public interface SocketControl {
    /** Меняет IP TTL исходящих пакетов. */
    void setTtl(SocketChannel channel, int ttl) throws IOException;

    /** Меняет IP TTL исходящих UDP-пакетов. */
    default void setUdpTtl(DatagramChannel channel, int ttl) throws IOException {}

    /** Отправляет данные, последний байт которых — «срочный» (MSG_OOB): сервер его выбросит. */
    void sendUrgent(SocketChannel channel, byte[] data) throws IOException;

    /**
     * Просит ядро закрыть соединение, если оно умерло молча: сервер не подтверждает отправленное или
     * не откликается на проверки, которые начинаются после простоя.
     */
    void detectLoss(SocketChannel channel, int idleSeconds, int timeoutMs) throws IOException;

    /** Каталог для временных файлов, через которые отправляются поддельные пакеты. */
    File temporaryDirectory();
}
