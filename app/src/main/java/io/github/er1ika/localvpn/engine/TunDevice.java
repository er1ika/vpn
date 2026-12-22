package io.github.er1ika.localvpn.engine;

import java.io.Closeable;
import java.io.IOException;

/** Виртуальный сетевой интерфейс: одна операция чтения/записи — один IP-пакет. */
public interface TunDevice extends Closeable {
    /** Ждёт следующий пакет. Возвращает его длину или -1, если интерфейс закрыт. */
    int read(byte[] buffer) throws IOException;

    /** Вызывается из одного потока — потока движка. */
    void write(byte[] packet, int length) throws IOException;
}
