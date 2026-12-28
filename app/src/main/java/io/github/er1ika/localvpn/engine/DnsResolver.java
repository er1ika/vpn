package io.github.er1ika.localvpn.engine;

import java.io.IOException;

/** Отправляет «сырой» DNS-запрос и возвращает «сырой» ответ. Блокирующий вызов. */
public interface DnsResolver {
    byte[] resolve(byte[] query) throws IOException;

    /** Телефон сменил сеть: всё, что узнали о прежней, больше не верно. */
    default void reset() {}

    /** Адрес из ответа оказался закрыт: пока не выдавать его. */
    default void avoid(int address) {}

    /** Освобождает потоки и прочие ресурсы. Повторный вызов безопасен. */
    default void close() {}
}
