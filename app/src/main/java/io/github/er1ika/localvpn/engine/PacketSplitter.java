package io.github.er1ika.localvpn.engine;

import javax.crypto.Cipher;

/**
 * Находит в потоке Telegram границы пакетов. Веб-вход читает из каждого кадра WebSocket только первый
 * пакет, а остальное молча выбрасывает. Резать один пакет на несколько кадров можно.
 *
 * <p>Сами данные не меняются: расшифровывается только копия, чтобы увидеть длины.
 */
final class PacketSplitter {
    interface Sink {
        void accept(byte[] data, int length);
    }

    private static final int MAX_FRAME = 32 * 1024;

    private final boolean abridged;
    private final Cipher cipher;
    private final byte[] frame = new byte[MAX_FRAME];
    private int size;
    private final byte[] prefix = new byte[4];
    private int prefixSize;
    /** Сколько байтов пакета ещё не пришло; -1 — длина пока неизвестна. */
    private int left = -1;

    PacketSplitter(byte[] header, byte framing) {
        abridged = framing == Telegram.ABRIDGED;
        cipher = Telegram.decryptor(header, false);
        cipher.update(new byte[Telegram.HEADER]);
    }

    void accept(byte[] data, int off, int length, Sink sink) {
        if (length == 0) return;
        byte[] open = cipher.update(data, off, length);
        for (int i = 0; i < length; ) {
            int n;
            if (left < 0) {
                prefix[prefixSize++] = open[i];
                left = payload();
                if (left >= 0) prefixSize = 0;
                n = 1;
            } else {
                n = Math.min(Math.min(left, length - i), MAX_FRAME - size);
                left -= n;
            }
            System.arraycopy(data, off + i, frame, size, n);
            size += n;
            i += n;
            if (left == 0 || size == MAX_FRAME) {
                sink.accept(frame, size);
                size = 0;
            }
            if (left == 0) left = -1;
        }
    }

    private int payload() {
        if (abridged) {
            int words = prefix[0] & 0x7f; // старший бит — просьба о быстром подтверждении
            if (words != 0x7f) return words * 4;
            if (prefixSize < 4) return -1;
            return ((prefix[1] & 0xff) | (prefix[2] & 0xff) << 8 | (prefix[3] & 0xff) << 16) * 4;
        }
        if (prefixSize < 4) return -1;
        return (prefix[0] & 0xff) | (prefix[1] & 0xff) << 8 | (prefix[2] & 0xff) << 16
                | (prefix[3] & 0x7f) << 24;
    }
}
