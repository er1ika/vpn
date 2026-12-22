package io.github.er1ika.localvpn.engine;

/** Следит за границами TLS-записей в потоке, не разбирая содержимого. */
final class TlsRecords {
    private int headerBytes;
    private int size;
    private int left;
    private boolean broken;

    void accept(byte[] b, int len) {
        for (int p = 0; p < len && !broken; ) {
            if (left > 0) {
                int skip = Math.min(left, len - p);
                left -= skip;
                p += skip;
                continue;
            }
            int value = b[p++] & 0xff;
            if (headerBytes == 0 && (value < 0x14 || value > 0x18)) broken = true;
            size = headerBytes < 3 ? 0 : size << 8 | value;
            if (++headerBytes == 5) {
                headerBytes = 0;
                left = size;
            }
        }
    }

    /** Поток остановился посреди записи: сервер отправил больше, чем дошло. */
    boolean incomplete() {
        return !broken && (left > 0 || headerBytes > 0);
    }
}
