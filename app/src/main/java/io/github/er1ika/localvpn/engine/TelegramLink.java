package io.github.er1ika.localvpn.engine;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.ThreadLocalRandom;

/** Открытый путь к датацентру: принимает поток приложения и возвращает поток сервера. */
abstract class TelegramLink implements Closeable {
    static final byte[] NOTHING = new byte[0];

    /** Свой у каждого соединения; закрывается вместе с ним. */
    final Selector selector;
    /** Номер способа маскировки, с которым соединение открыто. */
    int method;

    TelegramLink(Selector selector) {
        this.selector = selector;
    }

    /** Ставит данные приложения в очередь. */
    abstract void queue(byte[] data, int off, int length);

    /** Отправляет без ожидания; true — очередь пуста. */
    abstract boolean flush() throws IOException;

    /** Читает без ожидания: {@link #NOTHING}, если данных нет, null — соединение закрыто. */
    abstract byte[] receive() throws IOException;

    /** Данные оборвались посередине: сервер так не делает, это похоже на фильтр. */
    abstract boolean incomplete();

    abstract SelectionKey key();

    @Override
    public abstract void close();

    /** Обычное соединение с датацентром — для сетей, где он не заблокирован. */
    static final class Direct extends TelegramLink {
        private final SocketChannel channel;
        private final SelectionKey key;
        private final ByteArrayOutputStream queue = new ByteArrayOutputStream();
        private ByteBuffer sending = ByteBuffer.allocate(0);
        private final ByteBuffer buffer = ByteBuffer.allocate(32 * 1024);

        Direct(SocketChannel channel, Selector selector) throws IOException {
            super(selector);
            this.channel = channel;
            key = channel.register(selector, 0);
        }

        @Override
        void queue(byte[] data, int off, int length) {
            queue.write(data, off, length);
        }

        @Override
        boolean flush() throws IOException {
            if (!sending.hasRemaining()) {
                sending = ByteBuffer.wrap(queue.toByteArray());
                queue.reset();
            }
            channel.write(sending);
            return !sending.hasRemaining() && queue.size() == 0;
        }

        @Override
        byte[] receive() throws IOException {
            buffer.clear();
            int n = channel.read(buffer);
            if (n < 0) return null;
            return n == 0 ? NOTHING : java.util.Arrays.copyOf(buffer.array(), n);
        }

        @Override
        boolean incomplete() {
            return false;
        }

        @Override
        SelectionKey key() {
            return key;
        }

        @Override
        public void close() {
            VpnEngine.closeQuietly(channel);
            VpnEngine.closeQuietly(selector);
        }
    }

    /**
     * Вход, через который работает Telegram в браузере: WebSocket поверх HTTPS или HTTP. Первым «пинг»
     * не посылаем: на любой служебный кадр настоящий вход обрывает соединение.
     */
    static final class Web extends TelegramLink {
        private static final int BINARY = 2;
        private static final int CLOSE = 8;
        private static final int PING = 9;
        private static final int PONG = 10;
        private static final int MAX_ANSWER = 64 * 1024;
        /** Ограничение работы receive(): непрерывные служебные кадры не блокируют поток. */
        private static final int MAX_READ_BYTES = 64 * 1024;

        private final Wire wire;
        /** Записать в заголовок потока; 0 — не нужно: датацентр виден из имени сервера. */
        private final int datacenter;
        private final byte[] header = new byte[Telegram.HEADER];
        private int headerSize;
        /** Сервер отказал, но соединение осталось открытым. */
        private boolean reusable;
        private PacketSplitter splitter;
        private final ByteArrayOutputStream queue = new ByteArrayOutputStream();
        private ByteBuffer sending = ByteBuffer.allocate(0);

        // Разбор кадров сервера
        private final byte[] prefix = new byte[10];
        private int prefixSize;
        private int opcode;
        private long left;
        private boolean closed;
        private final ByteArrayOutputStream received = new ByteArrayOutputStream();
        private final ByteArrayOutputStream service = new ByteArrayOutputStream();

        Web(Wire wire, Selector selector, int datacenter) {
            super(selector);
            this.wire = wire;
            this.datacenter = datacenter;
        }

        /**
         * Просит сервер перейти на WebSocket. Возвращает код ответа HTTP; 101 — согласился.
         *
         * @param tries сколько раз спросить: посредник, занятый в эту секунду, отвечает кодом 503, а
         *     на повторный вопрос в том же соединении часто соглашается
         */
        int upgrade(String host, long timeout, int tries) throws IOException {
            while (true) {
                int code = upgrade(host, timeout);
                if (code < 500 || !reusable || --tries <= 0) return code;
            }
        }

        private int upgrade(String host, long timeout) throws IOException {
            byte[] random = new byte[16];
            ThreadLocalRandom.current().nextBytes(random);
            wire.request(("GET /apiws HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\n"
                    + "Connection: Upgrade\r\nSec-WebSocket-Key: "
                    + Base64.getEncoder().encodeToString(random)
                    + "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n"
                    + "Origin: https://web.telegram.org\r\nUser-Agent: " + SiteProbe.AGENT + "\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII), host, timeout);
            StringBuilder answer = new StringBuilder();
            int end;
            while ((end = answer.indexOf("\r\n\r\n")) < 0) {
                if (answer.length() > MAX_ANSWER || !more(answer, timeout)) {
                    throw new IOException("нет ответа на переход к WebSocket");
                }
            }
            String[] status = answer.substring(0, answer.indexOf("\r\n")).split(" ");
            int code;
            try {
                code = Integer.parseInt(status[1]);
            } catch (NumberFormatException | ArrayIndexOutOfBoundsException e) {
                throw new IOException("непонятный ответ", e);
            }
            if (code == 101) { // первые кадры могли прийти вместе с ответом
                parse(ByteBuffer.wrap(answer.substring(end + 4).getBytes(StandardCharsets.ISO_8859_1)));
            } else {
                reusable = skipBody(answer, end + 4, timeout);
            }
            return code;
        }

        private boolean more(StringBuilder answer, long timeout) throws IOException {
            if (wire.read(timeout) <= 0) return false;
            while (wire.plain.hasRemaining()) answer.append((char) (wire.plain.get() & 0xff));
            return true;
        }

        /** Дочитывает страницу с ошибкой; true — в этом соединении можно спросить ещё раз. */
        private boolean skipBody(StringBuilder answer, int body, long timeout) throws IOException {
            String headers = answer.substring(0, body).toLowerCase(java.util.Locale.ROOT);
            if (headers.contains("\r\nconnection: close")) return false;
            int length = headers.indexOf("\r\ncontent-length:");
            boolean chunked = headers.contains("\r\ntransfer-encoding: chunked");
            if (length < 0 && !chunked) return false;
            int size = 0;
            if (!chunked) {
                int from = length + "\r\ncontent-length:".length();
                try {
                    size = Integer.parseInt(headers.substring(from, headers.indexOf("\r\n", from)).trim());
                } catch (NumberFormatException e) {
                    return false;
                }
            }
            while (chunked ? answer.indexOf("0\r\n\r\n", body - 2) < 0 : answer.length() < body + size) {
                if (answer.length() > MAX_ANSWER || !more(answer, timeout)) return false;
            }
            return true;
        }

        @Override
        void queue(byte[] data, int off, int length) {
            if (length == 0) return; // nonblocking read может не принести ни одного байта
            int n = Math.min(length, header.length - headerSize);
            if (n > 0) {
                System.arraycopy(data, off, header, headerSize, n);
                headerSize += n;
                if (headerSize < header.length) return;
                // Заголовок должен целиком лежать в первом кадре, иначе сервер молчит.
                byte[] first = datacenter == 0 ? header : Telegram.withDatacenter(header, datacenter);
                frame(BINARY, first, first.length);
                splitter = new PacketSplitter(header, Telegram.framing(header));
            }
            splitter.accept(data, off + n, length - n, (packet, size) -> frame(BINARY, packet, size));
        }

        private void frame(int code, byte[] data, int length) {
            queue.write(0x80 | code);
            if (length < 126) {
                queue.write(0x80 | length);
            } else {
                queue.write(0x80 | 126); // кадры длиннее 64 КБ мы не создаём
                queue.write(length >> 8);
                queue.write(length);
            }
            byte[] mask = Packets.intToBytes(ThreadLocalRandom.current().nextInt());
            queue.write(mask, 0, 4);
            byte[] masked = new byte[length];
            for (int i = 0; i < length; i++) masked[i] = (byte) (data[i] ^ mask[i & 3]);
            queue.write(masked, 0, length);
        }

        @Override
        boolean flush() throws IOException {
            while (true) {
                if (!sending.hasRemaining() && queue.size() > 0) {
                    sending = ByteBuffer.wrap(queue.toByteArray());
                    queue.reset();
                }
                wire.offer(sending);
                if (!wire.flush()) return false;
                if (!sending.hasRemaining()) return queue.size() == 0;
            }
        }

        @Override
        byte[] receive() throws IOException {
            int total = 0;
            while (received.size() == 0 && !closed && total < MAX_READ_BYTES) {
                int n = wire.read(0);
                if (n == 0) return NOTHING;
                if (n < 0) return null;
                total += n;
                parse(wire.plain);
                // В TLS может быть уже прочитана следующая запись: дочитаем её без ожидания.
                if (received.size() == 0 && !closed && !wire.incomplete()) return NOTHING;
            }
            if (received.size() == 0) return closed ? null : NOTHING;
            byte[] result = received.toByteArray();
            received.reset();
            return result;
        }

        private void parse(ByteBuffer in) throws IOException {
            while (!closed) {
                if (left == 0) {
                    if (!in.hasRemaining()) return;
                    prefix[prefixSize++] = in.get();
                    if (prefixSize < 2) continue;
                    if ((prefix[1] & 0x80) != 0) throw new IOException("маска в кадре сервера");
                    int length = prefix[1] & 0x7f;
                    int extra = length == 127 ? 8 : length == 126 ? 2 : 0;
                    if (prefixSize < 2 + extra) continue;
                    left = length;
                    if (extra > 0) {
                        left = 0;
                        for (int i = 0; i < extra; i++) left = left << 8 | (prefix[2 + i] & 0xff);
                    }
                    if (left < 0) throw new IOException("неверная длина кадра");
                    opcode = prefix[0] & 0x0f;
                    prefixSize = 0;
                }
                int n = (int) Math.min(left, in.remaining());
                (opcode < CLOSE ? received : service).write(in.array(), in.position(), n);
                in.position(in.position() + n);
                left -= n;
                if (left > 0) return;
                if (opcode == PING) frame(PONG, service.toByteArray(), service.size());
                if (opcode >= CLOSE) service.reset();
                closed = opcode == CLOSE;
            }
        }

        @Override
        boolean incomplete() {
            return left > 0 || prefixSize > 0 || wire.incomplete();
        }

        @Override
        SelectionKey key() {
            return wire.key;
        }

        @Override
        public void close() {
            wire.close();
            VpnEngine.closeQuietly(selector);
        }
    }
}
