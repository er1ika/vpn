import io.github.er1ika.localvpn.engine.AddressFinder;
import io.github.er1ika.localvpn.engine.Desync;
import io.github.er1ika.localvpn.engine.DohResolver;
import io.github.er1ika.localvpn.engine.EngineConfig;
import io.github.er1ika.localvpn.engine.Relays;
import io.github.er1ika.localvpn.engine.SiteProbe;
import io.github.er1ika.localvpn.engine.SocketControl;
import io.github.er1ika.localvpn.engine.StrategyStore;
import io.github.er1ika.localvpn.engine.TelegramProbe;
import io.github.er1ika.localvpn.engine.TunDevice;
import io.github.er1ika.localvpn.engine.VpnEngine;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.reflect.Field;
import java.nio.channels.SocketChannel;
import java.util.HashMap;
import java.util.Map;

/**
 * Запускает настоящий движок VPN на Linux поверх интерфейса TUN. Нужны root и Java 22+.
 * Аргументы: имя интерфейса, способ (AUTO, NONE, SPLIT...), блокировать ли QUIC, адреса DoH.
 * Если вместо интерфейса стоит «probe», вместо движка проверяет сайты из второго аргумента
 * (через запятую) всеми способами, как кнопка в приложении. «telegram» показывает, какие входы
 * Telegram отвечают в настоящем интернете; root для этого не нужен.
 */
public final class EngineHarness {
    /** Доля пакетов к приложению, которые «теряются»: проверка повторной отправки. */
    private static final double LOSS = Double.parseDouble(System.getProperty("loss", "0"));
    private static final Linker LINKER = Linker.nativeLinker();
    private static final ValueLayout.OfInt INT = ValueLayout.JAVA_INT;
    private static final ValueLayout.OfLong LONG = ValueLayout.JAVA_LONG;

    private static MethodHandle function(String name, FunctionDescriptor d, Linker.Option... o) {
        return LINKER.downcallHandle(LINKER.defaultLookup().find(name).orElseThrow(), d, o);
    }

    private static final class LinuxTun implements TunDevice {
        private final MethodHandle read =
                function("read", FunctionDescriptor.of(LONG, INT, ValueLayout.ADDRESS, LONG));
        private final MethodHandle write =
                function("write", FunctionDescriptor.of(LONG, INT, ValueLayout.ADDRESS, LONG));
        private final MemorySegment in = Arena.global().allocate(65536);
        private final MemorySegment out = Arena.global().allocate(65536);
        private final int fd;

        LinuxTun(String name) throws Throwable {
            MethodHandle open = function("open",
                    FunctionDescriptor.of(INT, ValueLayout.ADDRESS, INT),
                    Linker.Option.firstVariadicArg(2));
            MethodHandle ioctl = function("ioctl",
                    FunctionDescriptor.of(INT, INT, LONG, ValueLayout.ADDRESS),
                    Linker.Option.firstVariadicArg(2));
            fd = (int) open.invokeExact(Arena.global().allocateFrom("/dev/net/tun"), 2);
            MemorySegment request = Arena.global().allocate(40);
            request.setString(0, name);
            request.set(ValueLayout.JAVA_SHORT, 16, (short) 0x1001); // IFF_TUN | IFF_NO_PI
            int result = (int) ioctl.invokeExact(fd, 0x400454caL, request); // TUNSETIFF
            if (fd < 0 || result != 0) throw new IOException("не удалось открыть TUN");
        }

        @Override
        public int read(byte[] buffer) throws IOException {
            try {
                long n = (long) read.invokeExact(fd, in, (long) buffer.length);
                if (n < 0) throw new IOException("read");
                MemorySegment.copy(in, ValueLayout.JAVA_BYTE, 0, buffer, 0, (int) n);
                return (int) n;
            } catch (IOException e) {
                throw e;
            } catch (Throwable e) {
                throw new IOException(e);
            }
        }

        @Override
        public void write(byte[] packet, int length) throws IOException {
            if (Math.random() < LOSS) return;
            try {
                MemorySegment.copy(packet, 0, out, ValueLayout.JAVA_BYTE, 0, length);
                if ((long) write.invokeExact(fd, out, (long) length) != length) {
                    throw new IOException("write");
                }
            } catch (IOException e) {
                throw e;
            } catch (Throwable e) {
                throw new IOException(e);
            }
        }

        @Override
        public void close() {}
    }

    /** Нужен запуск с --add-opens для java.base/sun.nio.ch и java.base/java.io. */
    private static final class LinuxSocket implements SocketControl {
        private final MethodHandle setsockopt = function("setsockopt",
                FunctionDescriptor.of(INT, INT, INT, INT, ValueLayout.ADDRESS, INT));
        private final MethodHandle send = function("send",
                FunctionDescriptor.of(LONG, INT, ValueLayout.ADDRESS, LONG, INT));

        private static int descriptor(SocketChannel channel) throws ReflectiveOperationException {
            Field f = channel.getClass().getDeclaredField("fd");
            f.setAccessible(true);
            Field n = FileDescriptor.class.getDeclaredField("fd");
            n.setAccessible(true);
            return n.getInt(f.get(channel));
        }

        @Override
        public File temporaryDirectory() {
            return new File(System.getProperty("java.io.tmpdir"));
        }

        @Override
        public void sendUrgent(SocketChannel channel, byte[] data) throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment bytes = arena.allocateFrom(ValueLayout.JAVA_BYTE, data);
                long sent = (long) send.invokeExact(descriptor(channel), bytes, (long) data.length, 1);
                if (sent != data.length) throw new IOException("send");
            } catch (IOException e) {
                throw e;
            } catch (Throwable e) {
                throw new IOException(e);
            }
        }

        @Override
        public void setTtl(SocketChannel channel, int ttl) throws IOException {
            set(channel, 0, 2, ttl);
        }

        @Override
        public void detectLoss(SocketChannel channel, int idleSeconds, int timeoutMs)
                throws IOException {
            set(channel, 1, 9, 1); // SO_KEEPALIVE
            set(channel, 6, 4, idleSeconds); // TCP_KEEPIDLE
            set(channel, 6, 5, 5); // TCP_KEEPINTVL
            set(channel, 6, 18, timeoutMs); // TCP_USER_TIMEOUT
        }

        private void set(SocketChannel channel, int level, int option, int value)
                throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                int fd = descriptor(channel);
                int result = (int) setsockopt.invokeExact(fd, level, option,
                        arena.allocateFrom(INT, value), 4);
                if (result != 0) throw new IOException("setsockopt");
            } catch (IOException e) {
                throw e;
            } catch (Throwable e) {
                throw new IOException(e);
            }
        }
    }

    /** Как в приложении, только в памяти: переживает смену сети, но не перезапуск. */
    private static final class MemoryStore implements StrategyStore {
        private final Map<String, Desync> saved = new HashMap<>();

        @Override
        public synchronized Map<String, Desync> load() {
            return new HashMap<>(saved);
        }

        @Override
        public synchronized void save(String site, Desync desync) {
            if (desync == null) saved.remove(site);
            else saved.put(site, desync);
            System.err.println("запомнено: " + site + " " + desync);
        }
    }

    private static void probe(String[] hosts, String dns) {
        System.out.println("READY");
        for (String host : hosts) {
            for (Desync desync : SiteProbe.candidates()) {
                System.out.println(host + " " + desync + " " + SiteProbe.check(host, "/bytes/300000",
                        desync, new DohResolver(dns), new LinuxSocket()));
            }
        }
        System.out.println("END");
    }

    /** Отвечают ли посредники для сайтов, закрытых для России. */
    private static void relays() {
        Relays relays = new Relays();
        for (String host : new String[] {"chatgpt.com", "claude.ai", "gemini.google.com",
            "open.spotify.com", "www.notion.so"}) {
            System.out.println("Посредник для " + host + ": "
                    + SiteProbe.check(host, "/", Desync.NONE, relays, null));
        }
    }

    public static void main(String[] args) throws Throwable {
        if (args[0].equals("probe")) {
            probe(args[1].split(","), args[2]);
            return;
        }
        if (args[0].equals("relays")) {
            relays();
            System.exit(0);
        }
        if (args[0].equals("telegram")) { // запускайте с -Dstdout.encoding=UTF-8
            for (String line : TelegramProbe.report(new EngineConfig(null, true, true),
                    new DohResolver("https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"),
                    new MemoryStore())) {
                System.out.println(line);
            }
            System.exit(0);
        }
        Desync desync = args[1].equals("AUTO") ? null : Desync.valueOf(args[1]);
        EngineConfig config = new EngineConfig(desync, Boolean.parseBoolean(args[2]),
                Boolean.getBoolean("telegramSpare"));
        String[] dns = java.util.Arrays.copyOfRange(args, 3, args.length);
        VpnEngine engine = new VpnEngine(new LinuxTun(args[0]), config,
                new AddressFinder(new DohResolver(dns), new DohResolver(dns), null),
                new LinuxSocket(), new MemoryStore(), cause -> {
                    System.out.println("LOST " + cause);
                    if (cause != null) cause.printStackTrace(System.out);
                    System.exit(1);
                });
        engine.start();
        System.out.println("READY");
        // Команды со стандартного ввода: s — статистика, r — смена сети.
        for (int c; (c = System.in.read()) >= 0; ) {
            if (c == 'r') engine.onNetworkChanged();
            if (c == 's') {
                System.out.println("connections=" + engine.connections() + " up=" + engine.bytesUp()
                        + " down=" + engine.bytesDown() + " dns=" + engine.dnsQueries()
                        + " dnsFailing=" + engine.dnsFailing());
            }
        }
    }
}
