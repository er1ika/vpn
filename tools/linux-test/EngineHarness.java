import io.github.er1ika.localvpn.engine.Desync;
import io.github.er1ika.localvpn.engine.DohResolver;
import io.github.er1ika.localvpn.engine.EngineConfig;
import io.github.er1ika.localvpn.engine.TtlControl;
import io.github.er1ika.localvpn.engine.TunDevice;
import io.github.er1ika.localvpn.engine.VpnEngine;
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

/**
 * Запускает настоящий движок VPN на Linux поверх интерфейса TUN. Нужны root и Java 22+.
 * Аргументы: имя интерфейса, способ (AUTO, NONE, SPLIT...), блокировать ли QUIC, адреса DoH.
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
    private static final class LinuxTtl implements TtlControl {
        private final MethodHandle setsockopt = function("setsockopt",
                FunctionDescriptor.of(INT, INT, INT, INT, ValueLayout.ADDRESS, INT));

        @Override
        public void setTtl(SocketChannel channel, int ttl) throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                Field f = channel.getClass().getDeclaredField("fd");
                f.setAccessible(true);
                Field n = FileDescriptor.class.getDeclaredField("fd");
                n.setAccessible(true);
                int fd = n.getInt(f.get(channel));
                int result = (int) setsockopt.invokeExact(fd, 0, 2, arena.allocateFrom(INT, ttl), 4);
                if (result != 0) throw new IOException("setsockopt");
            } catch (IOException e) {
                throw e;
            } catch (Throwable e) {
                throw new IOException(e);
            }
        }
    }

    public static void main(String[] args) throws Throwable {
        Desync desync = args[1].equals("AUTO") ? null : Desync.valueOf(args[1]);
        EngineConfig config = new EngineConfig(desync, Boolean.parseBoolean(args[2]));
        String[] dns = java.util.Arrays.copyOfRange(args, 3, args.length);
        VpnEngine engine = new VpnEngine(new LinuxTun(args[0]), config, new DohResolver(dns),
                new LinuxTtl(), cause -> {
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
