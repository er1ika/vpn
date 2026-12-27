package io.github.er1ika.localvpn;

import android.annotation.SuppressLint;
import android.content.Context;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import io.github.er1ika.localvpn.engine.SocketControl;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Socket;
import java.net.StandardSocketOptions;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SocketChannel;

final class AndroidSocket implements SocketControl {
    private interface Action {
        void run(FileDescriptor descriptor) throws ErrnoException, IOException;
    }

    // Постоянные числа ядра Linux: в OsConstants их нет.
    private static final int TCP_KEEPIDLE = 4;
    private static final int TCP_KEEPINTVL = 5;
    private static final int TCP_USER_TIMEOUT = 18;

    private final File temporaryDirectory;

    AndroidSocket(Context context) {
        temporaryDirectory = context.getCacheDir();
    }

    @Override
    public void setTtl(SocketChannel channel, int ttl) throws IOException {
        withDescriptor(channel, descriptor ->
                Os.setsockoptInt(descriptor, OsConstants.IPPROTO_IP, OsConstants.IP_TTL, ttl));
    }

    @Override
    public void setUdpTtl(DatagramChannel channel, int ttl) throws IOException {
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                try (ParcelFileDescriptor copy =
                        ParcelFileDescriptor.fromDatagramSocket(channel.socket())) {
                    Os.setsockoptInt(copy.getFileDescriptor(), OsConstants.IPPROTO_IP,
                            OsConstants.IP_TTL, ttl);
                }
            } else {
                FileDescriptor fd = (FileDescriptor) DatagramSocket.class
                        .getMethod("getFileDescriptor$").invoke(channel.socket());
                Os.setsockoptInt(fd, OsConstants.IPPROTO_IP, OsConstants.IP_TTL, ttl);
            }
        } catch (ErrnoException | ReflectiveOperationException | RuntimeException e) {
            throw new IOException(e);
        }
    }

    @Override
    public void sendUrgent(SocketChannel channel, byte[] data) throws IOException {
        withDescriptor(channel, descriptor -> {
            int sent = Os.sendto(descriptor, data, 0, data.length, OsConstants.MSG_OOB,
                    (InetAddress) null, 0);
            if (sent != data.length) throw new IOException("срочный байт не отправлен");
        });
    }

    @Override
    public void detectLoss(SocketChannel channel, int idleSeconds, int timeoutMs)
            throws IOException {
        channel.setOption(StandardSocketOptions.SO_KEEPALIVE, true);
        withDescriptor(channel, descriptor -> {
            Os.setsockoptInt(descriptor, OsConstants.IPPROTO_TCP, TCP_KEEPIDLE, idleSeconds);
            Os.setsockoptInt(descriptor, OsConstants.IPPROTO_TCP, TCP_KEEPINTVL, 5);
            Os.setsockoptInt(descriptor, OsConstants.IPPROTO_TCP, TCP_USER_TIMEOUT, timeoutMs);
        });
    }

    @Override
    public File temporaryDirectory() {
        return temporaryDirectory;
    }

    private static void withDescriptor(SocketChannel channel, Action action) throws IOException {
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                try (ParcelFileDescriptor copy = ParcelFileDescriptor.fromSocket(channel.socket())) {
                    action.run(copy.getFileDescriptor());
                }
            } else {
                action.run(ownDescriptor(channel.socket()));
            }
        } catch (ErrnoException | ReflectiveOperationException | RuntimeException e) {
            throw new IOException(e);
        }
    }

    /**
     * До Android 10 fromSocket() возвращает не копию, а дескриптор самого сокета, и сборщик мусора
     * потом закрывает его вместе с соединением. Поэтому берём дескриптор напрямую и не закрываем.
     */
    @SuppressLint({"DiscouragedPrivateApi", "SoonBlockedPrivateApi"})
    private static FileDescriptor ownDescriptor(Socket socket) throws ReflectiveOperationException {
        return (FileDescriptor) Socket.class.getMethod("getFileDescriptor$").invoke(socket);
    }
}
