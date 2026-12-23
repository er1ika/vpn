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
import java.net.InetAddress;
import java.net.Socket;
import java.nio.channels.SocketChannel;

final class AndroidSocket implements SocketControl {
    private interface Action {
        void run(FileDescriptor descriptor) throws ErrnoException, IOException;
    }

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
    public void sendUrgent(SocketChannel channel, byte[] data) throws IOException {
        withDescriptor(channel, descriptor -> {
            int sent = Os.sendto(descriptor, data, 0, data.length, OsConstants.MSG_OOB,
                    (InetAddress) null, 0);
            if (sent != data.length) throw new IOException("срочный байт не отправлен");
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
