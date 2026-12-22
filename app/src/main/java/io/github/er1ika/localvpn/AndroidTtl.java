package io.github.er1ika.localvpn;

import android.annotation.SuppressLint;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import io.github.er1ika.localvpn.engine.TtlControl;
import java.io.FileDescriptor;
import java.io.IOException;
import java.net.Socket;
import java.nio.channels.SocketChannel;

/** Если изменить TTL не удалось, движок обходится способом без TTL. */
final class AndroidTtl implements TtlControl {
    @Override
    public void setTtl(SocketChannel channel, int ttl) throws IOException {
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                try (ParcelFileDescriptor copy = ParcelFileDescriptor.fromSocket(channel.socket())) {
                    apply(copy.getFileDescriptor(), ttl);
                }
            } else {
                apply(ownDescriptor(channel.socket()), ttl);
            }
        } catch (ErrnoException | ReflectiveOperationException | RuntimeException e) {
            throw new IOException(e);
        }
    }

    private static void apply(FileDescriptor descriptor, int ttl) throws ErrnoException {
        Os.setsockoptInt(descriptor, OsConstants.IPPROTO_IP, OsConstants.IP_TTL, ttl);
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
