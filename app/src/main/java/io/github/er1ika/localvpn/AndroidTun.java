package io.github.er1ika.localvpn;

import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import io.github.er1ika.localvpn.engine.TunDevice;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Интерфейс, который создал {@link android.net.VpnService}. Закрытие дескриптора само по себе не
 * прерывает ожидающее чтение, поэтому поток чтения ждёт ещё и канал: его закрытие — сигнал «стоп».
 */
final class AndroidTun implements TunDevice {
    private final ParcelFileDescriptor tun;
    private final ParcelFileDescriptor stopReader;
    private final ParcelFileDescriptor stopWriter;
    private final AtomicBoolean closed = new AtomicBoolean();
    private final StructPollfd[] polled = {new StructPollfd(), new StructPollfd()};

    AndroidTun(ParcelFileDescriptor tun) throws IOException {
        this.tun = tun;
        ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
        stopReader = pipe[0];
        stopWriter = pipe[1];
        polled[0].fd = tun.getFileDescriptor();
        polled[1].fd = stopReader.getFileDescriptor();
        for (StructPollfd p : polled) p.events = (short) OsConstants.POLLIN;
    }

    @Override
    public int read(byte[] buffer) throws IOException {
        while (true) {
            try {
                Os.poll(polled, -1);
                if (polled[1].revents != 0) {
                    stopReader.close();
                    return -1;
                }
                if (polled[0].revents != 0) {
                    return Os.read(tun.getFileDescriptor(), buffer, 0, buffer.length);
                }
            } catch (ErrnoException e) {
                if (e.errno != OsConstants.EINTR && e.errno != OsConstants.EAGAIN) {
                    throw new IOException(e);
                }
            }
        }
    }

    @Override
    public void write(byte[] packet, int length) throws IOException {
        try {
            Os.write(tun.getFileDescriptor(), packet, 0, length);
        } catch (ErrnoException e) {
            throw new IOException(e);
        }
    }

    @Override
    public void close() throws IOException {
        if (!closed.compareAndSet(false, true)) return;
        try {
            stopWriter.close();
        } finally {
            try {
                stopReader.close();
            } finally {
                tun.close(); // после этого Android убирает VPN
            }
        }
    }
}
