package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Шифрованный DNS, а если он закрыт целиком — DNS самой сети. Подменённый ответ возможен, но без DNS
 * не открылось бы вообще ничего. Шифрованный тем временем проверяется снова и снова.
 */
public final class FallbackResolver implements DnsResolver {
    private static final long RETRY_MS = 5_000;

    private final DnsResolver main;
    private final DnsResolver spare;
    private volatile boolean down;
    private volatile long retryAt;
    private final AtomicBoolean checking = new AtomicBoolean();

    public FallbackResolver(DnsResolver main, DnsResolver spare) {
        this.main = main;
        this.spare = spare;
    }

    @Override
    public byte[] resolve(byte[] query) throws IOException {
        if (!down) {
            try {
                return main.resolve(query);
            } catch (IOException e) {
                try {
                    byte[] answer = spare.resolve(query);
                    // Ответила сеть, но не шифрованный DNS: дело не в пропавшем интернете.
                    retryAt = VpnEngine.now() + RETRY_MS;
                    down = true;
                    return answer;
                } catch (IOException both) {
                    throw e;
                }
            }
        }
        if (VpnEngine.now() >= retryAt && checking.compareAndSet(false, true)) check(query.clone());
        return spare.resolve(query);
    }

    /** Проверяет в стороне, чтобы приложение не ждало. */
    private void check(byte[] query) {
        Thread t = new Thread(() -> {
            try {
                main.resolve(query);
                down = false;
            } catch (IOException e) {
                retryAt = VpnEngine.now() + RETRY_MS;
            } finally {
                checking.set(false);
            }
        }, "dns-check");
        t.setDaemon(true);
        t.start();
    }

    @Override
    public void reset() {
        down = false;
        main.reset();
        spare.reset();
    }
}
