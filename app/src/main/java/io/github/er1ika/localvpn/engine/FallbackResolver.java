package io.github.er1ika.localvpn.engine;

import java.io.IOException;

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
    /** Поколение сети и запущенная проверка защищены этим монитором. */
    private long generation;
    private boolean checking;

    public FallbackResolver(DnsResolver main, DnsResolver spare) {
        this.main = main;
        this.spare = spare;
    }

    @Override
    public byte[] resolve(byte[] query) throws IOException {
        final long expected;
        synchronized (this) {
            expected = generation;
        }
        if (!down) {
            try {
                return main.resolve(query);
            } catch (IOException e) {
                try {
                    byte[] answer = spare.resolve(query);
                    // Ответила сеть, но не шифрованный DNS: дело не в пропавшем интернете.
                    // Reset мог произойти, пока оба resolver ждали ответа: не портим новое состояние.
                    synchronized (this) {
                        if (generation == expected) {
                            retryAt = VpnEngine.now() + RETRY_MS;
                            down = true;
                        }
                    }
                    return answer;
                } catch (IOException both) {
                    throw e;
                }
            }
        }
        boolean startCheck = false;
        synchronized (this) {
            if (generation == expected && down && VpnEngine.now() >= retryAt && !checking) {
                checking = true;
                startCheck = true;
            }
        }
        if (startCheck) check(query.clone(), expected);
        return spare.resolve(query);
    }

    /** Проверяет в стороне, чтобы приложение не ждало. */
    private void check(byte[] query, long expected) {
        Threads.create(() -> {
            try {
                main.resolve(query);
                synchronized (this) {
                    if (generation == expected) down = false;
                }
            } catch (IOException | RuntimeException e) {
                synchronized (this) {
                    if (generation == expected) retryAt = VpnEngine.now() + RETRY_MS;
                }
            } finally {
                synchronized (this) {
                    // Reset мог запустить уже новую проверку: старая не должна её отменить.
                    if (generation == expected) checking = false;
                }
            }
        }, "dns-check").start();
    }

    @Override
    public void reset() {
        synchronized (this) {
            generation++;
            checking = false;
            down = false;
            retryAt = 0;
        }
        main.reset();
        spare.reset();
    }

    @Override
    public void close() {
        main.close();
        spare.close();
    }
}
