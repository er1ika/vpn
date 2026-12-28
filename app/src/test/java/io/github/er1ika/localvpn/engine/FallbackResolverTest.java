package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.lang.reflect.Field;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.Test;

public class FallbackResolverTest {
    private volatile boolean mainWorks = true;
    private volatile boolean spareWorks = true;
    private final FallbackResolver resolver = new FallbackResolver(
            query -> answer(mainWorks, 1), query -> answer(spareWorks, 2));

    private static byte[] answer(boolean works, int from) throws IOException {
        if (!works) throw new IOException("нет ответа");
        return new byte[] {(byte) from};
    }

    private int ask() throws IOException {
        return resolver.resolve(new byte[12])[0];
    }

    @Test
    public void networkDnsIsUsedOnlyWhenEncryptedIsClosed() throws IOException {
        assertEquals(1, ask());
        mainWorks = false;
        assertEquals(2, ask());
        mainWorks = true;
        assertEquals(2, ask()); // проверит не сразу
        resolver.reset(); // сменилась сеть
        assertEquals(1, ask());
    }

    @Test
    public void lostInternetIsNotBlocking() throws IOException {
        mainWorks = false;
        spareWorks = false;
        assertThrows(IOException.class, this::ask);
        mainWorks = true;
        spareWorks = true;
        assertEquals(1, ask());
    }

    @Test
    public void oldNetworkCheckCannotUndoReset() throws Exception {
        AtomicInteger mainCalls = new AtomicInteger();
        AtomicReference<Thread> checker = new AtomicReference<>();
        CountDownLatch checkStarted = new CountDownLatch(1);
        CountDownLatch finishCheck = new CountDownLatch(1);
        DnsResolver main = query -> {
            if (mainCalls.incrementAndGet() == 2) {
                checker.set(Thread.currentThread());
                checkStarted.countDown();
                try {
                    if (!finishCheck.await(5, TimeUnit.SECONDS)) throw new IOException("тайм-аут теста");
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException(e);
                }
                return new byte[] {1};
            }
            throw new IOException("главный DNS закрыт");
        };
        FallbackResolver changing = new FallbackResolver(main, query -> new byte[] {2});
        assertEquals(2, changing.resolve(new byte[12])[0]); // главный не отвечает, сеть отвечает
        Field retryAt = FallbackResolver.class.getDeclaredField("retryAt");
        retryAt.setAccessible(true);
        retryAt.setLong(changing, 0); // не ждём пять секунд в тесте
        assertEquals(2, changing.resolve(new byte[12])[0]); // начинает фоновую проверку
        assertTrue(checkStarted.await(5, TimeUnit.SECONDS));

        changing.reset(); // сеть изменилась, старая проверка ещё висит в главном resolver
        assertEquals(2, changing.resolve(new byte[12])[0]);
        assertEquals(3, mainCalls.get());
        finishCheck.countDown();
        checker.get().join(5_000);
        assertFalse(checker.get().isAlive());

        assertEquals(2, changing.resolve(new byte[12])[0]);
        assertEquals(3, mainCalls.get()); // результат старой проверки не включает главный DNS снова
    }
}
