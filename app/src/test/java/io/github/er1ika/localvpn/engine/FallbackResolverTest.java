package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.io.IOException;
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
}
