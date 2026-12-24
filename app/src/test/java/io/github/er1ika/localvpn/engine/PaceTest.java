package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class PaceTest {
    @Test
    public void staysUnderThreePerSecondUntilTrusted() {
        Dialer.Pace pace = new Dialer.Pace();
        int dialed = 0;
        for (long now = 0; now < 1000; now++) if (pace.take(now) == 0) dialed++;
        assertEquals(3, dialed);
        for (int i = 0; i < 5; i++) pace.answered();
        dialed = 0;
        for (long now = 2000; now < 3000; now++) if (pace.take(now) == 0) dialed++;
        assertTrue(dialed > 20);
        pace.lost();
        assertTrue(pace.take(3010) > 300);
    }
}
