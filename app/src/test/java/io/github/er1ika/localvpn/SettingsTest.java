package io.github.er1ika.localvpn;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class SettingsTest {
    @Test
    public void brokenValuesFallBackToAuto() {
        assertEquals(Settings.Dns.AUTO, Settings.parseDns(null));
        assertEquals(Settings.Dns.AUTO, Settings.parseDns("removed"));
        assertEquals(Settings.Dns.GOOGLE, Settings.parseDns("GOOGLE"));
        assertEquals(Settings.Mode.AUTO, Settings.parseMode(null));
        assertEquals(Settings.Mode.AUTO, Settings.parseMode("removed"));
        assertEquals(Settings.Mode.FAKE, Settings.parseMode("FAKE"));
    }
}
