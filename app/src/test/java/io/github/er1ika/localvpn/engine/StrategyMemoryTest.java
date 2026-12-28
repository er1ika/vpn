package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.HashMap;
import java.util.Map;
import org.junit.Test;

public class StrategyMemoryTest {
    private final Map<String, Desync> saved = new HashMap<>();
    private final StrategyMemory memory = new StrategyMemory(new StrategyStore() {
        @Override
        public Map<String, Desync> load() {
            return new HashMap<>(saved);
        }

        @Override
        public void save(String site, Desync desync) {
            if (desync == null) saved.remove(site);
            else saved.put(site, desync);
        }
    });

    @Test
    public void serversOfOneServiceShareMethod() {
        memory.worked("www.youtube.com", 3);
        assertEquals(3, memory.startFor("rr3---sn-abc.googlevideo.com"));
        assertEquals(3, memory.startFor("youtubei.googleapis.com"));
        assertEquals(0, memory.startFor("maps.googleapis.com"));
        assertEquals(0, memory.startFor("notyoutube.com"));
        assertEquals("example.org", StrategyMemory.siteOf("a.b.example.org"));
        assertEquals("localhost", StrategyMemory.siteOf("localhost"));
        assertEquals(Desync.TLS_RECORD, Desync.AUTO_ORDER[0]);
        memory.worked("discord.com", 4);
        assertEquals(4, memory.startFor("cdn.discordusercontent.com"));
    }

    @Test
    public void blockedServicesShareProvenFallback() {
        memory.failed("www.youtube.com", 0);
        memory.worked("www.youtube.com", 2);
        assertEquals(2, memory.startFor("discord.com"));
        assertEquals(2, memory.startFor("www.instagram.com"));
        assertEquals(2, memory.startFor("kws2.web.telegram.org"));
    }

    @Test
    public void parallelFailuresAdvanceOnce() {
        assertEquals(1, memory.failed("a.site.org", 0));
        assertEquals(1, memory.failed("b.site.org", 0));
        assertEquals(2, memory.failed("b.site.org", 1));
        for (int i = 2; i < Desync.AUTO_ORDER.length; i++) memory.failed("site.org", i);
        assertEquals(0, memory.startFor("site.org")); // перебрали все — начинаем сначала
    }

    @Test
    public void provenMethodIsTriedNext() {
        memory.worked("www.youtube.com", 5);
        for (int i = 0; i < 9; i++) memory.worked("site" + i + ".ru", memory.startFor("site" + i + ".ru"));
        assertEquals(5, memory.failed("rutracker.org", 0));
        assertEquals(1, memory.failed("rutracker.org", 5));
    }

    @Test
    public void russianSitesStartWithoutMasking() {
        for (String host : new String[] {"www.gosuslugi.ru", "vk.com", "sun9-1.userapi.com"}) {
            assertEquals(Desync.NONE, Desync.AUTO_ORDER[memory.startFor(host)]);
        }
        assertEquals(0, memory.startFor("guru.com"));
        int plain = memory.startFor("zona.ru");
        assertEquals(0, memory.failed("zona.ru", plain));
        memory.worked("zona.ru", 0);
        memory.reload();
        assertEquals(0, memory.startFor("zona.ru"));
    }

    @Test
    public void methodSurvivesRestartAndOnlyUnusualIsStored() {
        memory.worked("plain.org", 0);
        assertTrue(saved.isEmpty());
        memory.worked("www.instagram.com", 2);
        memory.reload();
        assertEquals(2, memory.startFor("scontent.cdninstagram.com"));
    }

    @Test
    public void failedSavedMethodStaysInStorage() {
        memory.worked("www.instagram.com", 2);
        assertEquals(Desync.FAKE, saved.get("instagram.com"));
        memory.failed("www.instagram.com", 2);
        assertEquals(Desync.FAKE, saved.get("instagram.com"));
        memory.reload();
        assertEquals(2, memory.startFor("www.instagram.com"));
    }

    @Test
    public void frozenMethodIsNotTrustedAgain() {
        memory.worked("site.org", 0);
        assertFalse(memory.stalled("site.org", 0, 1));
        assertTrue(memory.stalled("site.org", 0, 1));
        assertEquals(1, memory.startFor("site.org"));
        memory.worked("site.org", 0); // параллельное соединение тоже получило ответ
        assertEquals(1, memory.startFor("site.org"));
    }

    @Test
    public void goodMethodSurvivesBadSignal() {
        memory.proved("site.org", 1);
        assertFalse(memory.stalled("site.org", 1, 2));
        assertFalse(memory.stalled("site.org", 1, 2));
        memory.proved("site.org", 1);
        assertFalse(memory.stalled("site.org", 1, 2));
        assertEquals(1, memory.startFor("site.org"));
    }

    @Test
    public void rejectingEverythingStartsOver() {
        for (int i = 0; i < Desync.AUTO_ORDER.length * 2; i++) {
            memory.reject("site.org", memory.startFor("site.org"));
        }
        assertEquals(0, memory.startFor("site.org"));
    }

    @Test
    public void tlsRecordsAcrossReads() {
        TlsRecords records = new TlsRecords();
        records.accept(new byte[] {0x16, 3, 3, 0}, 4);
        assertTrue(records.incomplete());
        records.accept(new byte[] {3, 1, 2}, 3);
        assertTrue(records.incomplete());
        records.accept(new byte[] {3, 0x17, 3, 3, 0, 1, 9}, 7);
        assertFalse(records.incomplete());
        records.accept(new byte[] {'H', 'T'}, 2); // не TLS: судить не о чем
        assertFalse(records.incomplete());
    }
}
