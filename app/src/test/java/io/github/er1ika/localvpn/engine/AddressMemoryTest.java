package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.Test;

public class AddressMemoryTest {
    private static final String VIDEO = "rr1---sn-abc.googlevideo.com";
    private static final int GOOD = 0x01010101;
    private static final int BAD = 0x02020202;

    private final List<Integer> closed = new ArrayList<>();
    private final StrategyMemory strategies = new StrategyMemory(new StrategyStore() {
        @Override
        public Map<String, Desync> load() {
            return Collections.emptyMap();
        }

        @Override
        public void save(String site, Desync desync) {}
    });
    private final AddressMemory memory = new AddressMemory(strategies, closed::add);

    @Test
    public void closedVideoServerIsRefusedAndMethodSurvives() {
        memory.worked("www.youtube.com", GOOD, 443, 2, 10);
        memory.worked(VIDEO, GOOD, 443, 2, 20);
        int method = memory.startFor(VIDEO, BAD);
        assertEquals(2, method);
        method = memory.failed(VIDEO, BAD, 443, method, 30);
        assertNotEquals(2, method);
        method = memory.failed(VIDEO, BAD, 443, method, 40);
        memory.answered(50); // интернет в это время работал
        assertEquals(AddressMemory.CLOSED, memory.failed(VIDEO, BAD, 443, method, 60));
        assertTrue(memory.isClosed(BAD, 443, 1000));
        assertFalse(memory.isClosed(GOOD, 443, 1000));
        assertFalse(memory.isClosed(BAD, 443, 60 + 30_000));
        assertTrue(closed.isEmpty());
        for (int i = 0; i < 3; i++) { // и после паузы то же самое
            method = memory.failed(VIDEO, BAD, 443, memory.startFor(VIDEO, BAD), 40_000 + 10 * i);
            memory.answered(40_005 + 10 * i);
        }
        assertEquals(AddressMemory.CLOSED, method);
        assertTrue(memory.isClosed(BAD, 443, 100_000));
        assertEquals(Collections.singletonList(BAD), closed);
        assertEquals(2, memory.startFor(VIDEO, GOOD));
        assertEquals(2, memory.startFor("www.youtube.com", GOOD));
    }

    @Test
    public void lostInternetClosesNothing() {
        memory.worked(VIDEO, GOOD, 443, 0, 10);
        int method = 0;
        for (int i = 0; i < 20; i++) {
            method = memory.failed(VIDEO, BAD, 443, method, 20 + i);
            assertNotEquals(AddressMemory.CLOSED, method);
        }
        assertFalse(memory.unreachable(BAD, 443, 15, 5000));
        memory.answered(2000); // связь пропала сразу после этого
        assertFalse(memory.unreachable(BAD, 443, 15, 5000));
        assertFalse(memory.isClosed(BAD, 443, 5000));
        memory.answered(4000);
        assertTrue(memory.unreachable(BAD, 443, 15, 5000));
        assertTrue(memory.isClosed(BAD, 443, 6000));
        assertFalse(memory.isClosed(BAD, 80, 6000));
    }

    @Test
    public void rareFailuresDoNotAddUp() {
        memory.worked(VIDEO, GOOD, 443, 0, 10);
        for (int i = 1; i < 10; i++) {
            int next = memory.failed(VIDEO, BAD, 443, memory.startFor(VIDEO, BAD), i * 100_000);
            assertNotEquals(AddressMemory.CLOSED, next);
            memory.answered(i * 100_000 + 1);
        }
    }

    @Test
    public void sharedAddressIsNotClosed() {
        memory.worked("a.site.org", GOOD, 443, 0, 10);
        int method = 0;
        for (int i = 0; i < 30; i++) {
            memory.answered(100 + i);
            method = memory.failed("b.site.org", BAD, 443, method, 100 + i);
            assertNotEquals(AddressMemory.CLOSED, method);
        }
    }

    @Test
    public void addressMayHaveItsOwnMethod() {
        memory.worked("a.site.org", GOOD, 443, 0, VpnEngine.now());
        int method = memory.failed("b.site.org", BAD, 443, 0, VpnEngine.now());
        assertEquals(method, memory.startFor("b.site.org", BAD));
        assertEquals(method, memory.failed("b.site.org", BAD, 443, 0, VpnEngine.now()));
        memory.worked("a.site.org", GOOD, 443, 0, VpnEngine.now());
        memory.worked("b.site.org", BAD, 443, method, VpnEngine.now());
        assertEquals(method, memory.startFor("b.site.org", BAD));
        assertEquals(0, memory.startFor("a.site.org", GOOD));
    }

    @Test
    public void newMethodReplacesOneThatStoppedWorking() throws Exception {
        memory.worked("site.org", GOOD, 443, 0, VpnEngine.now());
        Thread.sleep(5);
        int method = memory.failed("site.org", GOOD, 443, 0, VpnEngine.now());
        memory.worked("site.org", GOOD, 443, method, VpnEngine.now());
        assertEquals(method, strategies.startFor("site.org"));
    }

    @Test
    public void parallelFailuresOnSameStrategyDoNotCloseVideoServer() {
        memory.answered(100);
        memory.worked("www.youtube.com", GOOD, 443, 0, 100);
        for (int i = 0; i < 6; i++) {
            assertNotEquals(AddressMemory.CLOSED, memory.failed(VIDEO, GOOD, 443, 0, 200 + i));
        }
        assertFalse(memory.isClosed(GOOD, 443, 210));
    }

    @Test
    public void freezeTeachesWholeHosting() {
        int split = 0;
        memory.worked("one.org", GOOD, 443, split, 10);
        assertTrue(memory.stalled("one.org", GOOD, split, 2));
        int cure = memory.startFor("one.org", GOOD);
        assertEquals(Desync.FAKE_LOCAL, Desync.AUTO_ORDER[cure]);
        assertEquals(cure, memory.startFor("two.org", GOOD + 1));
        assertEquals(0, memory.startFor("three.org", BAD));
        assertEquals(StrategyMemory.indexOf(Desync.NONE), memory.startFor("site.ru", GOOD));
        int next = memory.failed("one.org", GOOD, 443, cure, 20);
        assertEquals(Desync.FAKE, Desync.AUTO_ORDER[next]);
        memory.worked("one.org", GOOD, 443, next, 30);
        memory.proved("one.org", GOOD, next);
        assertEquals(next, memory.startFor("two.org", GOOD + 1));
    }
}
