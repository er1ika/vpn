package io.github.er1ika.localvpn;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.net.InetAddress;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import org.junit.Test;

public class LocalVpnServiceTest {
    private static Set<InetAddress> addresses(String... literals) throws Exception {
        Set<InetAddress> result = new HashSet<>();
        for (String literal : literals) result.add(InetAddress.getByName(literal));
        return result;
    }

    @Test
    public void bothAdditionsAndRemovalsCountAsMoved() throws Exception {
        InetAddress a = InetAddress.getByName("192.0.2.1");
        Set<InetAddress> one = Collections.singleton(a);
        Set<InetAddress> two = addresses("192.0.2.1", "192.0.2.2");
        assertFalse(LocalVpnService.addressesChanged(one, one));
        assertTrue(LocalVpnService.addressesChanged(two, one));
        assertTrue(LocalVpnService.addressesChanged(one, two));
        assertTrue(LocalVpnService.addressesChanged(one, Collections.emptySet()));
        assertTrue(LocalVpnService.addressesChanged(Collections.emptySet(), one));
    }
}
