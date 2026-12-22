package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class RouteTest {
    private static int routesFor(String ip) {
        int address = EngineConfig.ipToInt(ip);
        int found = 0;
        for (Route r : Route.all()) {
            int mask = r.prefix == 0 ? 0 : -1 << (32 - r.prefix);
            if ((address & mask) == EngineConfig.ipToInt(r.address)) found++;
        }
        return found;
    }

    @Test
    public void internetGoesThroughTunnel() {
        for (String ip : new String[] {"1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.0",
                "100.64.0.1", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0",
                "223.255.255.255"}) {
            assertEquals(ip, 1, routesFor(ip));
        }
    }

    @Test
    public void localNetworksStayDirect() {
        for (String ip : new String[] {"10.0.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1",
                "172.31.255.255", "192.168.1.1", "224.0.0.251", "239.255.255.250",
                "255.255.255.255"}) {
            assertEquals(ip, 0, routesFor(ip));
        }
    }
}
