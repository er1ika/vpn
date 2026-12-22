package io.github.er1ika.localvpn.engine;

import java.util.ArrayList;
import java.util.List;

/** Маршрут туннеля. Все вместе покрывают весь IPv4, кроме локальных сетей и групповой рассылки. */
public final class Route {
    /** Домашняя сеть остаётся доступной напрямую: принтеры, Chromecast, роутер. */
    private static final String[] EXCLUDED = {
        "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
    };

    public final String address;
    public final int prefix;

    private Route(int address, int prefix) {
        byte[] b = Packets.intToBytes(address);
        this.address = (b[0] & 0xff) + "." + (b[1] & 0xff) + "." + (b[2] & 0xff) + "." + (b[3] & 0xff);
        this.prefix = prefix;
    }

    public static List<Route> all() {
        List<Route> result = new ArrayList<>();
        collect(0, 0, result);
        return result;
    }

    private static int mask(int prefix) {
        return prefix == 0 ? 0 : -1 << (32 - prefix);
    }

    private static void collect(int address, int prefix, List<Route> out) {
        boolean overlaps = false;
        for (String cidr : EXCLUDED) {
            int slash = cidr.indexOf('/');
            int excluded = EngineConfig.ipToInt(cidr.substring(0, slash));
            int excludedPrefix = Integer.parseInt(cidr.substring(slash + 1));
            int common = mask(Math.min(prefix, excludedPrefix));
            if ((address & common) != (excluded & common)) continue;
            if (excludedPrefix <= prefix) return; // блок исключён целиком
            overlaps = true;
        }
        if (!overlaps) {
            out.add(new Route(address, prefix));
            return;
        }
        collect(address, prefix + 1, out);
        collect(address | 1 << (31 - prefix), prefix + 1, out);
    }
}
