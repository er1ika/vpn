package io.github.er1ika.localvpn.engine;

import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/** Адреса игр, для которых можно не блокировать UDP/443. */
final class GameplayAddresses {
    private static final long DEFAULT_TTL_SECONDS = 300;
    private final Map<String, Long> addresses = new ConcurrentHashMap<>();

    /** Запоминает только IPv4-адреса, полученные для имени из списка Supercell. */
    void record(String host, byte[] response) {
        if (host == null || !Relays.coversGameplay(host)) return;
        long ttl = DEFAULT_TTL_SECONDS;
        int[] offsets = DnsMessage.ttlOffsets(response);
        if (offsets != null) {
            ttl = Long.MAX_VALUE;
            for (int off : offsets) {
                ttl = Math.min(ttl, Packets.readInt(response, off) & 0xffffffffL);
            }
            if (ttl == Long.MAX_VALUE) ttl = DEFAULT_TTL_SECONDS;
        }
        if (ttl <= 0) return;
        long until = VpnEngine.now() + TimeUnit.SECONDS.toMillis(ttl);
        for (byte[] address : DnsMessage.addresses(response)) {
            addresses.put(Arrays.toString(address), until);
        }
    }

    /** Обычный UDP не трогаем; исключение нужно только для QUIC на UDP/443. */
    boolean allowsUdp(int ip, int port, boolean blockQuic) {
        return port != 443 || !blockQuic || allows(ip);
    }

    boolean allows(int ip) {
        String key = Arrays.toString(Packets.intToBytes(ip));
        Long until = addresses.get(key);
        if (until == null) return false;
        if (VpnEngine.now() < until) return true;
        addresses.remove(key, until);
        return false;
    }

    void avoid(int ip) {
        addresses.remove(Arrays.toString(Packets.intToBytes(ip)));
    }

    void clear() {
        addresses.clear();
    }
}
