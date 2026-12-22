package io.github.er1ika.localvpn.engine;

import java.util.LinkedHashMap;
import java.util.Map;

/** Помнит, какой способ сработал для сайта. Живёт только в памяти, пока включён VPN. */
final class StrategyMemory {
    private static final int SIZE = 500;

    private final Map<String, Integer> indexByHost =
            new LinkedHashMap<String, Integer>(64, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Integer> eldest) {
                    return size() > SIZE;
                }
            };

    int startFor(String host) {
        Integer index = indexByHost.get(host);
        return index == null ? 0 : index;
    }

    void worked(String host, int index) {
        indexByHost.put(host, index);
    }

    void allFailed(String host) {
        indexByHost.remove(host);
    }

    void clear() {
        indexByHost.clear();
    }
}
