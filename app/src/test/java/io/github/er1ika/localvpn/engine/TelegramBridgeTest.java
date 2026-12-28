package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import org.junit.Test;

public class TelegramBridgeTest {
    private static TelegramBridge bridge() {
        return new TelegramBridge(new EngineConfig(null, true, false), query -> null, null,
                new StrategyMemory(new StrategyStore() {
                    @Override
                    public Map<String, Desync> load() {
                        return new HashMap<>();
                    }

                    @Override
                    public void save(String site, Desync desync) {}
                }));
    }

    @Test
    public void openAfterCloseIsAnOrdinaryFailure() {
        TelegramBridge bridge = bridge();
        bridge.close();
        assertThrows(IOException.class,
                () -> bridge.open(EngineConfig.ipToInt("149.154.167.51"), 443, 2));
    }

    @Test
    public void prepareAfterCloseDoesNotStayMarked() throws Exception {
        TelegramBridge bridge = bridge();
        java.util.List<TelegramBridge.Route> routes = new java.util.ArrayList<>();
        java.util.List<Long> delays = new java.util.ArrayList<>();
        bridge.plan(2, 0, routes, delays);
        TelegramBridge.Route route = routes.get(0);
        bridge.close();
        bridge.prepare(route, TelegramBridge.Target.main(2));
        java.lang.reflect.Field field = TelegramBridge.class.getDeclaredField("preparing");
        field.setAccessible(true);
        Object preparing = field.get(bridge);
        if (preparing instanceof Map) assertTrue(((Map<?, ?>) preparing).isEmpty());
        else assertTrue(((java.util.Set<?>) preparing).isEmpty());
    }
}
