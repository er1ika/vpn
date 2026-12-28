package io.github.er1ika.localvpn;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.telephony.TelephonyManager;
import io.github.er1ika.localvpn.engine.Desync;
import io.github.er1ika.localvpn.engine.StrategyStore;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Подобранные способы — отдельно для каждой сети: дома и у мобильного оператора фильтры разные.
 * Лежат в настройках приложения на телефоне и никуда не отправляются.
 */
final class MethodStore implements StrategyStore {
    private static final int MAX_ENTRIES = 1000;
    private static final int VERSION = 6;
    private static final String VERSION_KEY = "version";
    private static final String UPDATE_KEY = "package_update";

    private final Context context;
    private final SharedPreferences prefs;
    private final long packageUpdateTime;
    private volatile String network = "";

    MethodStore(Context context) {
        this.context = context;
        prefs = context.getSharedPreferences("methods", Context.MODE_PRIVATE);
        packageUpdateTime = readPackageUpdateTime(context);
        // Новая APK может иметь тот же versionCode, но другие правила подбора способов.
        // Сбрасываем только этот кэш, а настройки и VPN-движок не трогаем.
        if (prefs.getInt(VERSION_KEY, 0) != VERSION
                || (packageUpdateTime != 0
                    && prefs.getLong(UPDATE_KEY, 0) != packageUpdateTime)) {
            prefs.edit().clear().putInt(VERSION_KEY, VERSION)
                    .putLong(UPDATE_KEY, packageUpdateTime).apply();
        }
    }

    @SuppressWarnings("deprecation")
    private static long readPackageUpdateTime(Context context) {
        try {
            return context.getPackageManager()
                    .getPackageInfo(context.getPackageName(), 0).lastUpdateTime;
        } catch (PackageManager.NameNotFoundException ignored) {
            return 0; // Не мешаем работе VPN, если пакет внезапно недоступен.
        }
    }

    @Override
    public Map<String, Desync> load() {
        network = describeNetwork();
        if (network.isEmpty()) return Collections.emptyMap();
        String prefix = network + "|";
        Map<String, Desync> result = new HashMap<>();
        for (Map.Entry<String, ?> e : prefs.getAll().entrySet()) {
            if (!e.getKey().startsWith(prefix)) continue;
            try {
                result.put(e.getKey().substring(prefix.length()),
                        Desync.valueOf(String.valueOf(e.getValue())));
            } catch (IllegalArgumentException removed) {
                // Способ из другой версии приложения: подберётся заново.
            }
        }
        return result;
    }

    /** Сеть, для которой способы загружены последний раз. */
    String network() {
        return network;
    }

    @Override
    public void save(String site, Desync desync) {
        String current = networkKey();
        if (current.isEmpty()) return; // сеть ещё не определилась: ключ "|site" никто не прочитает
        SharedPreferences.Editor editor = prefs.edit();
        String key = current + "|" + site;
        if (desync == null) {
            editor.remove(key);
        } else {
            if (prefs.getAll().size() >= MAX_ENTRIES && !prefs.contains(key)) {
                // Не стираем все подобранные способы из-за одного нового сайта.
                return;
            }
            editor.putString(key, desync.name());
        }
        editor.apply();
    }

    /**
     * Сеть для ключа сохранения. До первого {@link #load()} поле ещё пустое, но ключ с пустым
     * префиксом потом никто не прочитает, поэтому узнаём сеть прямо здесь.
     */
    private String networkKey() {
        String current = network;
        if (current.isEmpty()) {
            current = describeNetwork();
            network = current;
        }
        return current;
    }

    /** Отличает сети друг от друга без разрешения на местоположение, которое нужно для имени Wi-Fi. */
    private String describeNetwork() {
        // Приложение исключено из VPN, поэтому видит здесь настоящую сеть.
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        Network active = connectivity.getActiveNetwork();
        if (active == null) return ""; // сеть еще не появилась или уже исчезла
        NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(active);
        if (capabilities != null
                && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            return "cell " + context.getSystemService(TelephonyManager.class).getNetworkOperator();
        }
        LinkProperties link = connectivity.getLinkProperties(active);
        if (link == null) return "";
        StringBuilder id = new StringBuilder("wifi ").append(link.getDomains());
        for (RouteInfo route : link.getRoutes()) {
            if (route.isDefaultRoute() && route.getGateway() instanceof java.net.Inet4Address) {
                id.append(' ').append(route.getGateway().getHostAddress());
            }
        }
        return id.toString();
    }
}
