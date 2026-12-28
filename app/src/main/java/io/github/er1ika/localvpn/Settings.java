package io.github.er1ika.localvpn;

import android.content.Context;
import android.content.SharedPreferences;
import io.github.er1ika.localvpn.engine.Desync;
import java.util.HashSet;
import java.util.Set;

/** Настройки. Хранятся только на телефоне. */
final class Settings {
    /** Порядок совпадает с массивом dns_names. */
    enum Dns {
        AUTO("8.8.8.8", "94.140.14.140", "8.8.4.4", "94.140.14.141", "1.1.1.1", "1.0.0.1"),
        CLOUDFLARE("1.1.1.1", "1.0.0.1"),
        GOOGLE("8.8.8.8", "8.8.4.4"),
        ADGUARD("94.140.14.14", "94.140.15.15"),
        /** Серверы текущей сети, без шифрования. */
        SYSTEM;

        final String[] urls;

        Dns(String... addresses) {
            urls = new String[addresses.length];
            for (int i = 0; i < urls.length; i++) urls[i] = "https://" + addresses[i] + "/dns-query";
        }
    }

    /** Порядок совпадает с массивом mode_names. */
    enum Mode {
        AUTO(null),
        SPLIT(Desync.SPLIT),
        TLS_RECORD(Desync.TLS_RECORD),
        DISORDER(Desync.DISORDER),
        MULTI_DISORDER(Desync.MULTI_DISORDER),
        FAKE(Desync.FAKE),
        FAKE_LOCAL(Desync.FAKE_LOCAL),
        FAKE_FAR(Desync.FAKE_FAR),
        URGENT(Desync.URGENT),
        URGENT_RECORD(Desync.URGENT_RECORD),
        LATE_URGENT(Desync.LATE_URGENT),
        URGENT_PIECES(Desync.URGENT_PIECES),
        MIXED_DISORDER(Desync.MIXED_DISORDER),
        OFF(Desync.NONE);

        final Desync desync;

        Mode(Desync desync) {
            this.desync = desync;
        }

        static Mode of(Desync desync) {
            for (Mode mode : values()) if (mode.desync == desync) return mode;
            throw new IllegalArgumentException(String.valueOf(desync));
        }
    }

    private static final String DNS = "dns";
    private static final String MODE = "mode";
    private static final String BLOCK_QUIC = "block_quic";
    private static final String TELEGRAM_SPARE = "telegram_spare";
    private static final String RELAYS = "relays";
    private static final String EXCLUDED_APPS = "excluded_apps";
    private static final String BOOT = "boot";
    private static final String SERVERS_ASKED = "servers_asked";
    private static final String BATTERY_ASKED = "battery_asked";

    private final SharedPreferences prefs;

    Settings(Context context) {
        prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE);
    }

    Dns dns() {
        try {
            return parseDns(prefs.getString(DNS, Dns.AUTO.name()));
        } catch (RuntimeException invalid) {
            return Dns.AUTO;
        }
    }

    static Dns parseDns(String value) {
        try {
            return Dns.valueOf(value);
        } catch (IllegalArgumentException | NullPointerException invalid) {
            return Dns.AUTO; // повреждённая настройка не должна ронять ни экран, ни сервис
        }
    }

    void setDns(Dns value) {
        prefs.edit().putString(DNS, value.name()).apply();
    }

    Mode mode() {
        try {
            return parseMode(prefs.getString(MODE, Mode.AUTO.name()));
        } catch (RuntimeException invalid) {
            return Mode.AUTO;
        }
    }

    static Mode parseMode(String value) {
        try {
            return Mode.valueOf(value);
        } catch (IllegalArgumentException | NullPointerException invalid) {
            return Mode.AUTO;
        }
    }

    void setMode(Mode value) {
        prefs.edit().putString(MODE, value.name()).apply();
    }

    boolean blockQuic() {
        return prefs.getBoolean(BLOCK_QUIC, true);
    }

    void setBlockQuic(boolean value) {
        prefs.edit().putBoolean(BLOCK_QUIC, value).apply();
    }

    /** Без посторонних серверов в России обычно открываются только два датацентра из пяти. */
    boolean telegramSpare() {
        return serversAsked() && prefs.getBoolean(TELEGRAM_SPARE, false);
    }

    void setTelegramSpare(boolean value) {
        prefs.edit().putBoolean(TELEGRAM_SPARE, value).apply();
    }

    /** Открывать ли через посредников сайты, которые сами закрыты для России. */
    boolean relays() {
        // У старых установок ключ мог не сохраниться: не отключаем посредников
        // после ранее данным согласию, но и до вопроса к ним не обращаемся.
        return serversAsked() && prefs.getBoolean(RELAYS, true);
    }

    void setRelays(boolean value) {
        prefs.edit().putBoolean(RELAYS, value).apply();
    }

    /** Какое по счёту включение телефона шло, когда пользователь включил VPN. */
    int boot() {
        return prefs.getInt(BOOT, -1);
    }

    void setBoot(int value) {
        prefs.edit().putInt(BOOT, value).apply();
    }

    /** Без согласия пользователя к чужим серверам не обращаемся. */
    boolean serversAsked() {
        return prefs.getBoolean(SERVERS_ASKED, false);
    }

    void setServers(boolean allowed) {
        prefs.edit().putBoolean(SERVERS_ASKED, true).putBoolean(TELEGRAM_SPARE, allowed)
                .putBoolean(RELAYS, allowed).apply();
    }

    /** Всё, от чего зависит результат проверки сайтов. */
    String fingerprint() {
        return dns() + " " + mode() + " " + telegramSpare() + " " + relays();
    }

    /** Просили ли уже не выключать приложение ради экономии заряда: сами спрашиваем один раз. */
    boolean batteryAsked() {
        return prefs.getBoolean(BATTERY_ASKED, false);
    }

    void setBatteryAsked() {
        prefs.edit().putBoolean(BATTERY_ASKED, true).apply();
    }

    Set<String> excludedApps() {
        return new HashSet<>(prefs.getStringSet(EXCLUDED_APPS, new HashSet<>()));
    }

    void setExcludedApps(Set<String> packages) {
        prefs.edit().putStringSet(EXCLUDED_APPS, new HashSet<>(packages)).apply();
    }
}
