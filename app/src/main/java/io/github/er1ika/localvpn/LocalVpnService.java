package io.github.er1ika.localvpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import io.github.er1ika.localvpn.engine.AddressFinder;
import io.github.er1ika.localvpn.engine.DnsResolver;
import io.github.er1ika.localvpn.engine.DohResolver;
import io.github.er1ika.localvpn.engine.EngineConfig;
import io.github.er1ika.localvpn.engine.FallbackResolver;
import io.github.er1ika.localvpn.engine.PlainDnsResolver;
import io.github.er1ika.localvpn.engine.Relays;
import io.github.er1ika.localvpn.engine.Route;
import io.github.er1ika.localvpn.engine.VpnEngine;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Supplier;

/** Держит VPN включённым. Всё, что видит экран приложения, лежит в статических полях. */
public final class LocalVpnService extends VpnService {
    private static final String ACTION_APPLY = "io.github.er1ika.localvpn.APPLY";
    private static final String ACTION_STOP = "io.github.er1ika.localvpn.STOP";
    private static final String CHANNEL = "status";
    private static final int NOTIFICATION = 1;
    /** Через сколько включать туннель заново, если он пропал; последний раз — сдаёмся. */
    private static final long[] RESTART_DELAYS_MS = {0, 1_000, 3_000, 10_000, 30_000};
    /** Проработал столько — следующая неудача снова считается первой. */
    private static final long STABLE_MS = 60_000;

    /** Не null, пока VPN включён. */
    static volatile VpnEngine engine;
    static volatile long startedAt;
    /** Почему VPN остановился, или null, если его выключил пользователь. */
    static volatile String error;

    private final Handler main = new Handler(Looper.getMainLooper());
    private int restarts;
    private long lastRestart;
    private ConnectivityManager connectivity;
    private ConnectivityManager.NetworkCallback networkCallback;
    private volatile Network network;
    /** Сеть появилась, но её адреса ещё не известны. Используется только в потоке обратных вызовов. */
    private boolean networkChanged;
    /** Движок уже получил первую сеть и загрузил для неё способы. */
    private volatile boolean networkLoadedByEngine;
    /**
     * Адреса IPv4 в этой сети. Мобильный оператор может сменить адрес, не меняя сеть, и старые
     * соединения тогда мертвы. Временные адреса IPv6 меняются постоянно, на них не смотрим.
     */
    private Set<InetAddress> addresses = Collections.emptySet();

    /** Изменился ли набор IPv4-адресов, а не только исчез ли какой-то из прежних. */
    static boolean addressesChanged(Set<InetAddress> now, Set<InetAddress> previous) {
        return !now.equals(previous);
    }

    /** Включает VPN, а если он уже включён — применяет новые настройки. */
    static void start(Context context) {
        context.startForegroundService(
                new Intent(context, LocalVpnService.class).setAction(ACTION_APPLY));
    }

    static void stop(Context context) {
        context.startService(new Intent(context, LocalVpnService.class).setAction(ACTION_STOP));
    }

    @Override
    public void onCreate() {
        super.onCreate();
        connectivity = getSystemService(ConnectivityManager.class);
        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network available) {
                networkChanged = !available.equals(network);
            }

            /** Система вызывает его сразу после onAvailable: теперь сеть можно узнать. */
            @Override
            public void onLinkPropertiesChanged(Network changed, LinkProperties link) {
                Set<InetAddress> now = new HashSet<>();
                for (LinkAddress a : link.getLinkAddresses()) {
                    if (a.getAddress() instanceof Inet4Address) now.add(a.getAddress());
                }
                boolean moved = addressesChanged(now, addresses);
                addresses = now;
                if (!networkChanged && !moved && networkLoadedByEngine) return;
                network = changed;
                VpnEngine current = engine;
                if (current == null) return; // первую загрузку движку ещё предстоит сделать
                boolean first = !networkLoadedByEngine;
                networkLoadedByEngine = true;
                networkChanged = false;
                if (first) current.reloadStrategies();
                else current.onNetworkChanged();
            }
        };
        // Само приложение исключено из VPN, поэтому видит здесь настоящую сеть: Wi-Fi или сотовую.
        connectivity.registerDefaultNetworkCallback(networkCallback);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            shutDown(null);
            return START_NOT_STICKY;
        }
        // Сюда же приходит система: режим «Постоянный VPN» и перезапуск после нехватки памяти.
        try {
            showNotification();
            boolean apply = intent != null && ACTION_APPLY.equals(intent.getAction());
            Settings settings = new Settings(this);
            if (apply) {
                settings.setBoot(bootCount());
            } else if (settings.boot() != bootCount()) {
                // Телефон выключали: после этого VPN включает только сам пользователь.
                shutDown(null);
                return START_NOT_STICKY;
            }
            // Система может прислать запуск и работающему VPN: новый туннель оборвал бы соединения.
            if (apply || engine == null) {
                main.removeCallbacksAndMessages(null);
                startEngine();
            }
            return START_STICKY;
        } catch (IOException | RuntimeException e) {
            shutDown(getString(R.string.error_start, describe(e)));
            return START_NOT_STICKY;
        }
    }

    /** Сколько раз включали телефон. */
    private int bootCount() {
        return android.provider.Settings.Global.getInt(getContentResolver(),
                android.provider.Settings.Global.BOOT_COUNT, 0);
    }

    private void showNotification() {
        try {
            startForeground(NOTIFICATION, notification());
        } catch (IllegalStateException e) {
            // Android 12+ может не разрешить это, перезапуская службу в фоне. Туннель всё равно нужен.
            if (Build.VERSION.SDK_INT < 31) throw e;
        }
    }

    private void startEngine() throws IOException {
        Settings settings = new Settings(this);
        ParcelFileDescriptor descriptor = null;
        try {
            descriptor = builder(settings).addAddress(EngineConfig.TUN_ADDRESS_6, 126)
                    .addRoute(EngineConfig.ROUTE_6, EngineConfig.ROUTE_6_PREFIX).establish();
        } catch (IllegalArgumentException | IllegalStateException ignored) {
            // На телефоне может не быть IPv6; ниже пробуем только IPv4.
        }
        if (descriptor == null) {
            // establish() может вернуть null, а не бросить исключение, если IPv6 не поддержан.
            descriptor = builder(settings).establish();
        }
        if (descriptor == null) throw new IOException(getString(R.string.error_no_permission));
        AndroidTun tun = null;
        VpnEngine next = null;
        try {
            tun = new AndroidTun(descriptor);
            next = new VpnEngine(tun,
                    new EngineConfig(settings.mode().desync, settings.blockQuic(),
                            settings.telegramSpare()),
                    resolver(settings, connectivity, () -> network), new AndroidSocket(this),
                    new MethodStore(this), this::onTunnelLost);
            next.start();
        } catch (IOException | RuntimeException e) {
            if (next != null) next.stop();
            if (tun != null) {
                try {
                    tun.close();
                } catch (IOException ignored) {
                    // Дескриптор уже не нужен: ошибку закрытия некуда показать.
                }
            } else {
                try {
                    descriptor.close(); // AndroidTun не успел принять владение
                } catch (IOException ignored) {
                    // То же: главное — исключение запуска выше.
                }
            }
            throw e;
        }
        // Новый туннель уже заменил старый, поэтому при смене настроек трафик не идёт мимо VPN.
        VpnEngine previous = engine;
        engine = next;
        if (previous == null) startedAt = SystemClock.elapsedRealtime();
        else previous.stop();
        error = null;
        if (network != null && !networkLoadedByEngine) {
            // Колбэк сети пришёл до старта движка: первую загрузку делаем сейчас, а не теряем её.
            networkLoadedByEngine = true;
            networkChanged = false;
            next.reloadStrategies();
        }
    }

    private Builder builder(Settings settings) {
        Builder builder = new Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(EngineConfig.MTU)
                .addAddress(EngineConfig.TUN_ADDRESS, 30)
                .addDnsServer(EngineConfig.DNS_ADDRESS)
                .addRoute(EngineConfig.DNS_ADDRESS, 32)
                .setConfigureIntent(openApp());
        for (Route route : Route.all()) builder.addRoute(route.address, route.prefix);
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false); // лимит — как у самой сети
        exclude(builder, getPackageName()); // иначе трафик движка вернулся бы в него же
        for (String app : settings.excludedApps()) exclude(builder, app);
        return builder;
    }

    private static void exclude(Builder builder, String app) {
        try {
            builder.addDisallowedApplication(app);
        } catch (PackageManager.NameNotFoundException removed) {
            // Приложение удалили после того, как внесли в исключения.
        }
    }

    static DnsResolver resolver(Settings settings, ConnectivityManager connectivity,
            Supplier<Network> network) {
        Settings.Dns dns = settings.dns();
        Relays relays = settings.relays() ? new Relays() : null;
        DnsResolver system = new PlainDnsResolver(() -> {
            Network current = network.get();
            if (current == null) return Collections.emptyList();
            LinkProperties link = connectivity.getLinkProperties(current);
            return link == null ? Collections.emptyList() : link.getDnsServers();
        });
        if (dns == Settings.Dns.SYSTEM) return new AddressFinder(system, relays);
        DnsResolver encrypted = new DohResolver(dns.urls);
        // Если сервер выбран вручную, провайдеру вопросы не отдаём.
        return new AddressFinder(dns == Settings.Dns.AUTO
                ? new FallbackResolver(encrypted, system) : encrypted, relays);
    }

    private void onTunnelLost(Throwable cause) {
        main.post(() -> restart(cause));
    }

    /** Туннель пропал не по воле пользователя: включаем его снова. */
    private void restart(Throwable cause) {
        VpnEngine lost = engine;
        if (lost == null || lost.isRunning()) return; // уже выключен или заменён
        if (prepare(this) != null) { // пользователь включил другой VPN
            shutDown(null);
            return;
        }
        long now = SystemClock.elapsedRealtime();
        if (now - lastRestart > STABLE_MS) restarts = 0;
        if (restarts == RESTART_DELAYS_MS.length) {
            shutDown(getString(R.string.error_lost, cause == null ? "" : describe(cause)));
            return;
        }
        long delay = RESTART_DELAYS_MS[restarts++];
        lastRestart = now + delay;
        main.postDelayed(() -> {
            try {
                startEngine();
            } catch (IOException | RuntimeException e) {
                restart(e);
            }
        }, delay);
    }

    private static String describe(Throwable e) {
        return e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
    }

    /** Пользователь выключил VPN в настройках Android или включил другой. */
    @Override
    public void onRevoke() {
        shutDown(null);
    }

    private void shutDown(String reason) {
        error = reason;
        networkLoadedByEngine = false; // следующий движок в этом процессе получит первую сеть заново
        main.removeCallbacksAndMessages(null);
        stopEngine();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    private static void stopEngine() {
        VpnEngine current = engine;
        engine = null;
        if (current != null) current.stop();
    }

    @Override
    public void onDestroy() {
        main.removeCallbacksAndMessages(null);
        connectivity.unregisterNetworkCallback(networkCallback);
        stopEngine();
        super.onDestroy();
    }

    private PendingIntent openApp() {
        return PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE);
    }

    private Notification notification() {
        getSystemService(NotificationManager.class).createNotificationChannel(new NotificationChannel(
                CHANNEL, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW));
        PendingIntent stop = PendingIntent.getService(this, 0,
                new Intent(this, LocalVpnService.class).setAction(ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_shield)
                .setContentTitle(getString(R.string.notification_text))
                .setContentIntent(openApp())
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(
                        null, getString(R.string.turn_off), stop).build())
                .build();
    }
}
