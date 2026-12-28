package io.github.er1ika.localvpn;

import android.app.Activity;
import android.net.ConnectivityManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toolbar;
import io.github.er1ika.localvpn.engine.Desync;
import io.github.er1ika.localvpn.engine.DnsResolver;
import io.github.er1ika.localvpn.engine.EngineConfig;
import io.github.er1ika.localvpn.engine.SiteProbe;
import io.github.er1ika.localvpn.engine.SiteProbe.Result;
import io.github.er1ika.localvpn.engine.SocketControl;
import io.github.er1ika.localvpn.engine.TelegramProbe;
import io.github.er1ika.localvpn.engine.TelegramStats;
import io.github.er1ika.localvpn.engine.Threads;
import io.github.er1ika.localvpn.engine.VpnEngine;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Проверяет известные сервисы всеми способами и запоминает подошедшие для текущей сети. */
public final class CheckActivity extends Activity {
    /**
     * Сервис и страницы, без которых он не работает: сайт, видео, картинки. У Telegram страниц нет:
     * его приложение подключается к датацентрам, а не к сайту.
     */
    private enum Service {
        YOUTUBE("YouTube", "www.youtube.com/", "redirector.googlevideo.com/report_mapping?di=no",
                "i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"),
        TELEGRAM("Telegram"),
        INSTAGRAM("Instagram", "www.instagram.com/", "i.instagram.com/",
                "static.cdninstagram.com/"),
        DISCORD("Discord", "discord.com/", "cdn.discordapp.com/"),
        /** Один за всех, кто сам не пускает Россию. */
        CHATGPT("ChatGPT", "chatgpt.com" + SiteProbe.TRACE);

        final String title;
        final String[] pages;

        Service(String title, String... pages) {
            this.title = title;
            this.pages = pages;
        }
    }

    /** Итог проверки; повторно к сайту в ближайшие минуты не обращаемся. */
    private static final class Verdict {
        final String text;
        final int color;
        final long until;

        Verdict(String text, int color, long until) {
            this.text = text;
            this.color = color;
            this.until = until;
        }
    }

    private static final long KEEP_GOOD_MS = 5 * 60_000;
    private static final long KEEP_BAD_MS = 60_000;
    /** Пауза между способами: десяток соединений подряд сайты и фильтры принимают за атаку. */
    private static final long PAUSE_MS = 1_200;
    private static final long REFRESH_MS = 1_000;
    /** Ключ — сеть, настройки и сервис. Живёт, пока живёт приложение. */
    private static final Map<String, Verdict> verdicts = new ConcurrentHashMap<>();

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable refresh = this::showTelegramStats;
    private final List<Thread> running = new ArrayList<>();
    private String conditions = "";
    private Map<String, Desync> known = Collections.emptyMap();
    private volatile Desync working;
    private TextView live;
    private Settings settings;
    private MethodStore store;
    private TextView[] values;
    private Button button;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.activity_check);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        ((Toolbar) findViewById(R.id.toolbar)).setNavigationOnClickListener(v -> finish());
        settings = new Settings(this);
        store = new MethodStore(this);
        ViewGroup list = findViewById(R.id.services);
        values = new TextView[Service.values().length];
        for (Service service : Service.values()) {
            View row = getLayoutInflater().inflate(R.layout.item_check, list, false);
            ((TextView) row.findViewById(R.id.name)).setText(service.title);
            values[service.ordinal()] = row.findViewById(R.id.result);
            list.addView(row);
        }
        live = findViewById(R.id.telegram_live);
        button = findViewById(R.id.again);
        button.setOnClickListener(v -> start());
        start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        showTelegramStats();
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(refresh);
        super.onPause();
    }

    /** Проверка опрашивает датацентры сама, а здесь видно, что получает приложение Telegram. */
    private void showTelegramStats() {
        VpnEngine engine = LocalVpnService.engine;
        TelegramStats stats = engine == null ? null : engine.telegramStats();
        String text;
        if (stats == null) {
            text = getString(R.string.live_off);
        } else if (stats.total() + stats.foreign() == 0) {
            text = getString(R.string.live_none);
        } else {
            text = getString(R.string.live_stats, stats.total(), stats.alive(), stats.dead(),
                    stats.foreign());
            if (stats.lastWait() >= 0) {
                text += ' ' + getString(R.string.live_wait, stats.lastWait() / 1000f);
            }
        }
        if (!text.contentEquals(live.getText())) live.setText(text);
        handler.removeCallbacks(refresh);
        handler.postDelayed(refresh, REFRESH_MS);
    }

    @Override
    protected void onDestroy() {
        for (Thread t : running) t.interrupt();
        super.onDestroy();
    }

    private void start() {
        button.setEnabled(false);
        working = null; // способ из прошлого запуска мог перестать работать в другой сети
        known = store.load(); // заодно определяет текущую сеть
        conditions = store.network() + "|" + settings.fingerprint() + "|";
        ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
        DnsResolver resolver = LocalVpnService.resolver(settings, connectivity,
                connectivity::getActiveNetwork);
        SocketControl control = new AndroidSocket(this);
        for (Service service : Service.values()) {
            Verdict verdict = verdicts.get(conditions + service);
            if (verdict != null && SystemClock.elapsedRealtime() < verdict.until) {
                show(service, verdict.text + '\n' + getString(R.string.check_recent), verdict.color);
                continue;
            }
            show(service, getString(R.string.check_running), R.color.text_secondary);
            Thread t = Threads.create(() -> {
                try {
                    if (service == Service.TELEGRAM) checkTelegram(resolver, control);
                    else check(service, resolver, control);
                } catch (RuntimeException e) {
                    finished(service, null, Result.NO_ANSWER);
                    throw e; // запишется в журнал
                }
            }, "check");
            running.add(t);
            t.start();
        }
        button.setEnabled(running.isEmpty());
    }

    // ---- Фоновые потоки, по одному на сервис ----

    private void check(Service service, DnsResolver resolver, SocketControl control) {
        List<Desync> methods = new ArrayList<>(SiteProbe.candidates());
        String page = service.pages[0];
        Desync remembered = known.get(SiteProbe.siteOf(page.substring(0, page.indexOf('/'))));
        if (methods.remove(remembered)) methods.add(0, remembered); // обычно хватает его одного
        Result best = Result.NO_ANSWER;
        for (int i = 0; i < methods.size() && !Thread.currentThread().isInterrupted(); i++) {
            Desync found = working;
            if (found != null && methods.subList(i, methods.size()).remove(found)) {
                methods.add(i, found);
            }
            Desync method = methods.get(i);
            if (i > 0) SystemClock.sleep(PAUSE_MS);
            String progress = getString(R.string.check_progress, i + 1, methods.size());
            runOnUiThread(() -> show(service, progress, R.color.text_secondary));
            Result result = checkPages(service, method, resolver, control);
            if (result == Result.OK || result == Result.BUSY) {
                if (result == Result.OK && method != Desync.NONE) working = method;
                finished(service, method, result);
                return;
            }
            if (result == Result.NO_DNS || result == Result.NO_CONNECTION
                    || result == Result.REFUSED) {
                // От способа это не зависит. Но раньше сайт отвечал: значит, устал от проверок.
                boolean limited = result == Result.NO_CONNECTION && i > 0;
                finished(service, null, limited ? Result.BUSY : result);
                return;
            }
            if (result == Result.FROZEN) best = result;
        }
        finished(service, null, best);
    }

    private void checkTelegram(DnsResolver resolver, SocketControl control) {
        boolean spare = settings.telegramSpare();
        EngineConfig config = new EngineConfig(null, true, spare);
        Map<Integer, TelegramProbe.Way> ways;
        try {
            VpnEngine engine = LocalVpnService.engine;
            ways = engine != null ? engine.checkTelegram()
                    : TelegramProbe.check(config, resolver, control, store);
        } catch (InterruptedException e) {
            return; // экран закрыт
        }
        int closed = Collections.frequency(ways.values(), TelegramProbe.Way.CLOSED);
        StringBuilder text = new StringBuilder();
        if (closed == 0) {
            text.append(getString(R.string.telegram_ok));
        } else {
            text.append(closed == ways.size() ? getString(R.string.telegram_closed)
                    : getString(R.string.telegram_partial, closed, ways.size()));
            text.append(' ').append(getString(
                    spare ? R.string.telegram_spare_failed : R.string.telegram_try_spare));
        }
        // По снимку экрана с этой строкой видно, что именно закрыто.
        String[] names = getResources().getStringArray(R.array.telegram_ways);
        String separator = "\n";
        for (Map.Entry<Integer, TelegramProbe.Way> e : ways.entrySet()) {
            text.append(separator).append(e.getKey()).append(": ").append(names[e.getValue().ordinal()]);
            separator = ", ";
        }
        String result = text.toString();
        int color = closed == ways.size() ? R.color.error : R.color.accent;
        finished(() -> conclude(Service.TELEGRAM, result, color, closed == 0));
    }

    private static Result checkPages(Service service, Desync method, DnsResolver resolver,
            SocketControl control) {
        for (String page : service.pages) {
            int slash = page.indexOf('/');
            String host = page.substring(0, slash);
            String path = page.substring(slash);
            Result result = SiteProbe.check(host, path, method, resolver, control);
            if (result == Result.NO_CONNECTION || result == Result.NO_DNS) { // возможно, случайность
                result = SiteProbe.check(host, path, method, resolver, control);
            }
            if (result != Result.OK) return result;
            SystemClock.sleep(PAUSE_MS / 4);
        }
        return Result.OK;
    }

    private void finished(Runnable show) {
        Thread thread = Thread.currentThread();
        if (thread.isInterrupted()) return;
        runOnUiThread(() -> {
            running.remove(thread);
            button.setEnabled(running.isEmpty());
            show.run();
        });
    }

    private void finished(Service service, Desync method, Result result) {
        finished(() -> {
            if (method == null) {
                conclude(service, getString(explain(result)), R.color.error, false);
            } else {
                String name = getResources().getStringArray(
                        R.array.mode_names)[Settings.Mode.of(method).ordinal()];
                String text = method == Desync.NONE ? getString(R.string.check_plain)
                        : getString(R.string.check_ok, name);
                if (result == Result.BUSY) text += ' ' + getString(R.string.check_busy);
                conclude(service, text, R.color.accent, true);
                if (result == Result.OK) remember(service, method);
            }
        });
    }

    private void remember(Service service, Desync method) {
        for (String page : service.pages) {
            store.save(SiteProbe.siteOf(page.substring(0, page.indexOf('/'))), method);
        }
        VpnEngine engine = LocalVpnService.engine;
        if (settings.mode() != Settings.Mode.AUTO) {
            settings.setMode(Settings.Mode.AUTO); // только он использует подобранное
            if (engine != null) LocalVpnService.start(this);
        } else if (engine != null) {
            engine.reloadStrategies();
        }
    }

    private static int explain(Result result) {
        switch (result) {
            case NO_DNS: return R.string.check_no_dns;
            case NO_CONNECTION: return R.string.check_no_connection;
            case FROZEN: return R.string.check_frozen;
            case REFUSED: return R.string.check_refused;
            case BUSY: return R.string.check_limited;
            default: return R.string.check_no_answer;
        }
    }

    private void conclude(Service service, String text, int color, boolean good) {
        show(service, text, color);
        verdicts.put(conditions + service, new Verdict(text, color,
                SystemClock.elapsedRealtime() + (good ? KEEP_GOOD_MS : KEEP_BAD_MS)));
    }

    private void show(Service service, String text, int color) {
        TextView view = values[service.ordinal()];
        view.setText(text);
        view.setTextColor(getColor(color));
    }
}
