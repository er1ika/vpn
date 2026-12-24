package io.github.er1ika.localvpn;

import android.app.Activity;
import android.net.ConnectivityManager;
import android.os.Bundle;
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
import io.github.er1ika.localvpn.engine.Threads;
import io.github.er1ika.localvpn.engine.VpnEngine;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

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

    private final List<Thread> running = new ArrayList<>();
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
        button = findViewById(R.id.again);
        button.setOnClickListener(v -> start());
        start();
    }

    @Override
    protected void onDestroy() {
        for (Thread t : running) t.interrupt();
        super.onDestroy();
    }

    private void start() {
        button.setEnabled(false);
        store.load(); // заодно определяет текущую сеть
        ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
        DnsResolver resolver = LocalVpnService.resolver(settings, connectivity,
                connectivity::getActiveNetwork);
        SocketControl control = new AndroidSocket(this);
        for (Service service : Service.values()) {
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
    }

    // ---- Фоновые потоки, по одному на сервис ----

    private void check(Service service, DnsResolver resolver, SocketControl control) {
        List<Desync> methods = SiteProbe.candidates();
        Result best = Result.NO_ANSWER;
        for (int i = 0; i < methods.size() && !Thread.currentThread().isInterrupted(); i++) {
            Desync method = methods.get(i);
            String progress = getString(R.string.check_progress, i + 1, methods.size());
            runOnUiThread(() -> show(service, progress, R.color.text_secondary));
            Result result = checkPages(service, method, resolver, control);
            if (result == Result.OK) {
                finished(service, method, result);
                return;
            }
            if (result == Result.NO_DNS || result == Result.NO_CONNECTION
                    || result == Result.REFUSED) {
                finished(service, null, result); // от способа это не зависит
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
            ways = TelegramProbe.check(config, resolver, control, store);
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
        finished(() -> show(Service.TELEGRAM, result, color));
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
                show(service, getString(explain(result)), R.color.error);
            } else {
                String name = getResources().getStringArray(
                        R.array.mode_names)[Settings.Mode.of(method).ordinal()];
                show(service, method == Desync.NONE ? getString(R.string.check_plain)
                        : getString(R.string.check_ok, name), R.color.accent);
                remember(service, method);
            }
        });
    }

    private void remember(Service service, Desync method) {
        String page = service.pages[0];
        store.save(SiteProbe.siteOf(page.substring(0, page.indexOf('/'))), method);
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
            default: return R.string.check_no_answer;
        }
    }

    private void show(Service service, String text, int color) {
        TextView view = values[service.ordinal()];
        view.setText(text);
        view.setTextColor(getColor(color));
    }
}
