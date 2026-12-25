package io.github.er1ika.localvpn;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.text.format.DateUtils;
import android.text.format.Formatter;
import android.view.View;
import android.widget.ImageButton;
import android.widget.Switch;
import android.widget.TextView;
import io.github.er1ika.localvpn.engine.VpnEngine;
import java.util.function.Consumer;
import java.util.function.IntConsumer;

public final class MainActivity extends Activity {
    private static final int REQUEST_VPN = 1;
    private static final int REQUEST_NOTIFICATIONS = 2;
    private static final long REFRESH_MS = 1000;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable refresh = this::refresh;
    private Settings settings;
    private ImageButton power;
    private TextView status;
    private TextView details;
    private VpnEngine measured;
    private long measuredAt;
    private long measuredBytes;
    /** Байтов в секунду. */
    private long speed;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.activity_main);
        settings = new Settings(this);
        power = findViewById(R.id.power);
        status = findViewById(R.id.status);
        details = findViewById(R.id.details);
        power.setOnClickListener(v -> toggle());

        findViewById(R.id.check_row).setOnClickListener(
                v -> startActivity(new Intent(this, CheckActivity.class)));
        findViewById(R.id.dns_row).setOnClickListener(v -> choose(R.string.dns_title,
                R.array.dns_names, settings.dns().ordinal(),
                i -> settings.setDns(Settings.Dns.values()[i])));
        findViewById(R.id.mode_row).setOnClickListener(v -> choose(R.string.mode_title,
                R.array.mode_names, settings.mode().ordinal(),
                i -> settings.setMode(Settings.Mode.values()[i])));
        findViewById(R.id.background_row).setOnClickListener(v -> explainBackground());
        findViewById(R.id.apps_row).setOnClickListener(
                v -> startActivity(new Intent(this, AppsActivity.class)));
        bindSwitch(R.id.quic_row, R.id.quic_switch, settings.blockQuic(), settings::setBlockQuic);
        bindSwitch(R.id.telegram_row, R.id.telegram_switch, settings.telegramSpare(),
                settings::setTelegramSpare);
        bindSwitch(R.id.relays_row, R.id.relays_switch, settings.relays(), settings::setRelays);
        if (!settings.serversAsked()) askAboutServers();
    }

    private void askAboutServers() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.servers_title)
                .setMessage(R.string.servers_question)
                .setCancelable(false)
                .setPositiveButton(R.string.servers_allow, (d, which) -> allowServers(true))
                .setNegativeButton(R.string.servers_refuse, (d, which) -> allowServers(false))
                .show();
    }

    private void allowServers(boolean allowed) {
        settings.setServers(allowed);
        ((Switch) findViewById(R.id.telegram_switch)).setChecked(allowed);
        ((Switch) findViewById(R.id.relays_switch)).setChecked(allowed);
        applySettings();
    }

    private void bindSwitch(int row, int id, boolean value, Consumer<Boolean> save) {
        Switch view = findViewById(id);
        view.setChecked(value);
        view.setOnCheckedChangeListener((v, checked) -> {
            save.accept(checked);
            applySettings();
        });
        findViewById(row).setOnClickListener(v -> view.toggle());
    }

    @Override
    protected void onResume() {
        super.onResume();
        showSettings();
        refresh();
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(refresh);
        super.onPause();
    }

    // ---- Включение ----

    private void toggle() {
        if (LocalVpnService.engine != null) {
            LocalVpnService.stop(this);
            refreshSoon();
            return;
        }
        LocalVpnService.error = null;
        // Без разрешения VPN тоже работает, просто уведомление не будет видно.
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS},
                    REQUEST_NOTIFICATIONS);
        } else {
            askForVpn();
        }
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        if (request == REQUEST_NOTIFICATIONS) askForVpn();
    }

    private void askForVpn() {
        Intent consent = VpnService.prepare(this);
        if (consent != null) startActivityForResult(consent, REQUEST_VPN);
        else startVpn();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request != REQUEST_VPN) return;
        if (result == RESULT_OK) {
            startVpn();
        } else {
            LocalVpnService.error = getString(R.string.error_no_permission);
            refresh();
        }
    }

    private void startVpn() {
        LocalVpnService.start(this);
        refreshSoon();
        if (!worksInBackground() && !settings.batteryAsked()) {
            settings.setBatteryAsked();
            askForBackground();
        }
    }

    // ---- Работа в фоне ----

    private boolean worksInBackground() {
        return getSystemService(PowerManager.class).isIgnoringBatteryOptimizations(getPackageName());
    }

    @SuppressLint("BatteryLife") // VPN должен работать всё время, это его назначение
    private void askForBackground() {
        open(new Intent(android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                Uri.parse("package:" + getPackageName())));
    }

    private void explainBackground() {
        AlertDialog.Builder dialog = new AlertDialog.Builder(this)
                .setTitle(R.string.background_title)
                .setMessage(R.string.background_help)
                .setNeutralButton(R.string.background_always, (d, which) ->
                        open(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS)));
        if (worksInBackground()) {
            dialog.setPositiveButton(android.R.string.ok, null);
        } else {
            dialog.setPositiveButton(R.string.background_allow, (d, which) -> askForBackground());
        }
        dialog.show();
    }

    private void open(Intent systemScreen) {
        try {
            startActivity(systemScreen);
        } catch (ActivityNotFoundException e) {
            // Производитель убрал этот экран.
        }
    }

    // ---- Состояние ----

    /** Служба запускается асинхронно; не ждём целую секунду, чтобы показать результат. */
    private void refreshSoon() {
        handler.removeCallbacks(refresh);
        handler.postDelayed(refresh, 150);
    }

    private void refresh() {
        handler.removeCallbacks(refresh);
        VpnEngine engine = LocalVpnService.engine;
        String error = LocalVpnService.error;
        boolean on = engine != null;
        power.setActivated(on);
        power.setContentDescription(getString(on ? R.string.turn_off : R.string.turn_on));
        setTextIfChanged(status, getString(on ? R.string.status_on : R.string.status_off));
        boolean warning = false;
        if (!on) {
            warning = error != null;
            setTextIfChanged(details, warning ? error : getString(R.string.hint_off));
        } else if (engine.dnsFailing()) {
            warning = true;
            setTextIfChanged(details, getString(R.string.dns_failing));
        } else {
            long seconds = (SystemClock.elapsedRealtime() - LocalVpnService.startedAt) / 1000;
            measureSpeed(engine);
            String now = speed < 1000 ? getString(R.string.speed_idle)
                    : getString(R.string.speed, Formatter.formatShortFileSize(this, speed));
            setTextIfChanged(details, getString(R.string.traffic,
                    DateUtils.formatElapsedTime(seconds), now,
                    Formatter.formatShortFileSize(this, engine.bytesDown()),
                    Formatter.formatShortFileSize(this, engine.bytesUp())));
        }
        details.setTextColor(getColor(warning ? R.color.error : R.color.text_secondary));
        handler.postDelayed(refresh, REFRESH_MS);
    }

    private void measureSpeed(VpnEngine engine) {
        long now = SystemClock.elapsedRealtime();
        long passed = now - measuredAt;
        if (measured == engine && passed < REFRESH_MS / 2) return; // экран обновился вне очереди
        long bytes = engine.bytesDown();
        speed = measured == engine ? (bytes - measuredBytes) * 1000 / passed : 0;
        measured = engine;
        measuredAt = now;
        measuredBytes = bytes;
    }

    private static void setTextIfChanged(TextView view, String text) {
        if (!text.contentEquals(view.getText())) view.setText(text);
    }

    // ---- Настройки ----

    private void choose(int title, int names, int current, IntConsumer save) {
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setSingleChoiceItems(names, current, (dialog, which) -> {
                    dialog.dismiss();
                    if (which == current) return;
                    save.accept(which);
                    showSettings();
                    applySettings();
                })
                .show();
    }

    private void applySettings() {
        if (LocalVpnService.engine != null) LocalVpnService.start(this);
    }

    private void showSettings() {
        setValue(R.id.dns_value,
                getResources().getStringArray(R.array.dns_names)[settings.dns().ordinal()]);
        setValue(R.id.mode_value,
                getResources().getStringArray(R.array.mode_names)[settings.mode().ordinal()]);
        setValue(R.id.background_value, getString(worksInBackground()
                ? R.string.background_on : R.string.background_off));
        int excluded = settings.excludedApps().size();
        setValue(R.id.apps_value, excluded == 0 ? getString(R.string.apps_none)
                : getResources().getQuantityString(R.plurals.apps_count, excluded, excluded));
    }

    private void setValue(int id, String text) {
        ((TextView) (View) findViewById(id)).setText(text);
    }
}
