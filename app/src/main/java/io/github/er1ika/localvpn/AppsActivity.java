package io.github.er1ika.localvpn;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toolbar;
import io.github.er1ika.localvpn.engine.Threads;
import java.text.Collator;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Выбор приложений, которые работают мимо VPN. */
public final class AppsActivity extends Activity {
    private static final class App {
        final String packageName;
        final String label;
        final Drawable icon;

        App(String packageName, String label, Drawable icon) {
            this.packageName = packageName;
            this.label = label;
            this.icon = icon;
        }
    }

    private Settings settings;
    private Set<String> saved;
    private Set<String> selected;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.activity_apps);
        settings = new Settings(this);
        saved = settings.excludedApps();
        selected = new HashSet<>(saved);
        ((Toolbar) findViewById(R.id.toolbar)).setNavigationOnClickListener(v -> finish());
        // Значки сотни приложений читаются заметное время.
        Threads.create(() -> {
            List<App> apps = loadApps();
            runOnUiThread(() -> show(apps));
        }, "apps").start();
    }

    private List<App> loadApps() {
        PackageManager packages = getPackageManager();
        Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        Set<String> seen = new HashSet<>();
        seen.add(getPackageName());
        List<App> apps = new ArrayList<>();
        int size = Math.round(40 * getResources().getDisplayMetrics().density);
        for (ResolveInfo info : packages.queryIntentActivities(launcher, 0)) {
            String name = info.activityInfo.packageName;
            if (!seen.add(name)) continue;
            Drawable icon = info.activityInfo.applicationInfo.loadIcon(packages);
            icon.setBounds(0, 0, size, size);
            apps.add(new App(name,
                    info.activityInfo.applicationInfo.loadLabel(packages).toString(), icon));
        }
        Collator byLanguage = Collator.getInstance();
        apps.sort((a, b) -> {
            int marked = Boolean.compare(saved.contains(b.packageName), saved.contains(a.packageName));
            return marked != 0 ? marked : byLanguage.compare(a.label, b.label);
        });
        return apps;
    }

    private void show(List<App> apps) {
        if (isDestroyed()) return;
        findViewById(R.id.progress).setVisibility(View.GONE);
        ListView list = findViewById(R.id.list);
        list.setAdapter(new ArrayAdapter<App>(this, R.layout.item_app, apps) {
            @Override
            public View getView(int position, View reused, ViewGroup parent) {
                TextView row = (TextView) super.getView(position, reused, parent);
                App app = apps.get(position);
                row.setText(app.label);
                row.setCompoundDrawablesRelative(app.icon, null, null, null);
                return row;
            }
        });
        for (int i = 0; i < apps.size(); i++) {
            list.setItemChecked(i, selected.contains(apps.get(i).packageName));
        }
        list.setOnItemClickListener((parent, view, position, id) -> {
            String name = apps.get(position).packageName;
            if (list.isItemChecked(position)) selected.add(name);
            else selected.remove(name);
        });
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (selected.equals(saved)) return;
        settings.setExcludedApps(selected);
        saved = new HashSet<>(selected);
        if (LocalVpnService.engine != null) LocalVpnService.start(this);
    }
}
