package io.github.er1ika.localvpn;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

/** Телефон перезагрузился: возвращает VPN, если он был включён. */
public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        if (!new Settings(context).enabled() || VpnService.prepare(context) != null) return;
        try {
            LocalVpnService.startAfterBoot(context);
        } catch (IllegalStateException forbidden) {
            // Android запретил запуск из фона; пользователь включит VPN сам.
        }
    }
}
