#!/usr/bin/env python3
"""Запускает настоящий Telegram через VPN, когда адреса закрыты, как в России.

    python3 tools/android-test/real.py app-release.apk check.jar каталог режим telegram.apk

Успех — ответ сервера самому приложению: на несуществующий номер он отвечает «неверный номер».
"""
import base64
import io
import json
import os
import re
import subprocess
import sys
import time

from run import PACKAGE, adb, allow_background, dns_works, last, screen, shell, tap, tunnel_up, wait_for

MODE, APK = sys.argv[4], sys.argv[5]
TELEGRAM = "org.telegram.messenger.web"
NETWORKS = ("149.154.160.0/20", "91.108.0.0/16", "91.105.192.0/23", "95.161.64.0/20", "185.76.151.0/24")
LIVE = "149.154.167.220"
notes, pictures = [], []


def note(text):
    print(text, flush=True)
    notes.append(f"{time.strftime('%H:%M:%S')} {text}")


def picture(name):
    from PIL import Image
    try:
        im = Image.open(io.BytesIO(adb("exec-out", "screencap", "-p", binary=True))).convert("RGB")
        im.thumbnail((300, 640))
        out = io.BytesIO()
        im.save(out, "JPEG", quality=45)
        pictures.append((name, base64.b64encode(out.getvalue()).decode()))
    except Exception as e:
        note(f"снимок {name}: {e!r}")


def texts():
    return [t for t in re.findall(r'(?:text|content-desc)="([^"]+)"', screen())]


def rules():
    """Прямые адреса закрыты; что ещё, зависит от режима."""
    if MODE == "open":
        return
    out = "iptables -w -A OUTPUT ! -o tun+"
    if MODE in ("web", "lossy"):
        if MODE == "lossy":
            shell(f"{out} -d {LIVE} -p tcp --syn -m statistic --mode random --probability 0.33 -j DROP")
        shell(f"{out} -d {LIVE} -p tcp --dport 443 -j ACCEPT")
    for net in NETWORKS:
        shell(f"{out} -d {net} -j DROP")


def report(ok):
    log = adb("logcat", "-d", check=False)
    pid = shell(f"pidof {PACKAGE}", check=False)
    lines = [x for x in log.splitlines() if re.search(r"\bvpn\b|tgnet|AndroidRuntime|tmessages", x)]
    (body := "\n".join(notes + [f"pid {pid}", shell("ip -6 addr | grep inet6", check=False)] + lines[-400:]))
    print(body[-20000:])
    for i, (name, text) in enumerate([("журнал", body[-60000:])] + pictures):
        subprocess.run(["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/check-runs", "--input", "-"],
                       input=json.dumps({"name": f"real {MODE} {i} {name}", "head_sha": os.environ["GITHUB_SHA"],
                                         "status": "completed", "conclusion": "success" if ok else "neutral",
                                         "output": {"title": name, "summary": MODE, "text": text}}).encode(),
                       capture_output=True)


def main():
    shell("settings put global hide_error_dialogs 1")
    shell("settings put global window_animation_scale 0")
    shell("settings put global transition_animation_scale 0")
    adb("root")
    adb("wait-for-device")
    adb("install", "-r", sys.argv[1])
    note("telegram: " + subprocess.run(["adb", "install", "-r", "-g", APK], capture_output=True, text=True).stdout.strip())
    note(shell(f"dumpsys package {TELEGRAM} | grep -m2 -E 'versionName|primaryCpuAbi'"))
    shell(f"pm grant {PACKAGE} android.permission.POST_NOTIFICATIONS", check=False)
    shell(f"appops set {PACKAGE} ACTIVATE_VPN allow")
    rules()
    if MODE != "novpn":
        shell(f"am start -W -n {PACKAGE}/.MainActivity")
        tap("Включить VPN")
        wait_for("фон", allow_background)
        wait_for("туннель", tunnel_up)
        wait_for("DNS", dns_works)
    started = time.time()
    shell(f"monkey -p {TELEGRAM} -c android.intent.category.LAUNCHER 1", check=False)
    time.sleep(6)
    note(f"экран 1: {texts()}")
    picture("intro")
    tap("Start Messaging")
    time.sleep(5)
    note(f"экран 2: {texts()}")
    picture("phone")
    dismiss()
    shell("input text 0000000000")
    time.sleep(2)
    note(f"экран 3: {texts()}")
    picture("typed")
    begun = time.time()
    shell("input keyevent ENTER")
    ok = False
    while time.time() < begun + 90:
        now = texts()
        if any("invalid" in t.lower() for t in now):
            ok = True
            break
        for button in ("Yes", "Done", "Continue", "Allow", "CONTINUE", "OK"):
            if button in now:
                tap(button)
                break
        time.sleep(1)
    note(f"экран 4: {texts()}")
    picture("result")
    note(f"ответ сервера приложению: {ok}, {time.time() - begun:.1f} с после номера, {time.time() - started:.1f} с после запуска")
    return ok


def dismiss():
    for button in ("Continue", "Allow", "ALLOW", "While using the app"):
        if button in texts():
            tap(button)
            time.sleep(1)


ok = False
try:
    ok = main()
except Exception as e:
    note(f"сбой: {e!r}; {texts()}")
    picture("failure")
report(ok)
sys.exit(0 if ok else 1)
