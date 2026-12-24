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


OUT = "iptables -w -A OUTPUT ! -o tun+"
SITES = {"YouTube": ("https://m.youtube.com/watch?v=jNQXAC9IVRw", "youtube.com"), "Discord": ("https://discord.com/", "discord.com"),
         "Instagram": ("https://www.instagram.com/", "instagram.com"), "X": ("https://x.com/", "x.com"),
         "Facebook": ("https://m.facebook.com/", "facebook.com"), "Telegram": ("https://t.me/telegram", "t.me"),
         "ChatGPT": ("https://chatgpt.com/", "chatgpt.com")}


def rules():
    """Прямые адреса закрыты; что ещё, зависит от режима."""
    if MODE == "open":
        return
    if MODE == "sites":
        for name in ("youtube.com", "googlevideo.com", "ytimg.com", "discord", "instagram.com", "facebook.com", "fbcdn.net", "x.com",
                     "twimg.com", "t.me", "chatgpt.com"):
            note(f"{name}: " + shell(f"{OUT} -p tcp --dport 443 -m string --algo bm --string {name} -j DROP 2>&1", check=False))
        shell(f"{OUT} -p udp --dport 443 -j DROP")
        return
    if MODE == "mobile":  # как у операторов с NAT64: Telegram выбирает IPv6 наугад
        shell("ip addr add 192.0.0.4/32 dev eth0")
        shell("ip -6 addr add 2a00:1fa0:1::2/64 dev eth0 nodad", check=False)
    if MODE in ("web", "strict", "mobile"):
        if MODE == "strict":
            shell(f"{OUT} -d {LIVE} -p tcp --syn -m statistic --mode random --probability 0.33 -j DROP")
            shell(f"{OUT} -d {LIVE} -p tcp --syn -m limit --limit 3/second --limit-burst 3 -j ACCEPT")
            shell(f"{OUT} -d {LIVE} -p tcp --syn -j DROP")
        shell(f"{OUT} -d {LIVE} -p tcp --dport 443 -j ACCEPT")
    for net in NETWORKS:
        shell(f"{OUT} -d {net} -j DROP")


def browse(name, url, seconds):
    started = time.time()
    shell(f"am start -a android.intent.action.VIEW -d '{url}' com.android.chrome", check=False)
    seen = []
    while time.time() < started + seconds:
        time.sleep(2)
        seen = [t for t in texts() if len(t) > 3]
        if any("ERR_" in t or "be reached" in t for t in seen):
            break
        if len(seen) > 12:
            return True, time.time() - started, seen
    return False, time.time() - started, seen


def sites(vpn):
    good = 0
    for name, (url, _) in SITES.items():
        ok, took, seen = browse(name, url, 60 if vpn else 15)
        good += ok
        note(f"{'VPN' if vpn else 'без VPN'} {name}: {'открылся' if ok else 'НЕТ'} {took:.0f} с {seen[:14]}")
        if vpn:
            time.sleep(4)
            picture(name)
    note(shell("iptables -w -nvL OUTPUT | grep STRING", check=False))
    return good


def report(ok):
    log = adb("logcat", "-d", check=False)
    pid = shell(f"pidof {PACKAGE}", check=False)
    lines = [x for x in log.splitlines() if re.search(r"\bvpn\b|tgnet|AndroidRuntime|tmessages", x)]
    (body := "\n".join(notes + [f"pid {pid}", shell("ip -6 addr | grep inet6", check=False)] + lines[-400:]))
    print(body[-20000:])
    for i, (name, text) in enumerate([("журнал", body[-60000:])] + pictures):
        subprocess.run(["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/check-runs", "--input", "-"],
                       input=json.dumps({"name": f"real {MODE} {sys.argv[1][:3]} {i} {name}", "head_sha": os.environ["GITHUB_SHA"],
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
    if MODE == "sites":
        adb("shell", "echo 'chrome --disable-fre --no-default-browser-check --no-first-run' > /data/local/tmp/chrome-command-line")
        shell("am set-debug-app --persistent com.android.chrome")
        shell("pm grant com.android.chrome android.permission.POST_NOTIFICATIONS", check=False)
        note(shell("dumpsys package com.android.chrome | grep -m1 versionName", check=False))
        sites(False)
        shell("am force-stop com.android.chrome")
    if MODE != "novpn":
        shell(f"am start -W -n {PACKAGE}/.MainActivity")
        if "old" not in sys.argv[1]:
            tap("Разрешить")
        tap("Включить VPN")
        wait_for("фон", allow_background)
        wait_for("туннель", tunnel_up)
        wait_for("DNS", dns_works)
    if MODE == "sites":
        return sites(True) == len(SITES)
    started = time.time()
    shell(f"monkey -p {TELEGRAM} -c android.intent.category.LAUNCHER 1", check=False)
    begun, ok, previous = None, False, ""
    while time.time() < started + 180:
        now = texts()
        if now[:3] != previous:
            note(f"{time.time() - started:.0f} с: {now[:6]}")
            previous = now[:3]
        if any("invalid" in t.lower() for t in now):
            ok = True
            break
        if "Start Messaging" in now:  # получив перевод с сервера, приложение показывает этот экран снова
            tap("Start Messaging")
            begun = None
        elif "Your phone number" in now and begun is None:
            time.sleep(1)
            shell("input text 0000000000")
            shell("input keyevent ENTER")
            begun = time.time()
        else:
            for button in ("Yes", "Done", "Continue", "Allow", "OK"):
                if button in now:
                    tap(button)
                    break
        time.sleep(1)
    picture("result")
    note(f"ответ сервера приложению: {ok}, {time.time() - (begun or started):.1f} с после номера, {time.time() - started:.1f} с после запуска")
    if MODE != "novpn" and "old" not in sys.argv[1]:
        shell(f"am start -W -n {PACKAGE}/.MainActivity")
        tap("Проверить YouTube, Telegram, Instagram, Discord")
        time.sleep(3)
        shell("input swipe 200 900 200 200")
        time.sleep(1)
        note(f"экран проверки: {[t for t in texts() if 'Telegram' in t]}")
        picture("check")
    return ok


ok = False
try:
    ok = main()
except Exception as e:
    note(f"сбой: {e!r}; {texts()}")
    picture("failure")
report(ok)
sys.exit(0 if ok else 1)
