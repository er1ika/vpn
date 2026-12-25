#!/usr/bin/env python3
"""Включает приложение в подключённом эмуляторе и проверяет, что трафик действительно идёт через него.

    python3 tools/android-test/run.py app-release.apk check.jar каталог_для_снимков

check.jar — HttpsCheck.java и TelegramCheck.java, собранные d8 (см. .github/workflows/build.yml).
"""
import re
import subprocess
import sys
import time
from pathlib import Path

PACKAGE = "io.github.er1ika.localvpn"
shots = Path(sys.argv[3])
last = {}  # последние ответы — для сообщения об ошибке


def adb(*command, check=True, binary=False):
    p = subprocess.run(["adb", *command], capture_output=True, timeout=120)
    if check and p.returncode:
        raise RuntimeError(f"adb {command}: {(p.stdout + p.stderr).decode(errors='replace')}")
    return p.stdout if binary else p.stdout.decode(errors="replace").strip()


def shell(command, check=True):
    return adb("shell", command, check=check)


def wait_for(name, condition, seconds=30):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            print("ok   ", name, flush=True)
            return
        time.sleep(1)
    raise AssertionError(name)


def screenshot(name):
    (shots / f"{name}.png").write_bytes(adb("exec-out", "screencap", "-p", binary=True))


def screen():
    shell("rm -f /sdcard/ui.xml")
    last["dump"] = shell("uiautomator dump /sdcard/ui.xml 2>&1", check=False)
    return shell("cat /sdcard/ui.xml", check=False)


def tap(text, up=False):
    pattern = (r'(?:text|content-desc)="(?i:%s)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'
               % re.escape(text))
    for attempt in range(10):  # экран может ещё прокручиваться
        match = re.search(pattern, screen())
        if match:
            break
        if attempt >= 2:  # на маленьком экране строка может быть ниже края или, в списке, выше
            shell("input swipe 200 400 200 600" if up else "input swipe 200 600 200 400")
        time.sleep(1)
    else:
        raise AssertionError(f"на экране нет «{text}»")
    x1, y1, x2, y2 = map(int, match.groups())
    shell(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")


def tunnel_up():
    return "10.111.222.1" in shell("ip addr", check=False)  # после смены настроек это уже tun1


def dns_works():
    # ping сам пингом не пройдёт (ICMP движок не передаёт), но имя узнаёт через наш DNS.
    out = shell("ping -c 1 -W 1 example.com 2>&1", check=False)
    return re.search(r"PING example\.com \(\d+\.\d+\.\d+\.\d+\)", out) is not None


def http_works():
    # nc завершается, когда кончается ввод, поэтому держим его открытым до ответа.
    request = (r"(printf 'GET / HTTP/1.0\r\nHost: example.com\r\n\r\n'; sleep 3)"
               " | nc -w 5 example.com 80 2>&1")
    last["http"] = shell(request, check=False)[:300]
    return "200 OK" in last["http"]


def check_https():
    urls = ["https://example.com/", "https://www.google.com/", "https://github.com/"]
    last["https"] = shell("CLASSPATH=/data/local/tmp/check.jar app_process / HttpsCheck "
                          + " ".join(urls) + " 2>&1", check=False)[-1500:]
    print(last["https"])
    if last["https"].count(" OK 200") != len(urls):
        raise AssertionError("HTTPS через туннель")


DATACENTERS = ("149.154.175.50", "149.154.167.51", "149.154.175.100", "149.154.167.91", "149.154.171.5")
ENTRANCES = ("149.154.174.100", "149.154.174.200", "149.154.175.209", "149.154.167.220",
             "149.154.167.99", "149.154.170.100", "149.154.170.200", "149.154.170.96")


def telegram_answers():
    """Сколько датацентров ответило приложению, которое подключается к ним напрямую."""
    last["telegram"] = shell("CLASSPATH=/data/local/tmp/check.jar app_process /"
                             " io.github.er1ika.localvpn.engine.TelegramCheck "
                             + " ".join(DATACENTERS) + " 2>&1", check=False)[-1500:]
    print(last["telegram"])
    return last["telegram"].count(" OK")


def block(addresses):
    """Закрывает адреса, как это делают провайдеры. Туннель не трогает."""
    for ip in addresses:
        shell(f"iptables -w -I OUTPUT ! -o tun+ -d {ip} -j DROP")


def watched_connections():
    """Соединения с веб-входом Telegram, у которых ядро ведёт таймер keepalive."""
    lines = shell("cat /proc/net/tcp /proc/net/tcp6").splitlines()
    return [f for f in map(str.split, lines)
            if len(f) > 5 and f[2].endswith("9A95:01BB") and f[5].startswith("02")]


def check_spare():
    """Веб-вход закрылся на ходу: запасной путь включается сам. Остальное обязано работать."""
    # Поддельный пакет в этой сети доходит до сервера и ломает HTTPS сам по себе.
    tap("Маскировка имён сайтов")
    wait_for("список способов", lambda: "Срочный байт" in screen())  # открыт на выбранном
    tap("Автоматически", up=True)
    time.sleep(2)
    check_https()
    block(ENTRANCES)
    check_https()
    answers = telegram_answers()
    print(f"::notice title=Запасной путь Telegram::{last['telegram']}".replace("\n", "%0A"))
    if not answers:  # серверы чужие, поэтому не требуем ответа от всех датацентров
        raise AssertionError("запасной путь Telegram")
    check_https()


def https_broken():
    # Предыдущая неудачная проверка могла ещё не закончиться.
    shell("pkill -f HttpsCheck", check=False)
    try:
        out = shell("CLASSPATH=/data/local/tmp/check.jar app_process / HttpsCheck https://example.com/"
                    " 2>&1", check=False)
    except subprocess.TimeoutExpired:
        return True  # старые версии Android долго повторяют попытки сами
    return " FAIL " in out


def https_with_loss(ttl):
    """HTTPS в сети, где пакеты с таким TTL теряются по дороге. Сама сеть эмулятора TTL не смотрит."""
    rule = f"OUTPUT -p tcp --dport 443 -m ttl --ttl-eq {ttl} -j DROP"
    shell(f"iptables -w -I {rule}")
    try:
        works = not https_broken()
        packets = shell("iptables -w -nvL OUTPUT | grep -i ttl")
        if packets.split()[0] == "0":
            raise AssertionError(f"пакетов с TTL {ttl} не было")
        return works
    finally:
        shell(f"iptables -w -D {rule}")


def check_fake():
    """Проверяет на ядре Android, что повторная передача заменяет подделку настоящими данными."""
    tap("Маскировка имён сайтов")
    wait_for("список способов", lambda: "Поддельный пакет" in screen())
    tap("Поддельный пакет")
    time.sleep(3)
    if not https_broken():
        raise AssertionError("подделка не отправлена")  # она должна была дойти до сервера
    works = https_with_loss(5)
    kernel = shell("uname -r")
    print(f"::notice title=Поддельный пакет::ядро {kernel}: {'работает' if works else 'не работает'}")
    # До 4.17 ядро может копировать данные sendfile(), и заменить их уже нельзя.
    # Автоматический режим на таких телефонах обходится другими способами.
    if not works and tuple(map(int, re.findall(r"\d+", kernel)[:2])) >= (4, 17):
        raise AssertionError("вместо настоящих данных ушла подделка")


def checked():
    top = screen()
    shell("input swipe 200 600 200 200")  # на маленьком экране видны не все сайты
    time.sleep(1)
    bottom = screen()
    shell("input swipe 200 200 200 600")
    time.sleep(1)
    last["check"] = " ".join(re.findall(r'text="([^"]+)"', top + bottom)) if top and bottom else ""
    return last["check"] or "Проверяем"  # снимок экрана мог не получиться


def tunnel_bytes():
    out = shell("cat /proc/net/dev", check=False)
    match = re.search(r"tun0:\s*(\d+)", out)
    return int(match.group(1)) if match else 0


def allow_background():
    """Нажимает «Разрешить» в системном окне и проверяет, что Android это запомнил."""
    match = re.search(r'text="(?i:allow)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', screen())
    if match:
        x1, y1, x2, y2 = map(int, match.groups())
        shell(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
        time.sleep(1)
    return PACKAGE in shell("dumpsys deviceidle whitelist")


def tunnel_name():
    match = re.search(r"\b(tun\d+):", shell("cat /proc/net/dev", check=False))
    return match and match.group(1)


def check_survival():
    """VPN возвращается сам, что бы с ним ни случилось. Нужен root."""
    pid = shell(f"pidof {PACKAGE}")
    shell(f"ip link delete {tunnel_name()}")
    wait_for("туннель пропал и создан заново",
             lambda: tunnel_name() and dns_works() and http_works(), 60)
    if shell(f"pidof {PACKAGE}") != pid:
        raise AssertionError("вместо туннеля перезапустилось всё приложение")
    name = tunnel_name()
    start = f"am start-foreground-service -a android.net.VpnService -n {PACKAGE}/.LocalVpnService"
    shell(start)  # так VPN запускает сама система в режиме «Постоянный VPN»
    time.sleep(3)
    if tunnel_name() != name:
        raise AssertionError("лишний запуск пересоздал работающий туннель")
    shell("input keyevent HOME")
    time.sleep(2)
    shell(f"kill -9 {pid}")
    wait_for("приложение убито, VPN вернулся", lambda: shell(f"pidof {PACKAGE}", check=False)
             not in ("", pid) and tunnel_name() and dns_works() and http_works(), 90)
    shell(f"am force-stop {PACKAGE}")
    wait_for("приложение остановлено", lambda: not tunnel_name())
    shell(start)
    wait_for("система вернула VPN", lambda: tunnel_name() and dns_works() and http_works(), 60)
    shell(f"am force-stop {PACKAGE}")
    wait_for("приложение остановлено", lambda: not tunnel_name())
    boots = shell("settings get global boot_count")
    shell("settings put global boot_count 1000")  # телефон выключили и включили
    shell(start)
    time.sleep(5)
    if tunnel_name():
        raise AssertionError("после выключения телефона VPN включился сам")
    shell(f"settings put global boot_count {boots}")
    shell(f"am start -W -n {PACKAGE}/.MainActivity")
    tap("Включить VPN")
    wait_for("VPN снова включён", lambda: tunnel_name() and dns_works() and http_works(), 60)


def main():
    shots.mkdir(parents=True, exist_ok=True)
    shell("settings put global hide_error_dialogs 1")  # эмулятор медленный, система может зависать
    adb("install", "-r", sys.argv[1])
    adb("push", sys.argv[2], "/data/local/tmp/check.jar")
    api = int(shell("getprop ro.build.version.sdk"))
    if api >= 33:
        shell(f"pm grant {PACKAGE} android.permission.POST_NOTIFICATIONS")
    # Заменяет системный диалог согласия на VPN.
    shell(f"appops set {PACKAGE} ACTIVATE_VPN allow")
    shell(f"am start -W -n {PACKAGE}/.MainActivity")
    wait_for("вопрос о чужих серверах", lambda: "Чужие серверы" in screen())
    tap("Разрешить")
    wait_for("главный экран", lambda: "Выключен" in screen())
    screenshot("1-off")

    tap("Включить VPN")
    wait_for("Android просит разрешить работу в фоне", allow_background)
    wait_for("туннель создан", tunnel_up)
    wait_for("экран показывает «Включён»", lambda: "Включён" in screen())
    wait_for("DNS через туннель", dns_works)
    before = tunnel_bytes()
    wait_for("HTTP через туннель", http_works)
    if tunnel_bytes() <= before:
        raise AssertionError(f"ответ пришёл мимо туннеля ({tunnel_name()})")
    check_https()
    time.sleep(2)
    screenshot("2-on")
    if api >= 29:
        shell("cmd uimode night yes")
        time.sleep(3)
        screenshot("2-on-dark")
        shell("cmd uimode night no")
        time.sleep(3)

    tap("Проверить YouTube, Telegram, Instagram, Discord")
    wait_for("сайты проверены", lambda: "Проверяем" not in checked(), 200)
    screenshot("3-check")
    for site in ("YouTube", "Telegram", "Instagram", "Discord", "ChatGPT"):
        if f"{site} Открывается" not in last["check"]:
            raise AssertionError(f"проверка сайтов: {site}")
    shell("input keyevent BACK")
    time.sleep(1)

    tap("Маскировка имён сайтов")
    wait_for("список способов", lambda: "Деление на TLS-записи" in screen())
    screenshot("4-modes")
    tap("Обратный порядок пакетов")
    time.sleep(2)
    wait_for("работает после смены настройки", http_works)
    check_https()
    adb("root")
    adb("wait-for-device")
    if not https_with_loss(1):
        raise AssertionError("потерянный пакет не отправлен повторно")

    check_fake()

    block(DATACENTERS)
    answers = telegram_answers()
    print(f"::notice title=Telegram через VPN::{last['telegram']}".replace("\n", "%0A"))
    if answers and not watched_connections():  # соединение, открытое про запас, живёт 45 секунд
        raise AssertionError("ядро не следит за соединениями с Telegram")
    if answers != len(DATACENTERS):
        raise AssertionError("Telegram через VPN при закрытых датацентрах")
    check_spare()
    check_survival()

    tap("Приложения без VPN")
    wait_for("список приложений", lambda: "CheckedTextView" in screen())
    time.sleep(1)
    screenshot("5-apps")
    shell("input keyevent BACK")
    time.sleep(1)
    shell("input swipe 200 200 200 900")
    wait_for("возврат на главный экран", lambda: "Выключить VPN" in screen())

    tap("Выключить VPN")
    wait_for("туннель убран", lambda: not tunnel_up())
    wait_for("интернет без VPN", http_works)
    if telegram_answers():
        raise AssertionError("датацентры должны были быть закрыты")

    crashes = adb("logcat", "-d", "-b", "crash")
    if PACKAGE in crashes:
        raise AssertionError("приложение падало: " + crashes[:6000])
    lines = adb("logcat", "-d").splitlines()
    contained = [i for i, x in enumerate(lines) if "ошибка в потоке" in x or "ошибка в одном" in x]
    if contained:  # приложение не упало, но причину нужно найти
        text = "%0A".join(lines[contained[0]:contained[0] + 25]).replace("\r", "")
        print(f"::warning title=Ошибка в отдельном потоке::{text}")
    hidden = [x for x in lines if "getFileDescriptor$" in x]
    if hidden:
        print(f"::notice title=Скрытый API::{hidden[0]}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        shots.mkdir(parents=True, exist_ok=True)
        screenshot("failure")
        log = adb("logcat", "-d", check=False)
        (shots / "logcat.txt").write_text(log)
        last["texts"] = re.findall(r'(?:text|content-desc)="([^"]+)"', screen())
        last["focus"] = shell("dumpsys window | grep mCurrentFocus", check=False)
        important = [x for x in log.splitlines() if "AndroidRuntime: " in x and " E " in x][-25:]
        print("\n".join(important))
        # Аннотация видна на странице запуска без открытия журнала.
        # Как система обошлась с приложением: убила, перезапустила или отказалась.
        fate = [x for x in log.splitlines() if PACKAGE in x and re.search(
            r"ActivityManager|ActivityTaskManager|am_|Vpn|libc|DEBUG|lowmemorykiller|Zygote", x)][-40:]
        pid = shell(f"pidof {PACKAGE}", check=False)
        native = adb("logcat", "-d", "-b", "crash", check=False)[-5000:]
        message = "\n".join([f"{type(e).__name__}: {e}", *important, f"pid: {pid}, {tunnel_name()}",
                             *fate, native, str(last)])
        message = message.replace("%", "%25").replace("\r", "").replace("\n", "%0A")
        print(f"::error title=Проверка на Android::{message}")
        sys.exit(1)
