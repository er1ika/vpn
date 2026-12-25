#!/usr/bin/env python3
"""Сквозная проверка движка на Linux: настоящий TUN, настоящий TCP-стек ядра, симулятор DPI.

Нужны root, iproute2, curl, openssl и Java 22+:
    sudo python3 tools/linux-test/run.py --java /путь/к/bin/java --classes каталог_с_классами

Схема: приложение (lv-app) → TUN → движок (lv-phone) → DPI (lv-dpi) → серверы (lv-srv).
"""
import argparse
import ctypes
import hashlib
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import mtproto

HERE = Path(__file__).parent
DIRECT = "198.51.100.1"  # сервер прямо в lv-phone: без медленного симулятора DPI
CLONE_NEWNET = 0x40000000
failures = []
processes = []


def sh(command, check=True):
    return subprocess.run(command, shell=True, check=check, capture_output=True, text=True).stdout


def spawn(ns, *command):
    p = subprocess.Popen(["ip", "netns", "exec", ns, *command], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    processes.append(p)
    line = p.stdout.readline().strip()
    if line != "READY":
        raise RuntimeError(f"{command[:3]}: {line}")
    return p


def enter_namespace(path):
    """Переносит текущий поток в другое сетевое пространство."""
    with open(path) as ns:
        # os.setns появился только в Python 3.12
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), CLONE_NEWNET):
            raise OSError(ctypes.get_errno(), "setns")


def cleanup():
    for p in processes:
        p.kill()
    for ns in ("lv-app", "lv-phone", "lv-dpi", "lv-srv"):
        sh(f"ip netns del {ns}", check=False)
    shutil.rmtree("/etc/netns/lv-app", ignore_errors=True)


def build_network():
    for ns in ("lv-app", "lv-phone", "lv-dpi", "lv-srv"):
        sh(f"ip netns add {ns} && ip -n {ns} link set lo up")
    sh("ip link add lv-a netns lv-phone type veth peer name lv-b netns lv-dpi")
    sh("ip link add lv-d netns lv-srv type veth peer name lv-c netns lv-dpi")
    for ns, dev, mac in (("lv-phone", "lv-a", "0a"), ("lv-dpi", "lv-b", "0b"),
                         ("lv-dpi", "lv-c", "0c"), ("lv-srv", "lv-d", "0d")):
        sh(f"ip -n {ns} link set {dev} address 02:00:00:00:00:{mac} "
           "gso_max_size 1500 gso_max_segs 1 up")
    sh("ip -n lv-phone addr add 10.9.0.2/24 dev lv-a")
    sh(f"ip -n lv-phone addr add {DIRECT}/32 dev lo")
    sh("ip -n lv-phone neigh add 10.9.0.1 lladdr 02:00:00:00:00:0b dev lv-a")
    sh("ip -n lv-phone route add 203.0.113.0/24 via 10.9.0.1")
    sh("ip -n lv-phone route add 149.154.160.0/20 via 10.9.0.1")
    sh("ip -n lv-phone route add 91.105.192.0/23 via 10.9.0.1")
    sh("ip -n lv-srv addr add 10.9.1.2/24 dev lv-d")
    sh("ip -n lv-srv neigh add 10.9.1.1 lladdr 02:00:00:00:00:0c dev lv-d")
    sh("ip -n lv-srv route add 10.9.0.0/24 via 10.9.1.1")
    for last in (10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 53):
        sh(f"ip -n lv-srv addr add 203.0.113.{last}/32 dev lo")
    for ip in (*mtproto.DATACENTERS, "149.154.167.220", "149.154.167.99", "149.154.174.100",
               "149.154.170.100"):
        sh(f"ip -n lv-srv addr add {ip}/32 dev lo")
    os.makedirs("/etc/netns/lv-app", exist_ok=True)
    Path("/etc/netns/lv-app/resolv.conf").write_text("nameserver 10.111.222.2\n")


def make_certificates(d, java):
    hosts = ("plain", "basic", "record", "strong", "dead", "smart", "freeze", "again")
    source = (HERE.parents[1] / "app/src/main/java/io/github/er1ika/localvpn/engine/TelegramBridge.java"
              ).read_text().split("SPARE_DOMAINS = {")[1].split("}")[0]
    spare = ["".join(chr((ord(c) - 97 - len(name)) % 26 + 97) for c in name) + ".co.uk"
             for name in re.findall('"(\\w+)"', source)]
    names = ",".join(f"DNS:{h}.test" for h in hosts) + "".join(f",DNS:*.{d}" for d in spare)
    names += ",DNS:t.me,DNS:*.web.telegram.org,DNS:www.youtube.com,DNS:i.ytimg.com,DNS:*.googlevideo.com,DNS:www.instagram.com,DNS:*.cdninstagram.com,IP:203.0.113.53"
    sh(f"cd {d} && openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=lv-test "
       f"-addext 'subjectAltName={names}' -keyout server.key -out server.pem")
    keytool = Path(java).parent / "keytool"
    sh(f"{keytool} -importcert -noprompt -alias t -file {d}/server.pem -keystore {d}/trust.p12 "
       "-storepass password -storetype PKCS12")


class Engine:
    def __init__(self, args, certs, mode, block_quic=True, loss=0, telegram_spare=False):
        self.p = spawn(
            "lv-phone", args.java, "--enable-native-access=ALL-UNNAMED",
            "--add-opens=java.base/sun.nio.ch=ALL-UNNAMED", "--add-opens=java.base/java.io=ALL-UNNAMED",
            "-Xmx256m", f"-Djavax.net.ssl.trustStore={certs}/trust.p12",
            "-Djavax.net.ssl.trustStorePassword=password", f"-Dloss={loss}",
            f"-DtelegramSpare={str(telegram_spare).lower()}",
            "-cp", args.classes, "EngineHarness", "lv0", mode, str(block_quic).lower(),
            "https://203.0.113.53/dns-query")
        sh("ip -n lv-phone link set lv0 netns lv-app")
        sh("ip -n lv-app link set lv0 mtu 9000 up")
        sh("ip -n lv-app addr add 10.111.222.1/30 dev lv0")
        sh("ip -n lv-app route add default dev lv0")
        sh("ip -n lv-app addr add fd6c:7670:6e::1/126 dev lv0 nodad", check=False)
        sh("ip -n lv-app route add 2000::/3 dev lv0", check=False)

    def stats(self):
        self.command("s")
        line = self.p.stdout.readline()
        return dict(re.findall(r"(\w+)=(\w+)", line))

    def command(self, c):
        self.p.stdin.write(c)
        self.p.stdin.flush()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.p.kill()
        self.p.wait()


def check(name, action):
    started = time.time()
    try:
        detail = action()
        print(f"  ok    {name} ({time.time() - started:.1f} с{', ' + detail if detail else ''})")
    except Exception as e:  # отчёт обо всех проверках важнее остановки на первой
        failures.append(name)
        print(f"  СБОЙ  {name}: {type(e).__name__}: {e}")
    sys.stdout.flush()


def expect(actual, wanted):
    if actual != wanted:
        raise AssertionError(f"получено {actual!r}, ожидалось {wanted!r}")


def curl(host, certs, timeout=25):
    p = subprocess.run(["ip", "netns", "exec", "lv-app", "curl", "-sS", "-m", str(timeout),
                        "--cacert", f"{certs}/server.pem", f"https://{host}/"],
                       capture_output=True, text=True)
    return p.stdout or f"curl {p.returncode}"


def curl_large(host, certs, *options):
    """Загружает 300 КБ и возвращает размер полученного."""
    p = subprocess.run(["ip", "netns", "exec", "lv-app", "curl", "-s", "-m", "30", *options,
                        "-o", "/dev/null", "-w", "%{size_download}\n",
                        "--cacert", f"{certs}/server.pem", f"https://{host}/bytes/300000"],
                       capture_output=True, text=True)
    return int(p.stdout.splitlines()[-1])


def freeze(certs):
    size = curl_large("freeze.test", certs)
    if size > 20000:
        raise AssertionError(f"заморозка не сработала: {size}")
    # После обрыва браузер подключается заново — и попадает на следующий способ.
    expect(curl_large("freeze.test", certs), 300000)


def closed_video(certs):
    """Видеосервер закрыт целиком: плеер должен быстро узнать об этом и перейти к другому."""
    closed, spare = "rr1---sn-closed.googlevideo.com", "rr2---sn-open.googlevideo.com"
    expect(curl("www.youtube.com", certs), "hello www.youtube.com")
    expect(curl(spare, certs), "hello " + spare)
    stop = threading.Event()

    def others():
        while not stop.wait(0.3):
            curl("plain.test", certs)

    background = threading.Thread(target=others)
    background.start()
    try:
        started = time.time()
        first = curl(closed, certs)
        if first not in ("curl 35", "curl 56"):
            raise AssertionError(f"ожидался обрыв, получено {first!r}")
        took = time.time() - started
        if took > 6:
            raise AssertionError(f"слишком долго: {took:.1f} с")
    finally:
        stop.set()
        background.join()
    expect(curl(closed, certs, 1), "curl 7")  # теперь отказ сразу
    expect(curl(spare, certs, 1), "hello " + spare)  # а способ для остальных не испорчен
    return f"отказ через {took:.1f} с, потом сразу"


def probe(args, certs):
    """То же, что кнопка проверки в приложении."""
    p = spawn("lv-phone", args.java, "--enable-native-access=ALL-UNNAMED",
              "--add-opens=java.base/sun.nio.ch=ALL-UNNAMED", "--add-opens=java.base/java.io=ALL-UNNAMED",
              f"-Djavax.net.ssl.trustStore={certs}/trust.p12",
              "-Djavax.net.ssl.trustStorePassword=password", "-cp", args.classes, "EngineHarness",
              "probe", "record.test,freeze.test,smart.test,missing.test",
              "https://203.0.113.53/dns-query")
    results = {}
    while (line := p.stdout.readline().strip()) != "END":
        host, method, result = line.split()
        results[host, method] = result
    for host, method, wanted in (
            ("record", "SPLIT", "NO_ANSWER"), ("record", "TLS_RECORD", "OK"),
            ("record", "URGENT", "OK"), ("freeze", "SPLIT", "FROZEN"), ("freeze", "TLS_RECORD", "OK"),
            ("smart", "MULTI_DISORDER", "NO_ANSWER"), ("smart", "FAKE", "OK"),
            ("smart", "FAKE_FAR", "OK"), ("missing", "SPLIT", "NO_DNS")):
        if results[f"{host}.test", method] != wanted:
            raise AssertionError(f"{host} {method}: {results[f'{host}.test', method]}, а не {wanted}")


def dns(name, kind):
    query = struct.pack(">HHHHHH", 0x1234, 0x100, 1, 0, 0, 0)
    query += b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
    query += struct.pack(">HH", kind, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.connect(("8.8.8.8", 53))  # чужой адрес: движок обязан перехватить
        s.send(query)
        r = s.recv(4096)
    expect(r[:2], b"\x12\x34")
    return r[3] & 15, struct.unpack(">H", r[6:8])[0], r


def connect(port, timeout=10):
    return socket.create_connection((DIRECT, port), timeout)


def read_all(s):
    out = bytearray()
    while data := s.recv(1 << 18):
        out += data
    return bytes(out)


def http_get(path, pause=0):
    with connect(8080, 60) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        time.sleep(pause)
        return read_all(s).split(b"\r\n\r\n", 1)[1]


PATTERN = bytes(range(256)) * 1024


def download(megabytes, pause=0):
    size = megabytes << 20
    started = time.time()
    body = http_get(f"/bytes/{size}", pause)
    expect(len(body), size)
    expect(body == PATTERN * (size // len(PATTERN)), True)
    return f"{megabytes * 8 / (time.time() - started):.0f} Мбит/с"


def upload(megabytes):
    data = os.urandom(1 << 20) * megabytes
    started = time.time()
    with connect(8080, 60) as s:
        s.sendall(f"POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {len(data)}"
                  "\r\n\r\n".encode())
        s.sendall(data)
        body = read_all(s).split(b"\r\n\r\n", 1)[1]
    expect(body.decode(), hashlib.sha256(data).hexdigest())
    return f"{megabytes * 8 / (time.time() - started):.0f} Мбит/с"


def dns_checks():
    code, answers, reply = dns("PLAIN.test", 1)
    expect((code, answers), (0, 1))
    expect(socket.inet_ntoa(reply[-4:]), "203.0.113.10")
    time.sleep(1.2)
    _, _, cached = dns("plain.TEST", 1)
    ttl = struct.unpack(">I", cached[-10:-6])[0]
    if not 290 <= ttl <= 299:
        raise AssertionError(f"TTL из кэша не уменьшился: {ttl}")
    expect(dns("plain.test", 28)[:2], (0, 0))  # AAAA
    expect(dns("plain.test", 65)[:2], (0, 0))  # HTTPS
    expect(dns("missing.test", 1)[:2], (3, 0))


def refused():
    started = time.time()
    try:
        connect(9).close()
    except ConnectionRefusedError:
        if time.time() - started > 1:
            raise AssertionError("отказ пришёл слишком поздно")
        return
    raise AssertionError("соединение не должно было открыться")


def banner():
    with connect(2001) as s:
        expect(s.recv(100), b"220 ready\r\n")
        s.sendall(b"hi")
        expect(read_all(s), b"echo hi")


def half_close():
    with connect(2002) as s:
        s.sendall(b"x" * 300_000)
        s.shutdown(socket.SHUT_WR)
        expect(read_all(s), b"300000")


def server_reset():
    with connect(2003) as s:
        s.sendall(b"x")
        try:
            data = s.recv(10)
        except ConnectionResetError:
            return
        raise AssertionError(f"ожидался обрыв, получено {data!r}")


def partial_hello():
    """Начало, похожее на TLS, но без продолжения, не должно зависнуть в движке."""
    with connect(2001) as s:
        s.recv(100)
        s.sendall(b"\x16\x03\x01\x02\x00\x01")
        expect(read_all(s), b"echo \x16\x03\x01\x02\x00\x01")


def keepalive():
    with connect(2004) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 1)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 1)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 2)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        s.settimeout(6)
        try:
            s.recv(1)
        except TimeoutError:
            return
        raise AssertionError("простаивающее соединение оборвалось")


def udp_echo():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        for size in (0, 1, 1200, 1472):
            data = os.urandom(size)
            s.sendto(data, (DIRECT, 3001))
            expect(s.recvfrom(2000), (data, (DIRECT, 3001)))


def quic(blocked):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect((DIRECT, 443))
        s.send(b"quic")
        try:
            result = s.recv(100)
        except ConnectionRefusedError:
            result = None
        expect(result, None if blocked else b"quic")


def parallel(count):
    errors = []

    def one():
        try:
            expect(len(http_get("/bytes/200000")), 200000)
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=one) for _ in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        raise AssertionError(f"{len(errors)} из {count}: {errors[0]!r}")


def network_change(engine):
    with connect(2004) as s:
        engine.command("r")
        try:
            s.recv(1)
        except ConnectionResetError:
            banner()
            return
    raise AssertionError("старое соединение осталось открытым")


def telegram(ip, wanted, *requests, within=20):
    """Приложение Telegram подключается к датацентру, ничего не зная о VPN."""
    started = time.time()
    with mtproto.Client(ip) as c:
        expect(c.ask(*(requests or ((0, 0), (256, 1000)))), wanted)
        expect(c.ask((0, 40)), wanted)
    if time.time() - started > within:
        raise AssertionError(f"слишком долго: {time.time() - started:.1f} с")


def telegram_closed(ip):
    try:
        with mtproto.Client(ip, 6) as c:
            name = c.ask((0, 0))
    except TimeoutError:  # соединение ждёт, а не обрывается: иначе приложение открывало бы новые
        return
    raise AssertionError(f"неожиданно открылось: {name}")


def telegram_dies(dpi):
    """Соединение молча умерло. Приложение должно узнать об этом быстро и подключиться заново."""
    with mtproto.Client("149.154.167.51") as c:
        c.ask((0, 0))
        dpi.send_signal(signal.SIGUSR1)
        time.sleep(0.5)
        started = time.time()
        try:
            c.ask((0, 0))
        except (EOFError, ConnectionError):
            pass
        else:
            raise AssertionError("соединение не умерло")
        noticed = time.time() - started
    started = time.time()
    telegram("149.154.167.51", "kws2.web.telegram.org", within=12)
    return f"замечено за {noticed:.1f} с, новое открылось за {time.time() - started:.1f} с"


def telegram_frozen():
    """Веб-вход обрывается после 16 КБ: нужно не только ответить, но и найти путь без обрывов."""
    telegram("149.154.167.51", "kws2.web.telegram.org")  # маленькие сообщения идут сразу
    time.sleep(6)
    telegram("149.154.167.51", "kws2.web.telegram.org", *[(1 << 20, 0)] * 2, within=3)


def telegram_start(limit):
    """Telegram только что запущен: открывает всё сразу и, как настоящий, ждёт ответа 12 секунд."""
    begun = time.time()
    done, tries = [], []

    def one(ip, wanted):
        for _ in range(5):
            tries.append(ip)
            try:
                with mtproto.Client(ip, 12) as c:
                    expect(c.ask((0, 0)), wanted)
                done.append(time.time() - begun)
                return
            except (OSError, EOFError):
                time.sleep(1)

    threads = [threading.Thread(target=one, args=(ip, name + ".web.telegram.org"))
               for ip, name in (("149.154.167.51", "kws2"), ("149.154.165.120", "kws4-1"),
                                ("149.154.167.91", "kws4")) * 4]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if len(done) < len(threads) or max(done) > limit:
        raise AssertionError(f"ответили {len(done)} из {len(threads)}: {[round(t, 1) for t in done]}")
    return f"первый ответ {min(done):.1f} с, все {max(done):.1f} с, попыток {len(tries)}"


def telegram_lossy():
    """Живой вход теряет каждое третье соединение, а Telegram открывает их пачками."""
    slowest = 0
    for i in range(12):
        started = time.time()
        telegram(("149.154.167.51", "149.154.167.91", "149.154.165.120")[i % 3],
                 ("kws2", "kws4", "kws4-1")[i % 3] + ".web.telegram.org", within=6)
        slowest = max(slowest, time.time() - started)
    errors = []

    def one():
        try:
            telegram("149.154.167.51", "kws2.web.telegram.org", within=15)
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=one) for _ in range(12)]
    started = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        raise AssertionError(f"{len(errors)} из {len(threads)}: {errors[0]!r}")
    return f"самое долгое {slowest:.1f} с, 12 сразу — {time.time() - started:.1f} с"


def new_connections(seconds):
    """Считает соединения, которые телефон открывает в сеть, по адресам. Возвращает функцию."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    seen = {}

    def count():
        with s:
            s.settimeout(1)
            while time.time() < deadline:
                try:
                    ip = s.recvfrom(65536)[0][14:]
                except TimeoutError:
                    continue
                if ip[9] == 6 and ip[33] & 0x12 == 2 and ip[12] == 10:
                    seen[bytes(ip[12:24])] = socket.inet_ntoa(ip[16:20])

    s.bind(("lv-a", 0))
    deadline = time.time() + seconds
    thread = threading.Thread(target=count)
    thread.start()

    def result():
        thread.join()
        return list(seen.values())
    return result


def storm(certs):
    """Все пути закрыты, а Telegram переподключается без остановки. Остальное обязано работать."""
    seconds = 30
    stop = time.time() + seconds

    def app(ip):
        while time.time() < stop:
            try:
                with mtproto.Client(ip, 12) as c:
                    c.ask((0, 0))
            except OSError:
                time.sleep(0.1)

    here = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    enter_namespace("/run/netns/lv-phone")
    connections = new_connections(seconds)
    enter_namespace(f"/proc/self/fd/{here}")
    os.close(here)
    threads = [threading.Thread(target=app, args=(ip,)) for ip in mtproto.DATACENTERS
               for _ in range(5)]
    for t in threads:
        t.start()
    for host in ("plain", "record", "smart"):
        expect(curl(f"{host}.test", certs, 10), f"hello {host}.test")
    for t in threads:
        t.join()
    addresses = connections()
    dns_connections = addresses.count("203.0.113.53")
    # Подключаемся с перехлёстом, поэтому на одну попытку приходится до пяти маленьких пакетов.
    if len(addresses) > 250 or dns_connections > 10:
        raise AssertionError(f"соединений: {len(addresses)}, из них с DNS: {dns_connections}")
    return f"соединений: {len(addresses)}, из них с DNS: {dns_connections}"


def telegram_secret():
    """Адрес с секретом: заголовок не прочитать, а адрес закрыт. Нужен мгновенный отказ."""
    fake_tls = (b"\x16\x03\x01\x00\x3b\x01\x00\x00\x37\x03\x03" + b"\0" * 32
                + b"\x00\x00\x02\x13\x01\x01\x00\x00\x0c\x00\x00\x00\x08\x00\x06\x00\x00\x03a.b")
    for payload in (os.urandom(105), fake_tls):
        started = time.time()
        with socket.create_connection(("149.154.175.52", 443), 12) as s:
            s.sendall(payload)
            try:
                expect(s.recv(1), b"")
            except ConnectionResetError:
                pass
        if time.time() - started > 0.5:
            raise AssertionError(f"отказ через {time.time() - started:.1f} с")


def ipv6_refused():
    """Остальным приложениям IPv6 сразу отказывает, и они переходят на IPv4."""
    started = time.time()
    try:
        socket.create_connection(("2606:4700::6810:1", 443), 5).close()
    except ConnectionRefusedError:
        pass
    else:
        raise AssertionError("отказа TCP нет")
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect(("2606:4700::6810:1", 443))
        s.send(b"quic")
        try:
            s.recv(100)
        except ConnectionRefusedError:
            if time.time() - started < 0.5:
                return
    raise AssertionError("отказа UDP нет")


def telegram_checks(certs):
    check("датацентр закрыт: идём через веб-вход",
          lambda: telegram("149.154.167.51", "kws2.web.telegram.org"))
    check("датацентр для файлов", lambda: telegram("149.154.165.111", "kws4-1.web.telegram.org"))
    check("веб-вход режут по имени: способ подобран",
          lambda: telegram("149.154.175.50", "kws1.web.telegram.org"))
    check("повторно", lambda: telegram("149.154.175.50", "kws1.web.telegram.org", within=1))
    check("по IPv6", lambda: telegram("2001:67c:4e8:f002::a", "kws2.web.telegram.org", within=2))
    check("по IPv6, для файлов", lambda: telegram("2001:67c:4e8:f004::b", "kws4-1.web.telegram.org"))
    check("загрузка 8 МБ по IPv6", lambda: telegram(
        "2001:67c:4e8:f002::a", "kws2.web.telegram.org", *[(1 << 20, 0)] * 8))
    check("остальные по IPv6 получают отказ", ipv6_refused)
    check("адрес с секретом закрыт", telegram_secret)
    check("веб-вход закрыт: идём напрямую", lambda: telegram("149.154.171.5", "direct"))
    check("повторно", lambda: telegram("149.154.171.5", "direct", within=1))
    check("веб-вход молчит: идём напрямую", lambda: telegram("149.154.175.100", "direct"))
    check("датацентр без веб-входа закрыт", lambda: telegram_closed("91.105.192.100"))
    check("сайт на адресе Telegram", lambda: expect(curl("t.me", certs), "hello t.me"))
    check("загрузка 8 МБ", lambda: telegram(
        "149.154.167.51", "kws2.web.telegram.org", *[(1 << 20, 0)] * 8))
    check("отправка 8 МБ", lambda: telegram(
        "149.154.167.51", "kws2.web.telegram.org", *[(0, 512 << 10)] * 16))


def no_leaks(engine):
    time.sleep(1)
    expect(engine.stats()["connections"], "0")


def idle_cpu(engine):
    # Popen запускает `ip netns exec`, который заменяет себя на java: PID тот же.
    def ticks():
        fields = Path(f"/proc/{engine.p.pid}/stat").read_text().rsplit(") ", 1)[1].split()
        return int(fields[11]) + int(fields[12])

    before = ticks()
    time.sleep(5)
    percent = (ticks() - before) / os.sysconf("SC_CLK_TCK") / 5 * 100
    if percent > 2:
        raise AssertionError(f"{percent:.1f}% процессора в покое")
    return f"{percent:.1f}% процессора"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--java", required=True)
    parser.add_argument("--classes", required=True)
    args = parser.parse_args()
    args.java, args.classes = os.path.realpath(args.java), os.path.realpath(args.classes)
    certs = tempfile.mkdtemp()
    os.chmod(certs, 0o755)
    cleanup()
    try:
        build_network()
        make_certificates(certs, args.java)
        spawn("lv-srv", sys.executable, str(HERE / "servers.py"), certs, "remote")
        spawn("lv-phone", sys.executable, str(HERE / "servers.py"), certs, "direct")
        dpi = spawn("lv-dpi", sys.executable, str(HERE / "dpi.py"), "lv-b", "lv-c")
        enter_namespace("/run/netns/lv-app")
        run_checks(args, certs, dpi)
        dpi.kill()
        dpi = spawn("lv-dpi", sys.executable, str(HERE / "dpi.py"), "lv-b", "lv-c", "frozen")
        print("Веб-вход Telegram обрывается после 16 КБ")
        with Engine(args, certs, "AUTO"):
            check("найден путь без обрывов", telegram_frozen)
        dpi.kill()
        dpi = spawn("lv-dpi", sys.executable, str(HERE / "dpi.py"), "lv-b", "lv-c", "lossy")
        print("Открыт один вход Telegram, и тот теряет соединения")
        with Engine(args, certs, "AUTO", telegram_spare=True) as engine:
            check("датацентры 2 и 4", telegram_lossy)
            for ip, number in (("149.154.175.50", 1), ("149.154.175.100", 3), ("149.154.171.5", 5),
                               ("91.105.192.100", 203)):
                check(f"датацентр {number}: через запасной путь",
                      lambda: telegram(ip, f"spare {number}", within=8))
            check("сайт Telegram", lambda: expect(curl("t.me", certs), "hello t.me"))
            check("все соединения закрыты", lambda: no_leaks(engine))
        dpi.kill()
        dpi = spawn("lv-dpi", sys.executable, str(HERE / "dpi.py"), "lv-b", "lv-c", "strict")
        print("Вход Telegram пропускает только три соединения в секунду")
        for i in range(3):
            with Engine(args, certs, "AUTO"):
                check("запуск Telegram", lambda: telegram_start(12))
        dpi.kill()
        spawn("lv-dpi", sys.executable, str(HERE / "dpi.py"), "lv-b", "lv-c", "closed")
        print("Telegram закрыт полностью")
        with Engine(args, certs, "AUTO", telegram_spare=True) as engine:
            check("остальные сайты работают, сеть не забита", lambda: storm(certs))
            check("все соединения закрыты", lambda: no_leaks(engine))
    finally:
        cleanup()
        shutil.rmtree(certs, ignore_errors=True)
    print(f"\nСбоев: {len(failures)}" if failures else "\nВсё работает")
    sys.exit(bool(failures))


def run_checks(args, certs, dpi):
    def site(host, works=True, timeout=25):
        name = f"{host}.test {'открывается' if works else 'заблокирован'}"

        def action():
            result = curl(f"{host}.test", certs, timeout)
            if works:
                expect(result, f"hello {host}.test")
            elif result not in ("curl 28", "curl 35"):  # тайм-аут или обрыв рукопожатия
                raise AssertionError(f"ожидалась блокировка, получено {result!r}")

        check(name, action)

    print("Без маскировки (проверяем, что симулятор действительно блокирует)")
    with Engine(args, certs, "NONE", block_quic=False):
        site("plain")
        for host in ("basic", "record", "strong"):
            site(host, works=False, timeout=4)
        check("QUIC разрешён", lambda: quic(blocked=False))

    print("Отдельные способы")
    with Engine(args, certs, "SPLIT"):
        site("basic")
        site("record", works=False, timeout=4)
    with Engine(args, certs, "TLS_RECORD"):
        site("record")
        site("strong", works=False, timeout=4)
    with Engine(args, certs, "DISORDER"):
        site("strong")
        site("smart", works=False, timeout=4)
    with Engine(args, certs, "MULTI_DISORDER"):
        site("strong")
    with Engine(args, certs, "FAKE"):
        site("plain")
        site("smart")
        check("загрузка после подделки",
              lambda: expect(curl_large("smart.test", certs), 300000))
    with Engine(args, certs, "URGENT"):
        site("record")
    with Engine(args, certs, "URGENT_RECORD"):
        site("plain")
        site("strong")
    with Engine(args, certs, "LATE_URGENT"):
        site("plain")
        site("strong")
        check("загрузка после опоздания",
              lambda: expect(curl_large("strong.test", certs), 300000))
    with Engine(args, certs, "URGENT_PIECES"):
        site("plain")
        site("basic")
    with Engine(args, certs, "MIXED_DISORDER"):
        site("plain")
        site("strong")
    check("проверка сайтов кнопкой", lambda: probe(args, certs))

    print("Автоматический режим")
    with Engine(args, certs, "AUTO") as engine:
        check("DNS: шифрование, кэш, фильтр IPv6 и ECH", dns_checks)
        for host in ("plain", "basic", "record", "strong", "smart"):
            site(host)
        for host in ("record", "strong", "smart"):
            check(f"{host}.test повторно: способ запомнен",
                  lambda h=host: expect(curl(f"{h}.test", certs, 3), f"hello {h}.test"))
        site("dead", works=False, timeout=4)
        for host in ("www.instagram.com", "scontent-arn2-1.cdninstagram.com"):
            check(f"{host}: заблокированный адрес заменён",
                  lambda h=host: expect(curl(h, certs), f"hello {h}"))
        check("i.ytimg.com: мёртвые адреса убраны из ответа", lambda: expect(
            [socket.inet_ntoa(a) for a in re.findall(rb"\0\x04(....)", dns("i.ytimg.com", 1)[2],
                                                     re.S)], ["203.0.113.10"]))
        check("i.ytimg.com открывается сразу",
              lambda: expect(curl("i.ytimg.com", certs, 1), "hello i.ytimg.com"))
        check("сервер просит повторить ClientHello: имя скрыто и во второй раз",
              lambda: expect(curl("again.test", certs), "hello again.test"))
        check("видеосервер закрыт", lambda: closed_video(certs))
        telegram_checks(certs)
        check("соединение с Telegram умерло молча", lambda: telegram_dies(dpi))
        check("заморозка после 16 КБ распознана", lambda: freeze(certs))
        check("закрытый порт сразу даёт отказ", refused)
        check("сервер говорит первым", banner)
        check("незавершённый ClientHello", partial_hello)
        check("половинное закрытие", half_close)
        check("обрыв сервером", server_reset)
        check("keepalive", keepalive)
        check("UDP", udp_echo)
        check("QUIC отклоняется сразу", lambda: quic(blocked=True))
        check("скачивание 200 МБ", lambda: download(200))
        check("отправка 100 МБ", lambda: upload(100))
        check("медленное приложение", lambda: download(20, pause=4))
        check("200 соединений одновременно", lambda: parallel(200))
        check("смена сети", lambda: network_change(engine))
        check("после смены сети способ не подбирается заново",
              lambda: expect(curl("smart.test", certs, 1), "hello smart.test"))
        check("все соединения закрыты", lambda: no_leaks(engine))
        check("покой", lambda: idle_cpu(engine))

    print("Способ выбран вручную и не подходит")
    with Engine(args, certs, "NONE") as engine:
        check("Telegram подбирает свой",
              lambda: telegram("149.154.175.50", "kws1.web.telegram.org"))

    print("Запасной путь Telegram")
    with Engine(args, certs, "AUTO", telegram_spare=True) as engine:
        check("датацентр без веб-входа", lambda: telegram("91.105.192.100", "spare 203"))
        check("веб-вход закрыт", lambda: telegram("149.154.171.5", "spare 5"))
        check("все соединения закрыты", lambda: no_leaks(engine))

    print("Потеря 2% пакетов в туннеле")
    with Engine(args, certs, "AUTO", loss=0.02) as engine:
        check("скачивание 20 МБ", lambda: download(20))
        check("отправка 20 МБ", lambda: upload(20))
        check("50 соединений одновременно", lambda: parallel(50))
        check("все соединения закрыты", lambda: no_leaks(engine))


main()
