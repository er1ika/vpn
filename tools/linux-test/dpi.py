"""Маршрутизатор-«провайдер» с DPI: пересылает пакеты между двумя интерфейсами и режет соединения.

basic.test  — ищет имя сайта в каждом пакете отдельно и подделывает RST;
record.test — собирает TCP-поток по порядку и молча теряет пакеты;
strong.test — ещё и разбирает TLS-записи, но сдаётся, если начало потока пришло не по порядку;
smart.test  — собирает поток в любом порядке и верит первому имени, которое увидел;
freeze.test — как record.test, но пропускает ответ сервера и замораживает его после 16 КБ;
again.test  — то же, что record.test, но сервер просит повторить ClientHello;
googlevideo — видеосервер YouTube: любое соединение TLS теряется;
dead.test   — недоступен всегда;
203.0.113.17 — чужие домены Telegram: любое соединение TLS теряется, HTTP проходит;
Telegram    — адреса датацентров закрыты, кроме двух; из входов закрыты два адреса, а на третьем
              соединения с telegram.org режутся, как у record.test.

С аргументом «frozen» вместо этого все веб-входы замораживаются после 16 КБ, если видно имя
telegram.org. С аргументом «lossy» жив единственный вход, и тот пропускает не все соединения, как это
описывают в России. По сигналу SIGUSR1 все открытые соединения с Telegram молча умирают, как после смены
адреса у оператора.

До серверов ещё несколько маршрутизаторов, поэтому пакеты с небольшим TTL видит только DPI.
"""
import select
import signal
import socket
import struct
import sys
import time

MODES = {11: "basic", 12: "record", 13: "strong", 14: "dead", 15: "smart", 16: "freeze", 17: "tls",
         18: "record", 19: "tls"}
TELEGRAM = {
    "149.154.167.51": "dead", "149.154.165.111": "dead", "149.154.175.50": "dead",
    "91.105.192.100": "dead", "149.154.167.220": "dead", "149.154.170.100": "dead",
    "149.154.174.100": "record",
    "149.154.174.200": "dead", "149.154.175.209": "dead", "149.154.170.200": "dead",
    "149.154.170.96": "dead",
}
ALL_CLOSED = sys.argv[3:] == ["closed"]  # закрыты вообще все адреса Telegram и запасные домены
if sys.argv[3:] == ["frozen"]:
    TELEGRAM = {ip: "freeze" if ip.endswith((".220", ".99", ".100")) else "dead" for ip in (
        *TELEGRAM, "149.154.167.99", "149.154.171.5", "149.154.175.100")}
    TELEGRAM["149.154.175.100"] = "dead"  # это датацентр, а не вход
LOSSY = sys.argv[3:] in (["lossy"], ["strict"])
if LOSSY:
    TELEGRAM = {ip: "dead" for ip in (*TELEGRAM, "149.154.167.99", "149.154.171.5",
                                      "149.154.175.100")}
    TELEGRAM["149.154.167.220"] = "lossy"
BURST = 3 if sys.argv[3:] == ["strict"] else 7  # столько новых соединений в секунду проходит
ALLOWED = b"www.google.com"
HOPS_BEHIND = 10
FREEZE_AFTER = 16_000


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def finish(ip):
    """Пересчитывает суммы: veth передаёт пакеты с незаполненными."""
    ip[10:12] = b"\0\0"
    ip[10:12] = struct.pack(">H", checksum(bytes(ip[:20])))
    offset = {6: 16, 17: 6}.get(ip[9])
    if offset:
        ip[20 + offset:22 + offset] = b"\0\0"
        pseudo = bytes(ip[12:20]) + struct.pack(">HH", ip[9], len(ip) - 20)
        ip[20 + offset:22 + offset] = struct.pack(">H", checksum(pseudo + bytes(ip[20:])))
    return ip


def without_records(stream):
    out = b""
    while len(stream) >= 5:
        size = struct.unpack(">H", stream[3:5])[0]
        out += stream[5:5 + size]
        stream = stream[5 + size:]
    return out


class Flow:
    def __init__(self, first_seq):
        self.next = first_seq
        self.stream = b""
        self.gave_up = False
        self.blocked = False
        self.first = first_seq
        self.bytes = {}  # для smart: байты по номерам, повтор уже виденного ничего не меняет
        self.frozen = False
        self.answered = 0


flows = {}
seen, muted = set(), set()  # соединения с Telegram: все и умершие


def smart_stream(flow, seq, payload):
    start = (seq - flow.first) & 0xFFFFFFFF
    if start < 20000:
        for i, b in enumerate(payload):
            flow.bytes.setdefault(start + i, b)
    out = bytearray()
    while len(out) in flow.bytes:
        out.append(flow.bytes[len(out)])
    return bytes(out)


def answer(ip):
    """Возвращает 'pass' или 'drop' для пакета от сервера."""
    flow = flows.get(bytes(ip[16:20] + ip[12:16] + ip[22:24] + ip[20:22]))
    if flow and flow.frozen:
        flow.answered += len(ip) - 20 - (ip[32] >> 4) * 4
        if flow.answered > FREEZE_AFTER:
            return "drop"
    return "pass"


dialed, lost, recent = 0, set(), []


def lossy(ip):
    """Каждое третье новое соединение теряется целиком, а при спешке — все лишние."""
    global dialed
    key = bytes(ip[12:24])
    if ip[33] & 0x12 == 2 and key not in flows:
        now = time.monotonic()
        recent[:] = [t for t in recent if now - t < 1] + [now]
        flows[key] = None
        dialed += 1
        if dialed % 3 == 1 or len(recent) > BURST:
            lost.add(key)
    return "drop" if key in lost else "pass"


def verdict(ip):
    """Возвращает 'pass', 'drop' или 'reset' для пакета от клиента."""
    mode = MODES.get(ip[19]) if ip[16] == 203 else TELEGRAM.get(socket.inet_ntoa(ip[16:20]))
    if ALL_CLOSED and ip[9] == 6 and (ip[16] in (149, 91) or ip[19] == 17):
        mode = "dead"
    if ip[9] == 6 and ip[16] == 149:
        seen.add(bytes(ip[12:24]))
        if bytes(ip[12:24]) in muted:
            return "drop"
    if not mode or ip[9] != 6:
        return "pass"
    if mode == "dead":
        return "drop"
    if mode == "lossy":
        return lossy(ip)
    header = 20 + (ip[32] >> 4) * 4
    seq = struct.unpack(">I", ip[24:28])[0]
    payload = bytes(ip[header:])
    key = bytes(ip[12:24])
    if ip[33] & 2:
        flows[key] = Flow((seq + 1) & 0xFFFFFFFF)
        return "pass"
    flow = flows.get(key)
    if not flow:
        return "pass"
    if flow.blocked or flow.answered > FREEZE_AFTER:
        return "drop"
    if not payload or flow.gave_up and mode == "smart":
        return "pass"
    if mode == "tls":
        flow.blocked = payload[0] == 0x16
        return "drop" if flow.blocked else "pass"
    host = b"telegram.org" if ip[16] != 203 else b"again.test" if ip[19] == 18 \
        else (mode + ".test").encode()
    if mode == "basic":
        found = host in payload
    elif mode == "smart":
        stream = without_records(smart_stream(flow, seq, payload))
        found = host in stream
        flow.gave_up = not found and ALLOWED in stream
    else:
        if seq == flow.next and not flow.gave_up and len(flow.stream) < 20000:
            flow.stream += payload
            flow.next = (seq + len(payload)) & 0xFFFFFFFF
        elif not flow.stream:
            flow.gave_up = True
        found = host in (without_records(flow.stream) if mode == "strong" else flow.stream)
    if found and mode == "freeze":
        flow.frozen = True
        return "pass"
    if found:
        flow.blocked = True
        return "reset" if mode == "basic" else "drop"
    return "pass"


def main():
    signal.signal(signal.SIGUSR1, lambda *_: muted.update(seen))
    inside, outside = (socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
                       for _ in range(2))
    inside.bind((sys.argv[1], 0x0800))
    outside.bind((sys.argv[2], 0x0800))
    print("READY", flush=True)
    while True:
        for source in select.select([inside, outside], [], [])[0]:
            frame, address = source.recvfrom(65536)
            if address[2] == socket.PACKET_OUTGOING:
                continue
            ip = bytearray(frame[14:14 + struct.unpack(">H", frame[16:18])[0]])
            ip[8] -= 1
            if ip[8] == 0:
                continue
            action = verdict(ip) if source is inside else answer(ip) if ip[9] == 6 else "pass"
            if action == "drop":
                continue
            if action == "pass":
                if ip[8] <= HOPS_BEHIND:
                    continue
                ip[8] -= HOPS_BEHIND
            target = outside if source is inside else inside
            if action == "reset":
                seq, ack = ip[24:28], ip[28:32]
                reply = bytearray(ip[:40])
                reply[2:4] = struct.pack(">H", 40)
                reply[8] = 64
                reply[12:16], reply[16:20] = ip[16:20], ip[12:16]
                reply[20:22], reply[22:24] = ip[22:24], ip[20:22]
                reply[24:28], reply[28:32] = ack, seq
                reply[32:34] = b"\x50\x14"
                ip, target = reply, inside
            to = b"\x02\0\0\0\0" + (b"\x0a" if target is inside else b"\x0d")
            target.send(to + b"\x02\0\0\0\0\x01" + b"\x08\0" + bytes(finish(ip)))


main()
