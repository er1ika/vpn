"""Маршрутизатор-«провайдер» с DPI: пересылает пакеты между двумя интерфейсами и режет соединения.

basic.test  — ищет имя сайта в каждом пакете отдельно и подделывает RST;
record.test — собирает TCP-поток по порядку и молча теряет пакеты;
strong.test — ещё и разбирает TLS-записи, но сдаётся, если начало потока пришло не по порядку;
dead.test   — недоступен всегда.
"""
import select
import socket
import struct
import sys

MODES = {11: "basic", 12: "record", 13: "strong", 14: "dead"}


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


flows = {}


def verdict(ip):
    """Возвращает 'pass', 'drop' или 'reset' для пакета от клиента."""
    mode = MODES.get(ip[19]) if ip[16] == 203 else None
    if not mode or ip[9] != 6:
        return "pass"
    if mode == "dead":
        return "drop"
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
    if flow.blocked:
        return "drop"
    if not payload:
        return "pass"
    host = (mode + ".test").encode()
    if mode == "basic":
        found = host in payload
    else:
        if seq == flow.next and not flow.gave_up and len(flow.stream) < 20000:
            flow.stream += payload
            flow.next = (seq + len(payload)) & 0xFFFFFFFF
        elif not flow.stream:
            flow.gave_up = True
        found = host in (without_records(flow.stream) if mode == "strong" else flow.stream)
    if found:
        flow.blocked = True
        return "reset" if mode == "basic" else "drop"
    return "pass"


def main():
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
            action = verdict(ip) if source is inside else "pass"
            if action == "drop":
                continue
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
