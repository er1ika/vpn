"""Тестовые серверы. Запускаются внутри сетевого пространства: servers.py <каталог сертификатов> <роль>."""
import hashlib
import http.server
import json
import os
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time

import mtproto

NAMES = {
    "plain.test": "203.0.113.10",
    "basic.test": "203.0.113.11",
    "record.test": "203.0.113.12",
    "strong.test": "203.0.113.13",
    "dead.test": "203.0.113.14",
    "smart.test": "203.0.113.15",
    "freeze.test": "203.0.113.16",
    # Ближайший адрес заблокирован, а «в других странах» выдаётся рабочий.
    "www.instagram.com": "203.0.113.14",
    "scontent-arn2-1.cdninstagram.com": "203.0.113.14",
    "scontent.cdninstagram.com": "203.0.113.14",
    "t.me": "149.154.167.99",
    "again.test": "203.0.113.18",
    "www.youtube.com": "203.0.113.10",
    "rr1---sn-closed.googlevideo.com": "203.0.113.19",
    "rr2---sn-open.googlevideo.com": "203.0.113.20",
}
IMAGES = ("203.0.113.14", "203.0.113.10", "203.0.113.14")  # у i.ytimg.com жив один адрес из трёх
SPARE = "203.0.113.17"  # чужие домены за Cloudflare
ENTRANCES = ("149.154.167.220", "149.154.167.99", "149.154.174.100", "149.154.170.100", SPARE)
dns_hits = {}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, body, kind="text/plain"):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/apiws":
            mtproto.serve_websocket(self)
        elif self.path == "/dns-hits":
            self.reply(json.dumps(dns_hits).encode())
        elif self.path.startswith("/bytes/"):
            left = int(self.path.split("/")[2])
            self.send_response(200)
            self.send_header("Content-Length", str(left))
            self.end_headers()
            block = bytes(range(256)) * 1024
            while left:
                n = min(left, len(block))
                self.wfile.write(block[:n])
                left -= n
        else:
            self.reply(b"hello " + self.headers["Host"].encode())

    def do_POST(self):
        left = int(self.headers["Content-Length"])
        if self.path == "/dns-query":
            self.reply(dns_answer(self.rfile.read(left)), "application/dns-message")
            return
        digest = hashlib.sha256()
        while left:
            block = self.rfile.read(min(left, 1 << 18))
            digest.update(block)
            left -= len(block)
        self.reply(digest.hexdigest().encode())


def dns_answer(query):
    end = 12
    labels = []
    while query[end]:
        labels.append(query[end + 1:end + 1 + query[end]].decode())
        end += 1 + query[end]
    end += 5
    name = ".".join(labels).lower()
    dns_hits[name] = dns_hits.get(name, 0) + 1
    ip = SPARE if name.startswith("kws") else NAMES.get(name)
    ips = IMAGES if name == "i.ytimg.com" else (ip,)
    ip = ips[0]
    if query[11] and name == "scontent.cdninstagram.com":  # вопрос от имени другой сети
        ips = ("203.0.113.10" if query[-3:] == b"\x5a\xb0\x00" else "203.0.113.14",)
    header = query[:2] + (b"\x81\x80" if ip else b"\x81\x83")
    header += struct.pack(">HHHH", 1, len(ips) if ip else 0, 0, 0)
    records = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton(i)
                       for i in ips) if ip else b""
    return header + query[12:end] + records


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 512
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def https(ip, certs):
    server = Server((ip, 443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certs + "/server.pem", certs + "/server.key")
    if ip == NAMES["again.test"]:
        context.set_ecdh_curve("secp521r1")  # такого ключа клиент сразу не пришлёт
    # Рукопожатие — в потоке соединения, чтобы зависший клиент не мешал остальным.
    server.socket = context.wrap_socket(server.socket, server_side=True,
                                        do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def tcp(port, action, ip="0.0.0.0"):
    class Tcp(socketserver.BaseRequestHandler):
        def handle(self):
            action(self.request)

    class ThreadedTcp(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    threading.Thread(target=ThreadedTcp((ip, port), Tcp).serve_forever, daemon=True).start()


def banner(s):
    s.sendall(b"220 ready\r\n")
    s.sendall(b"echo " + s.recv(100))


def after_eof(s):
    total = 0
    while data := s.recv(65536):
        total += len(data)
    time.sleep(0.3)
    s.sendall(str(total).encode())


def abort(s):
    s.recv(10)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()  # с SO_LINGER=0 отправляет RST вместо FIN


def hold(s):
    s.recv(10)


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        data, peer = s.recvfrom(65535)
        s.sendto(data, peer)


def main():
    certs, role = sys.argv[1:]
    if role == "remote":
        for ip in {*NAMES.values(), *ENTRANCES, "203.0.113.53"}:
            https(ip, certs)
        threading.Thread(target=Server((SPARE, 80), Handler).serve_forever, daemon=True).start()
        for ip in mtproto.DATACENTERS:
            tcp(443, mtproto.serve_direct, ip)
    else:
        threading.Thread(target=Server(("0.0.0.0", 8080), Handler).serve_forever,
                         daemon=True).start()
        for port, action in ((2001, banner), (2002, after_eof), (2003, abort), (2004, hold)):
            tcp(port, action)
        for port in (3001, 443):
            threading.Thread(target=udp_echo, args=(port,), daemon=True).start()
    print("READY", flush=True)
    os.read(0, 1)


main()
