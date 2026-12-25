"""Поддельный Telegram: датацентр и его веб-вход, а также клиент к ним.

Вместо настоящего MTProto внутри пакетов — запрос «пришли столько-то байтов», но шифрование потока,
деление на пакеты и кадры WebSocket такие же. Вход так же придирчив, как настоящий: молчит, если
заголовок не поместился в первый кадр или в одном кадре оказались два пакета.
"""
import base64
import ctypes
import ctypes.util
import hashlib
import os
import socket
import struct

DATACENTERS = ("149.154.167.51", "149.154.165.111", "149.154.175.50", "149.154.175.100",
               "149.154.171.5", "91.105.192.100")
SILENT = "kws3.web.telegram.org"  # соглашается на WebSocket, но на запросы не отвечает
NAME = 40
REQ_PQ, RES_PQ = bytes.fromhex("f18e7ebe"), bytes.fromhex("63241605")

crypto = ctypes.CDLL(ctypes.util.find_library("crypto"))
crypto.EVP_CIPHER_CTX_new.restype = crypto.EVP_aes_256_ctr.restype = ctypes.c_void_p


class Cipher:
    def __init__(self, secret):
        self.context = ctypes.c_void_p(crypto.EVP_CIPHER_CTX_new())
        crypto.EVP_EncryptInit_ex(self.context, ctypes.c_void_p(crypto.EVP_aes_256_ctr()), None,
                                  secret[:32], secret[32:48])

    def __call__(self, data):
        out, size = ctypes.create_string_buffer(len(data) + 16), ctypes.c_int()
        crypto.EVP_EncryptUpdate(self.context, out, ctypes.byref(size), bytes(data), len(data))
        return out.raw[:size.value]


def ciphers(header):
    """Шифры направлений к серверу и от сервера."""
    return Cipher(header[8:56]), Cipher(header[8:56][::-1])


def pack(payload):
    n = len(payload) // 4
    return (bytes([n]) if n < 127 else b"\x7f" + n.to_bytes(3, "little")) + payload


def packet_size(data):
    """Полный размер первого пакета или None, если его начало ещё не пришло."""
    if not data or data[0] == 127 and len(data) < 4:
        return None
    return 4 + int.from_bytes(data[1:4], "little") * 4 if data[0] == 127 else 1 + data[0] * 4


def content(packet):
    return packet[4:] if packet[0] == 127 else packet[1:]


# ---- Сервер ----

class Datacenter:
    def __init__(self, name, header):
        self.decrypt, self.encrypt = ciphers(header)
        plain = self.decrypt(header)
        if plain[56:60] != b"\xef" * 4:
            raise ValueError("заголовок")
        number = struct.unpack("<h", plain[60:62])[0]
        if name.endswith(".co.uk"):  # такому входу номер датацентра виден только из заголовка
            name = f"spare {number}"
        elif name.endswith(".web.telegram.org"):
            if abs(number) not in (1, 2, 3, 4, 5) or (number < 0) != ("-1." in name):
                raise ValueError("не указан датацентр")
        self.name = name.encode().ljust(NAME)
        self.pending = b""

    def accept(self, data, one_packet=False):
        self.pending += self.decrypt(data)
        answers = []
        while (size := packet_size(self.pending)) and len(self.pending) >= size:
            packet, self.pending = self.pending[:size], self.pending[size:]
            if one_packet and self.pending:
                raise ValueError("два пакета в одном кадре")
            request = content(packet)
            if request[20:24] == REQ_PQ:  # настоящий запрос: им приложение проверяет путь
                # Как настоящий: на вопросы, пришедшие сразу за предыдущим, не отвечает.
                if answers:
                    continue
                reply = RES_PQ + request[24:40] + bytes(44)
                answers.append(self.encrypt(pack(bytes(16) + struct.pack("<I", len(reply)) + reply)))
                continue
            wanted = int.from_bytes(request[:4], "little")
            body = self.name + hashlib.sha256(request).digest() + bytes(range(256)) * (wanted // 256)
            answers.append(self.encrypt(pack(body)))
        return answers


def exactly(read, size):
    out = b""
    while len(out) < size:
        data = read(size - len(out))
        if not data:
            raise EOFError
        out += data
    return out


def serve_direct(s):
    try:
        datacenter = Datacenter("direct", exactly(s.recv, 64))
        while data := s.recv(65536):
            for answer in datacenter.accept(data):
                s.sendall(answer)
    except (EOFError, OSError):
        pass


def read_frame(f):
    first, second = exactly(f.read, 2)
    size = second & 127
    if size > 125:
        size = int.from_bytes(exactly(f.read, 2 if size == 126 else 8), "big")
    if not second & 128:
        raise ValueError("кадр без маски")
    mask = exactly(f.read, 4) * (size // 4 + 1)
    data = exactly(f.read, size)
    return first, (int.from_bytes(data, "big") ^ int.from_bytes(mask[:size], "big")).to_bytes(size, "big")


def frame(first, data):
    n = len(data)
    size = bytes([n]) if n < 126 else b"\x7e" + struct.pack(">H", n) if n < 65536 \
        else b"\x7f" + struct.pack(">Q", n)
    return bytes([first]) + size + data


def serve_websocket(handler):
    headers, name = handler.headers, handler.headers["Host"]
    if name.endswith(".co.uk"):  # чужие домены часто заняты и соглашаются не с первого раза
        handler.asked = getattr(handler, "asked", 0) + 1
        if handler.asked < 4:
            handler.send_response(503)
            page = b"busy"
            if handler.asked == 2:
                handler.send_header("Transfer-Encoding", "chunked")
                page = b"4\r\nbusy\r\n0\r\n\r\n"
            else:
                handler.send_header("Content-Length", str(len(page)))
            handler.end_headers()
            handler.wfile.write(page)
            return
    handler.close_connection = True
    if headers["Upgrade"] != "websocket" or headers["Sec-WebSocket-Protocol"] != "binary":
        handler.send_error(400)
        return
    accept = headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    handler.send_response(101)
    handler.send_header("Upgrade", "websocket")
    handler.send_header("Connection", "Upgrade")
    handler.send_header("Sec-WebSocket-Accept",
                        base64.b64encode(hashlib.sha1(accept.encode()).digest()).decode())
    handler.end_headers()
    handler.wfile.write(frame(0x89, b"ping"))
    datacenter, ponged, waiting = None, False, []
    try:
        while True:
            first, data = read_frame(handler.rfile)
            if first == 0x8A and data == b"ping" and not ponged:
                ponged = True
            elif first in (0x89, 0x8A):  # настоящий вход обрывает соединение на служебном кадре
                return
            elif first != 0x82:
                raise ValueError("вид кадра")
            else:
                if not datacenter:
                    datacenter, data = Datacenter(name, data[:64]), data[64:]
                if name != SILENT:
                    waiting += datacenter.accept(data, one_packet=True)
            while ponged and waiting:
                answer = waiting.pop(0)
                half = len(answer) // 2  # сообщение из двух кадров
                handler.wfile.write(frame(0x02, answer[:half]) + frame(0x80, answer[half:]))
    except ValueError:
        while handler.rfile.read(65536):  # настоящий вход тоже не объясняет, что не так
            pass
    except (EOFError, OSError):
        pass


# ---- Клиент ----

class Client:
    def __init__(self, ip, timeout=20):
        self.s = socket.create_connection((ip, 443), timeout)
        header = b"\x01" + os.urandom(55) + b"\xef" * 4 + os.urandom(4)
        self.encrypt, self.decrypt = ciphers(header)
        self.start = header[:56] + self.encrypt(header)[56:]
        self.pending = b""

    def ask(self, *requests):
        """Отправляет запросы (сколько байтов прислать, сколько отправить) одним куском."""
        payloads = [struct.pack("<I", down) + os.urandom(up) for down, up in requests]
        data = self.start + self.encrypt(b"".join(map(pack, payloads)))
        self.s.sendall(data[:10])
        self.s.sendall(data[10:])
        self.start = b""
        for payload, (down, _) in zip(payloads, requests):
            while not (size := packet_size(self.pending)) or len(self.pending) < size:
                data = self.s.recv(1 << 18)
                if not data:
                    raise EOFError("соединение закрыто")
                self.pending += self.decrypt(data)
            answer = content(self.pending[:size])
            self.pending = self.pending[size:]
            if answer[NAME:] != hashlib.sha256(payload).digest() + bytes(range(256)) * (down // 256):
                raise ValueError("данные повреждены")
            name = answer[:NAME].decode().strip()
        return name

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.s.close()
