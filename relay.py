"""Relay TCP privado para um primeiro teste do Luneta."""
import argparse
import hmac
import os
import selectors
import socket
import socketserver
import threading


def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            raise EOFError
        data.extend(part)
    return bytes(data)


class Waiting:
    def __init__(self, sock, fingerprint):
        self.sock = sock
        self.fingerprint = fingerprint
        self.claimed = threading.Event()
        self.done = threading.Event()


class Relay(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, token):
        self.token = token
        self.waiting = {}
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(32)
        super().__init__(address, Handler)

    def process_request(self, request, address):
        if self.slots.acquire(blocking=False):
            try:
                super().process_request(request, address)
            except BaseException:
                self.slots.release()
                raise
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            nonce = os.urandom(32)
            self.request.sendall(nonce)
            mode = read_exact(self.request, 1)
            if mode not in (b"H", b"C"):
                return
            payload = read_exact(self.request, 64 if mode == b"H" else 12)
            expected = hmac.digest(self.server.token, nonce + mode + payload, "sha256")
            if not hmac.compare_digest(read_exact(self.request, 32), expected):
                return
            if mode == b"H":
                self.register(payload)
            else:
                self.pair(payload)
        except (OSError, EOFError, ValueError):
            pass

    def register(self, fingerprint):
        if any(byte not in b"0123456789abcdef" for byte in fingerprint):
            return
        number = f"{int(fingerprint, 16) % 10**12:012d}".encode()
        waiting = Waiting(self.request, fingerprint)
        with self.server.lock:
            if number in self.server.waiting:
                self.request.sendall(b"N")
                return
            self.request.sendall(b"W")
            self.server.waiting[number] = waiting
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(self.request, selectors.EVENT_READ)
                while not waiting.claimed.is_set():
                    if selector.select(0.3):
                        break
        finally:
            with self.server.lock:
                if self.server.waiting.get(number) is waiting:
                    del self.server.waiting[number]
        if waiting.claimed.is_set():
            waiting.done.wait()

    def pair(self, number):
        with self.server.lock:
            waiting = self.server.waiting.pop(number, None)
            if waiting:
                waiting.claimed.set()
        if not waiting:
            self.request.sendall(b"N")
            return
        try:
            self.request.sendall(b"Y" + waiting.fingerprint)
            waiting.sock.sendall(b"Y")
            with selectors.DefaultSelector() as selector:
                selector.register(self.request, selectors.EVENT_READ, waiting.sock)
                selector.register(waiting.sock, selectors.EVENT_READ, self.request)
                while ready := selector.select(90):
                    for event, _ in ready:
                        data = event.fileobj.recv(65536)
                        if not data:
                            return
                        event.data.sendall(data)
        finally:
            waiting.done.set()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=48484)
    args = parser.parse_args()
    token = os.environ.get("LUNETA_RELAY_TOKEN", "")
    if len(token) != 64 or any(char not in "0123456789abcdef" for char in token):
        parser.error("LUNETA_RELAY_TOKEN deve conter 64 dígitos hexadecimais.")
    with Relay(("", args.port), token.encode()) as relay:
        print(f"Luneta relay ouvindo TCP {args.port}", flush=True)
        relay.serve_forever()


if __name__ == "__main__":
    main()
