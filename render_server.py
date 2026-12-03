"""Entrada WebSocket para o relay privado do Luneta."""
from http import HTTPStatus
import os
import socket
import threading

from websockets.sync.server import serve

from relay import Relay
from ws_bridge import bridge


def main():
    token = os.environ.get("LUNETA_RELAY_TOKEN", "")
    if len(token) != 64 or any(char not in "0123456789abcdef" for char in token):
        raise SystemExit("Configure LUNETA_RELAY_TOKEN com 64 dígitos hexadecimais.")
    with Relay(("127.0.0.1", 0), token.encode()) as relay:
        worker = threading.Thread(target=relay.serve_forever, daemon=True)
        worker.start()

        def route(connection, request):
            if request.path == "/":
                return connection.respond(HTTPStatus.OK, "Luneta relay\n")
            if request.path != "/relay":
                return connection.respond(HTTPStatus.NOT_FOUND, "Rota inválida.\n")

        def relay_websocket(websocket):
            with socket.create_connection(relay.server_address, timeout=8) as local:
                local.settimeout(None)
                bridge(local, websocket)

        try:
            with serve(relay_websocket, "0.0.0.0", int(os.environ.get("PORT", "10000")),
                       process_request=route, compression=None, max_size=65536) as server:
                server.serve_forever()
        finally:
            relay.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
