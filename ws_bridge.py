"""Passa bytes entre um socket TCP local e um WebSocket binário."""
import socket
import threading

from websockets.exceptions import ConnectionClosed


def bridge(sock, websocket):
    def upload():
        try:
            while data := sock.recv(65536):
                websocket.send(data)
        except (ConnectionClosed, OSError):
            pass
        finally:
            websocket.close()

    worker = threading.Thread(target=upload, daemon=True)
    worker.start()
    try:
        for data in websocket:
            if not isinstance(data, bytes):
                websocket.close(code=1003)
                break
            sock.sendall(data)
    except (ConnectionClosed, OSError):
        pass
    finally:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        websocket.close()
        worker.join()
