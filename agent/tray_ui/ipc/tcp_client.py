import os
import socket

ADDRESS = ("127.0.0.1", 47890)


def _default_address():
    raw_port = os.getenv("FAMILIO_IPC_PORT", "").strip()
    if raw_port:
        try:
            return ("127.0.0.1", int(raw_port))
        except ValueError:
            pass
    return ADDRESS


class TcpClient:
    def __init__(self, address=None):
        target = _default_address() if address is None else address
        self.socket = socket.create_connection(target, timeout=0.3)
        self.socket.settimeout(0.1)

    def receive(self) -> bytes | None:
        try:
            return self.socket.recv(8192)
        except TimeoutError:
            return None

    def send(self, data: bytes) -> None:
        self.socket.sendall(data)

    def close(self) -> None:
        self.socket.close()
