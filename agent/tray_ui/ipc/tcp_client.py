import socket

ADDRESS = ("127.0.0.1", 47890)


class TcpClient:
    def __init__(self, address=ADDRESS):
        self.socket = socket.create_connection(address, timeout=0.3)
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
