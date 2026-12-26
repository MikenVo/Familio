"""Zero-dependency RFC 6455 TLS WebSocket client for Parentio (/api/v1/ws/parent)."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import socket
import ssl
import struct
import threading
import time
from typing import Any
from urllib.parse import urlparse

from PySide6.QtCore import QObject, Signal

from parent_ui.api.http_client import _build_ssl_verify

logger = logging.getLogger(__name__)

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _recv_exact(
    sock: socket.socket,
    n: int,
    stop_event: threading.Event,
    rx_buf: bytearray | None = None,
    allow_initial_timeout: bool = False,
) -> bytes:
    buf = bytearray()
    if rx_buf:
        take = min(n, len(rx_buf))
        buf.extend(rx_buf[:take])
        del rx_buf[:take]
    while len(buf) < n:
        if stop_event.is_set():
            raise ConnectionAbortedError("stopped")
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout:
            if allow_initial_timeout and len(buf) == 0:
                raise
            continue
        if not chunk:
            raise ConnectionError("WebSocket EOF")
        buf.extend(chunk)
    return bytes(buf)


def _send_frame(sock: socket.socket, opcode: int, payload: bytes = b"") -> None:
    mask_key = os.urandom(4)
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _read_frame(
    sock: socket.socket,
    stop_event: threading.Event,
    rx_buf: bytearray | None = None,
) -> tuple[int, bytes]:
    while True:
        hdr = _recv_exact(sock, 2, stop_event, rx_buf=rx_buf, allow_initial_timeout=True)
        b1, b2 = hdr[0], hdr[1]
        opcode = b1 & 0x0F
        is_masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", _recv_exact(sock, 2, stop_event, rx_buf=rx_buf))[0]
        elif length == 127:
            length = struct.unpack("!Q", _recv_exact(sock, 8, stop_event, rx_buf=rx_buf))[0]
        mask_key = _recv_exact(sock, 4, stop_event, rx_buf=rx_buf) if is_masked else b""
        payload = _recv_exact(sock, length, stop_event, rx_buf=rx_buf) if length else b""
        if is_masked:
            payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        return opcode, payload


def connect_parent_ws_once(
    base_url: str,
    session_cookie: str,
    ca_cert: Any = None,
    timeout: float = 5.0,
    rx_buf: bytearray | None = None,
) -> socket.socket:
    """Open a single RFC 6455 WebSocket connection to /api/v1/ws/parent using ogk_session cookie."""
    parsed = urlparse(base_url)
    use_tls = parsed.scheme.lower() in ("https", "wss")
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_tls else 80)
    path = "/api/v1/ws/parent"

    raw_sock = socket.create_connection((host, port), timeout=timeout)
    sock: socket.socket = raw_sock
    try:
        if use_tls:
            verify = _build_ssl_verify(ca_cert)
            if isinstance(verify, ssl.SSLContext):
                ctx = verify
            elif verify is False:
                ctx = ssl._create_unverified_context()
            else:
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        sock.settimeout(timeout)

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_header = f"{host}:{port}"
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Cookie: ogk_session={session_cookie}\r\n"
            f"\r\n"
        )
        sock.sendall(req.encode("ascii"))

        resp_buf = bytearray()
        while b"\r\n\r\n" not in resp_buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("WebSocket handshake closed unexpectedly")
            resp_buf.extend(chunk)
            if len(resp_buf) > 16384:
                raise ConnectionError("WebSocket handshake response too large")

        header_bytes, leftover = resp_buf.split(b"\r\n\r\n", 1)
        header_text = header_bytes.decode("latin1")
        lines = header_text.split("\r\n")
        if not lines or " 101 " not in lines[0]:
            raise ConnectionError(f"WebSocket handshake failed: {lines[0] if lines else 'empty'}")

        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("sec-websocket-accept") != expected_accept:
            raise ConnectionError("Invalid Sec-WebSocket-Accept header")

        if rx_buf is not None and leftover:
            rx_buf.extend(leftover)

        sock.settimeout(1.0)
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        if sock is not raw_sock:
            try:
                raw_sock.close()
            except Exception:
                pass
        raise


class ParentWsClient(QObject):
    """Background WebSocket listener for Parentio with exponential backoff reconnect."""

    connected_changed = Signal(bool)
    event_received = Signal(object)
    session_expired = Signal()

    def __init__(
        self,
        base_url: str,
        cookie_provider,
        ca_cert: Any = None,
        parent=None,
    ):
        super().__init__(parent)
        self.base_url = base_url
        self._cookie_provider = cookie_provider
        self._ca_cert = ca_cert
        self._stop = threading.Event()
        self._stop_event = self._stop
        self._sock: socket.socket | None = None
        self._sock_lock = threading.Lock()
        self._rx_buf = bytearray()
        self._thread: threading.Thread | None = None
        self.is_connected = False

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ParentioWsClient", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._sock_lock:
            sock = self._sock
            self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None
        self._rx_buf.clear()
        if self.is_connected:
            self.is_connected = False
            self.connected_changed.emit(False)

    def _run(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            cookie = ""
            try:
                cookie = str(self._cookie_provider() or "").strip()
            except Exception:
                cookie = ""
            if not cookie:
                self._stop.wait(1.0)
                continue

            sock: socket.socket | None = None
            close_code: int | None = None
            connected_at = 0.0
            try:
                self._rx_buf.clear()
                sock = connect_parent_ws_once(
                    self.base_url,
                    cookie,
                    ca_cert=self._ca_cert,
                    timeout=5.0,
                    rx_buf=self._rx_buf,
                )
                with self._sock_lock:
                    if self._stop.is_set():
                        sock.close()
                        break
                    self._sock = sock
                connected_at = time.monotonic()
                self.is_connected = True
                self.connected_changed.emit(True)

                last_ping = time.monotonic()
                while not self._stop.is_set():
                    try:
                        opcode, payload = _read_frame(sock, self._stop, rx_buf=self._rx_buf)
                    except socket.timeout:
                        now_m = time.monotonic()
                        if now_m - last_ping >= 25.0:
                            _send_frame(sock, 0x9, b"ping")
                            last_ping = now_m
                        continue

                    if opcode == 0x9:  # PING -> PONG
                        _send_frame(sock, 0xA, payload)
                        continue
                    if opcode == 0xA:  # PONG
                        continue
                    if opcode == 0x8:  # CLOSE
                        if len(payload) >= 2:
                            close_code = struct.unpack("!H", payload[:2])[0]
                        break
                    if opcode == 0x1:  # TEXT
                        backoff = 1.0
                        try:
                            msg = json.loads(payload.decode("utf-8"))
                        except Exception:
                            continue
                        if isinstance(msg, dict) and msg.get("msg_type") == "EVENT":
                            self.event_received.emit(msg)
            except Exception as exc:
                if not self._stop.is_set():
                    logger.debug("Parentio WebSocket disconnected: %s", exc)
            finally:
                with self._sock_lock:
                    if self._sock is sock:
                        self._sock = None
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
                if self.is_connected:
                    self.is_connected = False
                    self.connected_changed.emit(False)

            if self._stop.is_set():
                break
            if close_code == 4001:
                self.session_expired.emit()
                break
            if connected_at and (time.monotonic() - connected_at) >= 5.0:
                backoff = 1.0
            self._stop.wait(backoff)
            backoff = min(30.0, backoff * 2.0)
