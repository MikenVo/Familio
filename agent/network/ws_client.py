"""
Module WebSocket nhận lệnh khẩn thời gian thực (`WsClient`) cho Familio Agent (Bước 4b).

Sử dụng thư viện `websockets` (`asyncio`) kết hợp `build_pinned_ssl_context`
từ `agent/network/tls_client.py` và `AuthManager` từ `agent/network/auth_manager.py`.

Đảm bảo theo Mục 3 & Mục 4 Hợp đồng 1 (`docs/api_contract_v1.md`):
- Kết nối tới `wss://<SERVER_LAN_IP>:8443/api/v1/ws/agent` với header
  `Authorization: Bearer <access_token>`.
- Phản hồi tự động frame `PING` / `PONG` (30s ping interval, 10s timeout).
- Tự động kết nối lại theo **Exponential Backoff**: `1s -> 2s -> 4s -> 8s -> tối đa 30s`,
  reset về `1s` sau khi kết nối ổn định.
- Xử lý mã đóng WebSocket chuẩn:
  + `4001` (Token hết hạn / không hợp lệ): gọi `AuthManager.refresh_access_token()`
    làm mới token rồi kết nối lại ngay lập tức.
  + `4003` (`REVOKED` — Thiết bị bị thu hồi): dừng vòng lặp vĩnh viễn, xóa sạch
    credential DPAPI cục bộ và ném `DeviceRevokedError`.
- Khi nhận gói lệnh `COMMAND` từ Server: đưa qua `CommandDispatcher` (chống thực thi
  trùng `command_id` trong SQLite) và gửi trả gói `ACK` ngay lập tức qua WebSocket.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import inspect
import json
import logging
from pathlib import Path
import random
import ssl
import threading
import time
from typing import Any

import websockets
from websockets.exceptions import ConnectionClosed

from agent.network.auth_manager import (
    AuthManager,
    DeviceRevokedError,
    ReEnrollmentRequiredError,
)
from agent.network.command_dispatcher import CommandDispatcher, CommandDispatchResult
from agent.network.tls_client import (
    DEFAULT_ROOT_CA_CERT_PATH,
    DEFAULT_ROOT_CA_PIN_PATH,
    CertificatePinningError,
    build_pinned_ssl_context,
    translate_to_pinning_error,
)

logger = logging.getLogger(__name__)

# Mã đóng WebSocket chuẩn theo Mục 3 & Mục 4 của docs/api_contract_v1.md
WS_CLOSE_TOKEN_EXPIRED: int = 4001
WS_CLOSE_DEVICE_REVOKED: int = 4003

# Cấu hình Exponential Backoff chuẩn: 1s -> 2s -> 4s -> 8s -> tối đa 30s (kèm Random Jitter ±20%)
DEFAULT_BACKOFF_BASE_SEC: float = 1.0
DEFAULT_BACKOFF_MAX_SEC: float = 30.0
DEFAULT_BACKOFF_JITTER_RATIO: float = 0.2
DEFAULT_PING_INTERVAL_SEC: float = 30.0
DEFAULT_PING_TIMEOUT_SEC: float = 10.0

_CONNECT_PARAMS = inspect.signature(websockets.connect).parameters
_HEADERS_KW: str = (
    "additional_headers"
    if "additional_headers" in _CONNECT_PARAMS
    else "extra_headers"
)


def compute_backoff_delay(
    base_delay: float,
    max_delay: float = DEFAULT_BACKOFF_MAX_SEC,
    jitter_ratio: float = DEFAULT_BACKOFF_JITTER_RATIO,
) -> float:
    """
    Tính thời gian chờ kết nối lại WebSocket có áp dụng Random Jitter ±20% (chống Thundering Herd):
    1. Nếu `base_delay <= 0` hoặc `max_delay <= 0` -> trả về `0.0`.
    2. Giới hạn mức nền: `capped_base = min(float(base_delay), float(max_delay))`.
    3. Nhân hệ số ngẫu nhiên đều trong `[1.0 - jitter_ratio, 1.0 + jitter_ratio]`
       (mặc định `[0.8, 1.2]`) bằng `random.uniform(...)`.
    4. Chặn trần tối đa: `return min(jittered_delay, float(max_delay))`
       (đảm bảo tại mốc trần `30.0s` kết quả dao động trong `[24.0, 30.0]` và không bao giờ vượt `30.0s`;
       với mốc thấp hơn như `4.0s` kết quả nằm gọn trong `[3.2, 4.8]`).
    """
    if float(base_delay) <= 0.0 or float(max_delay) <= 0.0:
        return 0.0

    capped_base = min(float(base_delay), float(max_delay))
    ratio = max(0.0, float(jitter_ratio))
    jittered_delay = capped_base * random.uniform(1.0 - ratio, 1.0 + ratio)
    return min(max(0.0, jittered_delay), float(max_delay))


def compute_exponential_backoff(
    attempt: int,
    *,
    base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
    max_sec: float = DEFAULT_BACKOFF_MAX_SEC,
) -> float:
    """
    Tính mức nền Exponential Backoff (chưa nhân jitter):
    `attempt = 0 -> 1s`, `1 -> 2s`, `2 -> 4s`, `3 -> 8s`, `4 -> 16s`, `>= 5 -> 30s` (max_sec).
    """
    exp = max(0, int(attempt))
    delay = float(base_sec) * (2.0**exp)
    return min(float(max_sec), max(0.0, delay))


def _extract_ws_close_code(
    exc: BaseException | None = None,
    ws: Any = None,
) -> int | None:
    """Trích xuất mã đóng WebSocket (ví dụ 4001, 4003, 1000) từ ngoại lệ hoặc đối tượng kết nối."""
    if exc is not None:
        rcvd = getattr(exc, "rcvd", None)
        if rcvd is not None and getattr(rcvd, "code", None) is not None:
            return int(rcvd.code)
        code = getattr(exc, "code", None)
        if code is not None:
            return int(code)
    if ws is not None:
        ws_code = getattr(ws, "close_code", None)
        if ws_code is not None:
            return int(ws_code)
    return None


def _extract_http_rejection_status(exc: BaseException) -> int | None:
    """
    Trích xuất mã HTTP (ví dụ 401, 403) nếu Server từ chối ngay ở bước HTTP Upgrade Handshake.
    """
    resp = getattr(exc, "response", None)
    if resp is not None and getattr(resp, "status_code", None) is not None:
        return int(resp.status_code)
    status_code = getattr(exc, "status_code", None)
    if status_code is not None:
        return int(status_code)
    return None


class WsClient:
    """
    Client WebSocket bất đồng bộ (`asyncio`) nhận lệnh khẩn (< 5 giây) từ OGK-Server.
    """

    def __init__(
        self,
        auth_manager: AuthManager,
        command_dispatcher: CommandDispatcher,
        *,
        ws_url: str | None = None,
        ws_path: str = "/api/v1/ws/agent",
        cert_path: Path | str | None = None,
        pin_path: Path | str | None = None,
        expected_sha256: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        backoff_base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
        backoff_max_sec: float = DEFAULT_BACKOFF_MAX_SEC,
        backoff_jitter_ratio: float = DEFAULT_BACKOFF_JITTER_RATIO,
        stable_connection_sec: float = 0.2,
        ping_interval_sec: float | None = DEFAULT_PING_INTERVAL_SEC,
        ping_timeout_sec: float | None = DEFAULT_PING_TIMEOUT_SEC,
        open_timeout_sec: float = 5.0,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
        on_connected: Callable[[], None] | None = None,
        on_ack_sent: Callable[[dict[str, Any]], None] | None = None,
        on_server_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.auth_manager: AuthManager = auth_manager
        self.command_dispatcher: CommandDispatcher = command_dispatcher
        self._explicit_ws_url: str | None = ws_url.strip() if ws_url else None
        self.ws_path: str = ws_path

        self._cert_path: Path | None = Path(cert_path) if cert_path is not None else None
        self._pin_path: Path | None = Path(pin_path) if pin_path is not None else None
        self._expected_sha256: str | None = expected_sha256
        self._ssl_context: ssl.SSLContext | None = ssl_context

        self.backoff_base_sec: float = max(0.0, float(backoff_base_sec))
        self.backoff_max_sec: float = max(self.backoff_base_sec, float(backoff_max_sec))
        self.backoff_jitter_ratio: float = max(0.0, float(backoff_jitter_ratio))
        self.stable_connection_sec: float = max(0.0, float(stable_connection_sec))
        self.ping_interval_sec: float | None = ping_interval_sec
        self.ping_timeout_sec: float | None = ping_timeout_sec
        self.open_timeout_sec: float = max(0.5, float(open_timeout_sec))
        self._sleep_fn: Callable[[float], Awaitable[None]] = sleep_fn or asyncio.sleep

        self.on_connected: Callable[[], None] | None = on_connected
        self.on_ack_sent: Callable[[dict[str, Any]], None] | None = on_ack_sent
        self.on_server_event: Callable[[dict[str, Any]], None] | None = on_server_event

        self._stop_requested: bool = False
        self._current_ws: Any = None
        self.is_connected: bool = False
        self.is_revoked: bool = False

        # Thống kê phục vụ kiểm thử & giám sát
        self.connect_attempts: int = 0
        self.refresh_on_4001_count: int = 0
        self.commands_received: int = 0
        self.json_pongs_sent: int = 0
        self.acks_sent: list[dict[str, Any]] = []
        self.backoff_history: list[float] = []
        self.connected_event = threading.Event()

    def resolve_ws_url(self) -> str:
        """Lấy URL kết nối WebSocket (`wss://<host>:<port>/api/v1/ws/agent`)."""
        if self._explicit_ws_url:
            return self._explicit_ws_url
        return self.auth_manager.resolve_ws_url(self.ws_path)

    def _get_ssl_context(self) -> ssl.SSLContext:
        """
        Dựng hoặc lấy `ssl.SSLContext` đã ghim cứng chứng chỉ Root CA
        thông qua `build_pinned_ssl_context` của `agent/network/tls_client.py`.
        """
        if self._ssl_context is not None:
            return self._ssl_context

        if (
            self._cert_path is not None
            or self._pin_path is not None
            or self._expected_sha256 is not None
        ):
            self._ssl_context = build_pinned_ssl_context(
                cert_path=self._cert_path or DEFAULT_ROOT_CA_CERT_PATH,
                pin_path=self._pin_path
                if self._pin_path is not None
                else (None if self._expected_sha256 else DEFAULT_ROOT_CA_PIN_PATH),
                expected_sha256=self._expected_sha256,
            )
            return self._ssl_context

        self._ssl_context = self.auth_manager.get_ssl_context()
        return self._ssl_context

    def request_stop(self) -> None:
        """Yêu cầu dừng vòng lặp WebSocket một cách an toàn (thread-safe)."""
        self._stop_requested = True

    async def stop(self) -> None:
        """Đóng kết nối WebSocket hiện tại và dừng vòng lặp lắng nghe."""
        self._stop_requested = True
        ws = self._current_ws
        if ws is not None:
            try:
                await ws.close()
            except Exception:
                pass

    def _handle_revoked_4003(self, detail: str = "") -> None:
        """
        Xử lý mã đóng `4003` (`REVOKED`):
        - Dừng vòng lặp kết nối lại vĩnh viễn.
        - Xóa sạch thông tin xác thực DPAPI cục bộ và token trên RAM (`auth_manager.clear_session()`).
        - Đánh dấu thu hồi trong `LocalStorage` (nếu có).
        - Ném `DeviceRevokedError`.
        """
        self._stop_requested = True
        self.is_revoked = True
        self.is_connected = False
        self.connected_event.clear()

        self.auth_manager.clear_session()
        storage = getattr(self.command_dispatcher, "storage", None)
        if storage is not None and hasattr(storage, "mark_device_revoked"):
            try:
                storage.mark_device_revoked(True)
            except Exception as exc:
                logger.warning(
                    "[WS 4003 REVOKED] Không thể đánh dấu is_revoked trong LocalStorage: %s",
                    exc,
                )

        logger.error(
            "[WS 4003 REVOKED] Thiết bị đã bị thu hồi quyền ghép đôi. "
            "Đã xóa sạch credential DPAPI cục bộ và dừng vĩnh viễn kết nối WebSocket."
        )
        raise DeviceRevokedError(
            f"Thiết bị đã bị thu hồi qua WebSocket (mã đóng 4003 REVOKED): {detail}"
        )

    async def _handle_incoming_message(
        self,
        ws: Any,
        raw_message: str | bytes,
    ) -> CommandDispatchResult | None:
        """
        Giải mã gói lệnh JSON từ Server, điều phối qua `CommandDispatcher`
        và gửi trả gói `ACK` ngay lập tức qua WebSocket.
        """
        if isinstance(raw_message, bytes):
            text = raw_message.decode("utf-8")
        else:
            text = str(raw_message)

        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            logger.warning("Bỏ qua gói WebSocket không phải JSON hợp lệ: %s", exc)
            return None

        if not isinstance(payload, dict):
            return None

        msg_type = str(payload.get("msg_type") or "COMMAND").strip().upper()
        if msg_type == "PING":
            pong_packet = {
                "msg_type": "PONG",
                "ts": int(time.time()),
            }
            await ws.send(json.dumps(pong_packet, ensure_ascii=False))
            self.json_pongs_sent += 1
            logger.debug("[WS PONG] Đã phản hồi khung JSON PING từ Server.")
            return None

        if msg_type == "EVENT":
            if self.on_server_event is not None:
                try:
                    self.on_server_event(payload)
                except Exception as exc:
                    logger.debug("Lỗi xử lý gói EVENT từ Server: %s", exc)
            return None

        if msg_type != "COMMAND" or payload.get("command_id") is None:
            return None

        self.commands_received += 1

        # Thực thi qua CommandDispatcher trong thread worker để không chặn event loop
        dispatch_res: CommandDispatchResult = await asyncio.to_thread(
            self.command_dispatcher.dispatch,
            payload,
        )

        ack_packet = dispatch_res.ws_ack
        await ws.send(json.dumps(ack_packet, ensure_ascii=False))
        self.acks_sent.append(ack_packet)
        if len(self.acks_sent) > 500:
            del self.acks_sent[:-500]

        if self.on_ack_sent is not None:
            try:
                self.on_ack_sent(ack_packet)
            except Exception:
                pass

        logger.info(
            "[WS ACK] Đã xử lý lệnh command_id=%s (type=%s, status=%s, already_processed=%s) và gửi ACK.",
            dispatch_res.command_id,
            dispatch_res.cmd_type,
            dispatch_res.status,
            dispatch_res.already_processed,
        )
        return dispatch_res

    async def run_forever(
        self,
        *,
        max_cycles: int | None = None,
    ) -> None:
        """
        Chạy vòng lặp duy trì kết nối WebSocket nhận lệnh khẩn từ Server:
        - Tự động kết nối lại theo Exponential Backoff (`1s -> 2s -> 4s -> 8s -> max 30s`).
        - Reset backoff về `1s` sau khi kết nối ổn định.
        - Khi nhận mã đóng `4001`: gọi `AuthManager.refresh_access_token()` và nối lại ngay.
        - Khi nhận mã đóng `4003` (`REVOKED`): xóa credential DPAPI, dừng hẳn và ném `DeviceRevokedError`.
        """
        self._stop_requested = False
        backoff_attempt = 0
        current_backoff = self.backoff_base_sec
        cycles = 0

        while not self._stop_requested:
            if max_cycles is not None and cycles >= max_cycles:
                break
            cycles += 1
            self.connect_attempts += 1

            ssl_ctx = self._get_ssl_context()
            ws_url = self.resolve_ws_url()

            # Đảm bảo có access_token trên RAM trước khi mở handshake WSS
            used_token = await asyncio.to_thread(
                self.auth_manager.ensure_access_token
            )
            connect_kwargs: dict[str, Any] = {
                "ssl": ssl_ctx,
                _HEADERS_KW: {"Authorization": f"Bearer {used_token}"},
                "ping_interval": self.ping_interval_sec,
                "ping_timeout": self.ping_timeout_sec,
                "open_timeout": self.open_timeout_sec,
            }

            connected_at_mono: float | None = None
            received_any_frame = False
            close_code: int | None = None
            close_reason: str = ""

            try:
                async with websockets.connect(ws_url, **connect_kwargs) as ws:
                    self._current_ws = ws
                    self.is_connected = True
                    self.connected_event.set()
                    connected_at_mono = time.monotonic()

                    if self.on_connected is not None:
                        try:
                            self.on_connected()
                        except Exception:
                            pass

                    logger.info("Đã kết nối WebSocket lệnh khẩn tới %s.", ws_url)

                    try:
                        async for raw_msg in ws:
                            received_any_frame = True
                            backoff_attempt = 0
                            current_backoff = self.backoff_base_sec
                            await self._handle_incoming_message(ws, raw_msg)
                            if self._stop_requested:
                                break
                    except ConnectionClosed as closed_exc:
                        close_code = _extract_ws_close_code(closed_exc, ws)
                        close_reason = str(closed_exc)
                    else:
                        close_code = _extract_ws_close_code(None, ws)

            except CertificatePinningError:
                raise
            except (DeviceRevokedError, ReEnrollmentRequiredError):
                raise
            except Exception as exc:
                # Kiểm tra xem có phải lỗi xác thực chứng chỉ TLS / Pinning không
                pin_err = translate_to_pinning_error(exc)
                if pin_err is not None:
                    raise pin_err from exc

                # Kiểm tra xem Server có từ chối ngay ở bước HTTP Handshake (401 / 403) hay đóng WS
                http_status = _extract_http_rejection_status(exc)
                if http_status == 401:
                    close_code = WS_CLOSE_TOKEN_EXPIRED
                    close_reason = f"HTTP 401 handshake rejection ({exc})"
                elif http_status == 403:
                    close_code = WS_CLOSE_DEVICE_REVOKED
                    close_reason = f"HTTP 403 handshake rejection ({exc})"
                else:
                    extracted = _extract_ws_close_code(exc, self._current_ws)
                    if extracted is not None:
                        close_code = extracted
                        close_reason = str(exc)
                    else:
                        logger.warning(
                            "Kết nối WebSocket bị gián đoạn: %s",
                            exc,
                        )
            finally:
                self.is_connected = False
                self.connected_event.clear()
                self._current_ws = None

            if self._stop_requested:
                break

            # 1. Xử lý mã đóng 4003 (REVOKED) -> Dừng vĩnh viễn, xóa credential và ném DeviceRevokedError
            if close_code == WS_CLOSE_DEVICE_REVOKED:
                self._handle_revoked_4003(close_reason)

            # 2. Xử lý mã đóng 4001 (Token hết hạn) -> Gọi /api/v1/auth/refresh và kết nối lại ngay
            if close_code == WS_CLOSE_TOKEN_EXPIRED:
                logger.info(
                    "[WS 4001] Token WebSocket hết hạn -> gọi AuthManager làm mới token và kết nối lại ngay."
                )
                self.refresh_on_4001_count += 1
                await asyncio.to_thread(
                    self.auth_manager.refresh_access_token,
                    used_token,
                )
                backoff_attempt = 0
                current_backoff = self.backoff_base_sec
                continue

            # 3. Reset Exponential Backoff về 1s nếu kết nối trước đó đã duy trì ổn định
            if connected_at_mono is not None:
                lived_sec = max(0.0, time.monotonic() - connected_at_mono)
                if received_any_frame or lived_sec >= self.stable_connection_sec:
                    backoff_attempt = 0
                    current_backoff = self.backoff_base_sec

            if max_cycles is not None and cycles >= max_cycles:
                break

            # 4. Chờ theo Exponential Backoff có Random Jitter ±20%: 1s -> 2s -> 4s -> 8s -> 16s -> max 30s
            delay_sec = compute_backoff_delay(
                current_backoff,
                max_delay=self.backoff_max_sec,
                jitter_ratio=self.backoff_jitter_ratio,
            )
            self.backoff_history.append(delay_sec)
            if len(self.backoff_history) > 500:
                del self.backoff_history[:-500]
            backoff_attempt += 1

            logger.info(
                "Sẽ tự động kết nối lại WebSocket sau %.2f giây (base=%.2fs, attempt=%d, close_code=%s).",
                delay_sec,
                current_backoff,
                backoff_attempt,
                close_code,
            )
            current_backoff = (
                min(self.backoff_max_sec, current_backoff * 2.0)
                if current_backoff > 0.0
                else 0.0
            )
            await self._sleep_fn(delay_sec)
