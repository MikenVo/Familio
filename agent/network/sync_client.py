"""
Module đồng bộ REST (`SyncClient`) cho Familio Agent (Bước 4b).

Sử dụng trực tiếp `AuthManager` (Bước 4a) để thừa hưởng TLS 1.2+ Certificate Pinning
và cơ chế tự động xoay vòng token khi gặp HTTP 401.

Đảm bảo:
1. Nhịp tim 60s (`send_heartbeat`), Chống chỉnh đồng hồ (M6) & Fail-Open 4 ngày (M5):
   - Gửi `POST /api/v1/heartbeat` đúng lược đồ Hợp đồng 1 (`docs/api_contract_v1.md`).
   - Đối chiếu `server_time` với đồng hồ hệ thống: nếu lệch quá `±120 giây`, ghi nhận
     `clock_skew_detected_sec` và tính giờ chuẩn bằng `server_time + Δmonotonic_clock`.
   - Theo dõi thời gian mất kết nối Server liên tục qua `last_sync_success` (`last_server_contact_ts`)
     trong SQLite: nếu vượt quá `345600 giây` (4 ngày) -> bật `fail_open_active = True` và
     thông báo cho cả 3 Enforcer (`DnsProxy`, `AppController`, `ScreenTime`); khi kết nối lại
     thành công -> tắt `fail_open_active`.
   - Nếu phản hồi Heartbeat có `pending_commands` -> đưa qua `CommandDispatcher` (chống trùng
     `command_id`) rồi gọi `POST /api/v1/commands/{command_id}/ack`.
2. Tải, Xác thực HMAC-SHA256 & Nạp nóng Policy (`sync_policy_if_needed`):
   - Chỉ gọi `GET /api/v1/policy` khi `latest_policy_version` > phiên bản trong `LocalStorage`
     (hoặc khi bị ép `force=True` bởi lệnh `SYNC_POLICY`).
   - Chuẩn hóa payload `policy` sang Canonical JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`),
     tính HMAC-SHA256 bằng `policy_secret` từ `AuthManager` và đối chiếu bằng `hmac.compare_digest`.
   - Sai chữ ký -> từ chối nạp, ghi log cảnh báo bảo mật, giữ nguyên luật cũ.
   - Đúng chữ ký -> lưu vào `LocalStorage` và nạp nóng (hot-reload) thẳng vào `DnsProxy`,
     `AppController`, `ScreenTime`.
3. Đẩy sự kiện theo lô (`flush_events`):
   - Lấy tối đa 200 sự kiện chưa gửi mỗi lô từ `LocalStorage` kèm `idempotency_key` ổn định,
     gửi `POST /api/v1/events/batch`.
   - Chỉ đánh dấu đã gửi (`mark_batch_synced`) khi Server trả 2xx; nếu lỗi mạng / 5xx -> giữ nguyên
     để gửi lại ở nhịp sau với đúng `idempotency_key` đó.
"""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import hmac
import json
import logging
import time
from typing import Any

import httpx

from agent.enforcer.screentime import FAIL_OPEN_THRESHOLD_SEC
from agent.network.auth_manager import (
    DEFAULT_RATE_LIMIT_BACKOFF_SEC,
    MAX_RETRY_AFTER_SEC,
    AuthError,
    AuthManager,
    DeviceRevokedError,
    RateLimitedError,
    ReEnrollmentRequiredError,
    parse_retry_after,
)
from agent.network.command_dispatcher import CommandDispatcher
from agent.network.tls_client import CertificatePinningError
from agent.storage.db import VALID_EVENT_TYPES, LocalStorage

logger = logging.getLogger(__name__)

# Ngưỡng lệch đồng hồ mặc định theo Mục 1.5 Hợp đồng 1 (±120 giây)
DEFAULT_CLOCK_SKEW_THRESHOLD_SEC: int = 120

# Giới hạn số sự kiện tối đa mỗi lô gửi lên /api/v1/events/batch theo Mục 2.5 Hợp đồng 1
MAX_EVENTS_PER_BATCH: int = 200

# Bảng ánh xạ dự phòng cho các sự kiện nội bộ mở rộng sang 9 loại sự kiện chuẩn Hợp đồng 1
_EXTENDED_EVENT_TYPE_MAP: dict[str, str] = {
    "group_warning": "quota_warning",
    "unlock_attempt_blocked": "locked",
    "unlocked": "override_granted",
}


class SyncClient:
    """
    Client đồng bộ trạng thái, chính sách và sự kiện qua REST HTTPS với OGK-Server.
    """

    def __init__(
        self,
        auth_manager: AuthManager,
        storage: LocalStorage,
        *,
        command_dispatcher: CommandDispatcher | None = None,
        dns_proxy: Any = None,
        app_controller: Any = None,
        screentime: Any = None,
        safe_mode: bool = False,
        tray_ui_alive: bool = True,
        clock_skew_threshold_sec: int = DEFAULT_CLOCK_SKEW_THRESHOLD_SEC,
        fail_open_threshold_sec: int = FAIL_OPEN_THRESHOLD_SEC,
        wall_time_fn: Callable[[], float | int] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        on_policy_updated: Callable[[dict[str, Any]], None] | None = None,
        rate_limit_default_sec: float = DEFAULT_RATE_LIMIT_BACKOFF_SEC,
        rate_limit_max_sec: float = MAX_RETRY_AFTER_SEC,
    ) -> None:
        self.auth_manager: AuthManager = auth_manager
        self.storage: LocalStorage = storage
        self.dns_proxy: Any = dns_proxy
        self.app_controller: Any = app_controller
        self.screentime: Any = screentime
        self.safe_mode: bool = bool(safe_mode)
        self.tray_ui_alive: bool = bool(tray_ui_alive)
        self.on_policy_updated: Callable[[dict[str, Any]], None] | None = (
            on_policy_updated
        )
        self.rate_limit_default_sec: float = max(0.0, float(rate_limit_default_sec))
        self.rate_limit_max_sec: float = max(0.0, float(rate_limit_max_sec))
        self.last_retry_after_sec: float | None = None
        self.retry_after_until_mono: float = 0.0

        self.clock_skew_threshold_sec: int = max(1, int(clock_skew_threshold_sec))
        self.fail_open_threshold_sec: int = max(1, int(fail_open_threshold_sec))
        self.wall_time_fn: Callable[[], float | int] = wall_time_fn or time.time
        self.monotonic_fn: Callable[[], float] = monotonic_fn or time.monotonic

        # Khởi tạo hoặc đấu dây CommandDispatcher với callback sync_policy_if_needed
        if command_dispatcher is not None:
            self.command_dispatcher: CommandDispatcher = command_dispatcher
            if self.command_dispatcher.on_sync_policy is None:
                self.command_dispatcher.set_sync_policy_callback(
                    self.sync_policy_if_needed
                )
        else:
            self.command_dispatcher = CommandDispatcher(
                storage=self.storage,
                dns_proxy=self.dns_proxy,
                app_controller=self.app_controller,
                screentime=self.screentime,
                auth_manager=self.auth_manager,
                on_sync_policy=self.sync_policy_if_needed,
                safe_mode=self.safe_mode,
                now_fn=self.get_trusted_time,
            )

        # Trạng thái chống chỉnh đồng hồ (M6)
        self.clock_skew_detected: bool = False
        self.clock_skew_detected_sec: int = 0
        self.clock_skew_signed_sec: int = 0
        self._anchor_server_time: int | None = None
        self._anchor_monotonic: float | None = None

        # Trạng thái Fail-Open (M5) và phiên bản Policy mới nhất mà Server báo qua Heartbeat
        sync_st = self.storage.get_sync_state()
        self.fail_open_active: bool = bool(sync_st.get("fail_open_active", False))
        self.last_seen_policy_version: int | None = None

    # -------------------------------------------------------------------------
    # Đồng hồ chuẩn chống chỉnh giờ (M6) & Quản lý trạng thái Fail-Open (M5)
    # -------------------------------------------------------------------------

    def get_trusted_time(self) -> int:
        """
        Trả về Unix timestamp (giây, UTC) đáng tin cậy:
        - Nếu phát hiện đồng hồ hệ thống lệch quá `±120s` (hoặc đã có mốc neo `server_time` khi lệch giờ),
          tính bằng `server_time + Δmonotonic_clock` (không tin đồng hồ Windows).
        - Nếu đồng hồ hệ thống bình thường, dùng `int(self.wall_time_fn())`.
        """
        if (
            self.clock_skew_detected
            and self._anchor_server_time is not None
            and self._anchor_monotonic is not None
        ):
            delta_mono = max(
                0.0, float(self.monotonic_fn()) - float(self._anchor_monotonic)
            )
            return int(round(self._anchor_server_time + delta_mono))
        return int(self.wall_time_fn())

    get_reference_time = get_trusted_time

    def _update_clock_skew(self, local_time: int, server_time: int) -> int:
        """
        Đối chiếu `server_time` từ Heartbeat với `local_time` của hệ thống:
        Nếu `abs(local_time - server_time) > clock_skew_threshold_sec` (±120 giây):
        - Ghi nhận `clock_skew_detected_sec = abs(local_time - server_time)`.
        - Lưu mốc neo `(server_time, monotonic_now)` để tính giờ bằng `server_time + Δmonotonic_clock`.
        """
        mono_now = float(self.monotonic_fn())
        diff_signed = int(server_time) - int(local_time)
        diff_abs = abs(diff_signed)

        self._anchor_server_time = int(server_time)
        self._anchor_monotonic = mono_now

        if diff_abs > self.clock_skew_threshold_sec:
            self.clock_skew_detected = True
            self.clock_skew_detected_sec = diff_abs
            self.clock_skew_signed_sec = diff_signed
            logger.warning(
                "[CHỐNG CHỈNH ĐỒNG HỒ M6] Phát hiện lệch đồng hồ hệ thống %+d giây "
                "(|local - server| = %ds > %ds). Chuyển sang tính giờ bằng server_time + Δmonotonic_clock.",
                diff_signed,
                diff_abs,
                self.clock_skew_threshold_sec,
            )
        else:
            self.clock_skew_detected = False
            self.clock_skew_detected_sec = 0
            self.clock_skew_signed_sec = 0

        return self.clock_skew_detected_sec

    def _apply_fail_open_state(self, active: bool) -> None:
        """
        Cập nhật cờ `fail_open_active` vào SQLite (`sync_state`) và thông báo đồng loạt
        cho cả 3 bộ cưỡng chế (`DnsProxy`, `AppController`, `ScreenTime`).
        """
        new_state = bool(active)
        prev_state = self.fail_open_active
        self.fail_open_active = new_state

        self.storage.update_sync_state(fail_open_active=new_state)

        for enforcer in (self.dns_proxy, self.app_controller, self.screentime):
            if enforcer is not None:
                if hasattr(enforcer, "set_fail_open") and callable(
                    enforcer.set_fail_open
                ):
                    enforcer.set_fail_open(new_state)
                elif hasattr(enforcer, "fail_open_active"):
                    enforcer.fail_open_active = new_state

        if new_state and not prev_state:
            logger.warning(
                "[FAIL-OPEN M5] Mất kết nối Server liên tục quá %d giây (4 ngày) -> Đã BẬT chế độ Fail-Open.",
                self.fail_open_threshold_sec,
            )
        elif not new_state and prev_state:
            logger.info(
                "[FAIL-OPEN M5] Đã kết nối lại với Server -> Đã TẮT chế độ Fail-Open, khôi phục cưỡng chế."
            )

    def evaluate_fail_open_on_disconnect(self, now_ts: int | None = None) -> bool:
        """
        Kiểm tra thời gian mất kết nối liên tục dựa trên mốc `last_sync_success`
        (`last_server_contact_ts`) trong SQLite:
        Nếu `now_ts - last_sync_success > fail_open_threshold_sec` (`345600` giây = 4 ngày)
        -> bật `fail_open_active = True` và thông báo cho các Enforcer.
        """
        curr_ts = self.get_trusted_time() if now_ts is None else int(now_ts)
        sync_st = self.storage.get_sync_state()
        last_sync = int(
            sync_st.get("last_sync_success")
            or sync_st.get("last_server_contact_ts")
            or 0
        )

        if last_sync > 0 and (curr_ts - last_sync) > self.fail_open_threshold_sec:
            self._apply_fail_open_state(True)
            return True

        return self.fail_open_active

    # -------------------------------------------------------------------------
    # 1. Nhịp tim 60 giây (POST /api/v1/heartbeat) & Xác nhận lệnh REST
    # -------------------------------------------------------------------------

    def _resolve_agent_status(self, sync_state: dict[str, Any]) -> str:
        """
        Xác định trạng thái `status` gửi trong Heartbeat theo đúng 4 giá trị chuẩn
        của Hợp đồng 1 (Mục 2.3): `ACTIVE`, `IDLE`, `LOCKED`, `FAIL_OPEN`.
        """
        if self.fail_open_active or bool(sync_state.get("fail_open_active", False)):
            return "FAIL_OPEN"

        if self.screentime is not None:
            if getattr(self.screentime, "lock_active", False):
                return "LOCKED"
            try:
                if callable(getattr(self.screentime, "is_locked_fn", None)) and bool(
                    self.screentime.is_locked_fn()
                ):
                    return "LOCKED"
            except Exception:
                pass
            try:
                if callable(getattr(self.screentime, "idle_sec_fn", None)):
                    raw_idle = self.screentime.idle_sec_fn()
                    if raw_idle is not None:
                        idle_s = float(raw_idle)
                        idle_limit = float(
                            getattr(self.screentime, "idle_timeout_sec", 300)
                        )
                        if idle_s >= idle_limit:
                            return "IDLE"
            except Exception:
                pass

        if bool(sync_state.get("lock_active", False)):
            return "LOCKED"

        return "ACTIVE"

    def _current_local_policy_version(self) -> int:
        """Lấy `policy_version` hiện đang lưu trong `LocalStorage` (0 nếu chưa có)."""
        cached = self.storage.get_policy()
        if cached is not None and cached.get("policy_version") is not None:
            return int(cached["policy_version"])
        return 0

    def _record_rate_limit(self, retry_after_sec: float, *, endpoint: str) -> float:
        """Ghi nhận thời gian tạm hoãn HTTP 429 (`Retry-After`) cho vòng đồng bộ."""
        cap = self.rate_limit_max_sec
        clamped = (
            min(max(0.0, float(retry_after_sec)), cap)
            if cap > 0.0
            else max(0.0, float(retry_after_sec))
        )
        self.last_retry_after_sec = clamped
        self.retry_after_until_mono = float(self.monotonic_fn()) + clamped
        logger.warning(
            "[RATE LIMIT 429] %s nhận HTTP 429 Too Many Requests — tạm hoãn %.1fs theo Retry-After.",
            endpoint,
            clamped,
        )
        return clamped

    def _handle_429_response(self, response: httpx.Response, *, endpoint: str) -> float:
        """Parse header `Retry-After` từ phản hồi HTTP 429 và cập nhật trạng thái tạm hoãn."""
        retry_after = parse_retry_after(
            response.headers,
            default_sec=self.rate_limit_default_sec,
            max_sec=self.rate_limit_max_sec,
        )
        return self._record_rate_limit(retry_after, endpoint=endpoint)

    def ack_command_rest(
        self,
        command_id: int,
        *,
        status: str = "EXECUTED",
        executed_at: int | None = None,
        detail: str = "",
    ) -> bool:
        """
        Xác nhận thực thi lệnh qua REST dự phòng theo Mục 2.6 Hợp đồng 1:
        `POST /api/v1/commands/{command_id}/ack`
        """
        exec_ts = (
            self.get_trusted_time() if executed_at is None else int(executed_at)
        )
        clean_status = "EXECUTED" if status.upper() == "EXECUTED" else "FAILED"
        payload = {
            "status": clean_status,
            "executed_at": exec_ts,
            "detail": str(detail or ""),
        }
        try:
            resp = self.auth_manager.request(
                "POST",
                f"/api/v1/commands/{int(command_id)}/ack",
                content=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            )
            if 200 <= resp.status_code < 300:
                return True
            if resp.status_code == 429:
                self._handle_429_response(
                    resp, endpoint=f"POST /api/v1/commands/{command_id}/ack"
                )
                return False
            logger.warning(
                "Gửi REST ACK cho command_id=%s thất bại (HTTP %s).",
                command_id,
                resp.status_code,
            )
            return False
        except (DeviceRevokedError, CertificatePinningError, ReEnrollmentRequiredError):
            raise
        except RateLimitedError as exc:
            self._record_rate_limit(
                exc.retry_after_sec,
                endpoint=f"POST /api/v1/commands/{command_id}/ack",
            )
            return False
        except Exception as exc:
            logger.warning(
                "Lỗi mạng khi gửi REST ACK cho command_id=%s: %s",
                command_id,
                exc,
            )
            return False

    def send_heartbeat(self) -> dict[str, Any]:
        """
        Thực hiện một chu kỳ Heartbeat (`POST /api/v1/heartbeat`):
        - Báo cáo trạng thái hiện tại, thời lượng sử dụng, `clock_skew_detected_sec` và `fail_open_active`.
        - Khi thành công:
          + Đối chiếu `server_time` với `local_time` để phát hiện chỉnh đồng hồ (`> ±120s`).
          + Cập nhật `last_sync_success` (`last_server_contact_ts`) vào SQLite và tắt `fail_open_active`.
          + Thực thi danh sách `pending_commands` (nếu có) qua `CommandDispatcher` và gửi
            `POST /api/v1/commands/{id}/ack`.
        - Khi lỗi mạng / 5xx:
          + Kiểm tra thời gian mất kết nối liên tục so với `last_sync_success`; nếu `> 345600s` (4 ngày)
            thì tự động bật `fail_open_active = True` và thông báo cho các Enforcer.
        """
        sync_state = self.storage.get_sync_state()
        local_now = int(self.wall_time_fn())
        policy_version = self._current_local_policy_version()

        device_id = self.auth_manager.device_id
        if not device_id:
            if hasattr(self.storage, "get_device_identity"):
                ident = self.storage.get_device_identity()
                if ident is not None:
                    device_id = str(ident[0])
            else:
                cfg = self.storage.get_device_config()
                if cfg is not None:
                    device_id = str(cfg["device_id"])

        quota_used_sec = (
            int(self.screentime.quota_used_sec)
            if self.screentime is not None
            and hasattr(self.screentime, "quota_used_sec")
            else int(sync_state.get("quota_used_sec") or 0)
        )
        group_used_sec = (
            dict(self.app_controller.group_used_sec)
            if self.app_controller is not None
            and hasattr(self.app_controller, "group_used_sec")
            else dict(sync_state.get("group_used_sec") or {})
        )
        status_str = self._resolve_agent_status(sync_state)

        request_body = {
            "device_id": device_id or "",
            "local_time": local_now,
            "policy_version": policy_version,
            "status": status_str,
            "quota_used_sec": quota_used_sec,
            "group_used_sec": group_used_sec,
            "tray_ui_alive": bool(self.tray_ui_alive),
            "clock_skew_detected_sec": int(self.clock_skew_detected_sec),
            "fail_open_active": bool(self.fail_open_active),
        }

        try:
            response = self.auth_manager.request(
                "POST",
                "/api/v1/heartbeat",
                content=json.dumps(request_body, ensure_ascii=False).encode("utf-8"),
            )
        except (DeviceRevokedError, CertificatePinningError, ReEnrollmentRequiredError):
            raise
        except RateLimitedError as exc:
            retry_after = self._record_rate_limit(
                exc.retry_after_sec, endpoint="POST /api/v1/heartbeat"
            )
            return {
                "ok": False,
                "offline": False,
                "rate_limited": True,
                "status_code": 429,
                "retry_after_sec": retry_after,
                "fail_open_active": self.fail_open_active,
                "clock_skew_detected": self.clock_skew_detected,
                "clock_skew_detected_sec": self.clock_skew_detected_sec,
                "trusted_time": self.get_trusted_time(),
            }
        except (httpx.HTTPError, AuthError, OSError) as exc:
            self.evaluate_fail_open_on_disconnect(now_ts=local_now)
            logger.warning("Heartbeat thất bại do lỗi kết nối mạng: %s", exc)
            return {
                "ok": False,
                "offline": True,
                "error": str(exc),
                "fail_open_active": self.fail_open_active,
                "clock_skew_detected": self.clock_skew_detected,
                "clock_skew_detected_sec": self.clock_skew_detected_sec,
                "trusted_time": self.get_trusted_time(),
            }

        if response.status_code == 429:
            retry_after = self._handle_429_response(
                response, endpoint="POST /api/v1/heartbeat"
            )
            return {
                "ok": False,
                "offline": False,
                "rate_limited": True,
                "status_code": 429,
                "retry_after_sec": retry_after,
                "fail_open_active": self.fail_open_active,
                "clock_skew_detected": self.clock_skew_detected,
                "clock_skew_detected_sec": self.clock_skew_detected_sec,
                "trusted_time": self.get_trusted_time(),
            }

        if response.status_code >= 500:
            self.evaluate_fail_open_on_disconnect(now_ts=local_now)
            logger.warning(
                "Heartbeat nhận lỗi máy chủ HTTP %s -> chuyển chế độ ngoại tuyến.",
                response.status_code,
            )
            return {
                "ok": False,
                "offline": True,
                "status_code": response.status_code,
                "fail_open_active": self.fail_open_active,
                "clock_skew_detected": self.clock_skew_detected,
                "clock_skew_detected_sec": self.clock_skew_detected_sec,
                "trusted_time": self.get_trusted_time(),
            }

        if response.status_code != 200:
            logger.error(
                "Heartbeat thất bại với mã HTTP %s.",
                response.status_code,
            )
            return {
                "ok": False,
                "offline": False,
                "status_code": response.status_code,
                "fail_open_active": self.fail_open_active,
                "clock_skew_detected": self.clock_skew_detected,
                "clock_skew_detected_sec": self.clock_skew_detected_sec,
                "trusted_time": self.get_trusted_time(),
            }

        data = response.json()
        server_time = int(data.get("server_time", local_now))
        latest_policy_version = int(
            data.get("latest_policy_version", policy_version)
        )
        self.last_seen_policy_version = latest_policy_version

        # 1. Đối chiếu đồng hồ hệ thống với server_time (M6)
        skew_sec = self._update_clock_skew(
            local_time=local_now,
            server_time=server_time,
        )
        if self.screentime is not None and hasattr(
            self.screentime, "sync_trusted_wall_clock"
        ):
            try:
                self.screentime.sync_trusted_wall_clock(server_time)
            except Exception as exc:
                logger.debug("Bỏ qua cập nhật mốc đồng hồ tin cậy cho ScreenTime: %s", exc)

        # 2. Ghi nhận mốc kết nối thành công mới nhất, tắt Fail-Open (M5) và đồng bộ tên bé / tạm nghỉ
        hb_child_name = data.get("child_name")
        hb_dev_disp = data.get("device_display_name")
        hb_pause_raw = data.get("pause_until")
        hb_pause_until = max(0, int(hb_pause_raw)) if hb_pause_raw is not None else None
        self.storage.update_sync_state(
            last_server_contact_ts=server_time,
            last_sync_success=server_time,
            fail_open_active=False,
            child_name=str(hb_child_name).strip() if isinstance(hb_child_name, str) else None,
            device_display_name=str(hb_dev_disp).strip() if isinstance(hb_dev_disp, str) else None,
            pause_until=hb_pause_until,
        )
        self._apply_fail_open_state(False)
        if hb_pause_until is not None:
            for enforcer in (self.screentime, self.app_controller, self.dns_proxy):
                if (
                    enforcer is not None
                    and hasattr(enforcer, "set_pause_until")
                    and hb_pause_until != getattr(enforcer, "pause_until", None)
                ):
                    enforcer.set_pause_until(hb_pause_until)

        # 3. Xử lý danh sách lệnh khẩn đính kèm trong Heartbeat (pending_commands)
        raw_commands = data.get("pending_commands")
        pending_commands = (
            list(raw_commands) if isinstance(raw_commands, list) else []
        )
        dispatched_results: list[dict[str, Any]] = []

        for cmd in pending_commands:
            if not isinstance(cmd, dict) or cmd.get("command_id") is None:
                continue
            dispatch_res = self.command_dispatcher.dispatch(cmd)
            ack_ok = self.ack_command_rest(
                dispatch_res.command_id,
                status=dispatch_res.status,
                executed_at=dispatch_res.executed_at,
                detail=dispatch_res.detail,
            )
            dispatched_results.append({
                "command_id": dispatch_res.command_id,
                "type": dispatch_res.cmd_type,
                "status": dispatch_res.status,
                "already_processed": dispatch_res.already_processed,
                "ack_sent": ack_ok,
            })

        return {
            "ok": True,
            "offline": False,
            "server_time": server_time,
            "local_time": local_now,
            "trusted_time": self.get_trusted_time(),
            "clock_skew_detected": self.clock_skew_detected,
            "clock_skew_detected_sec": skew_sec,
            "fail_open_active": self.fail_open_active,
            "local_policy_version": self._current_local_policy_version(),
            "latest_policy_version": latest_policy_version,
            "pending_commands": dispatched_results,
        }

    # -------------------------------------------------------------------------
    # 2. Tải, Xác thực HMAC-SHA256 & Nạp nóng Policy (GET /api/v1/policy)
    # -------------------------------------------------------------------------

    @staticmethod
    def compute_canonical_policy_hmac(
        policy_obj: dict[str, Any],
        policy_secret_hex: str,
    ) -> str:
        """
        Chuẩn hóa `policy_obj` sang Canonical JSON và tính chữ ký HMAC-SHA256
        khớp 100% quy ước tại Mục 1.4 của `docs/api_contract_v1.md`:
        `json.dumps(policy_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`
        """
        canonical_bytes = json.dumps(
            policy_obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

        secret_bytes = bytes.fromhex(policy_secret_hex.strip())
        return hmac.new(
            secret_bytes,
            canonical_bytes,
            hashlib.sha256,
        ).hexdigest()

    @classmethod
    def verify_canonical_policy_hmac(
        cls,
        policy_obj: dict[str, Any],
        policy_secret_hex: str,
        expected_signature: str,
    ) -> bool:
        """
        Kiểm tra chữ ký HMAC-SHA256 của `policy_obj` bằng `hmac.compare_digest`.
        """
        if (
            not isinstance(policy_obj, dict)
            or not isinstance(policy_secret_hex, str)
            or not policy_secret_hex.strip()
            or not isinstance(expected_signature, str)
            or not expected_signature.strip()
        ):
            return False
        try:
            computed = cls.compute_canonical_policy_hmac(
                policy_obj, policy_secret_hex
            )
        except ValueError:
            return False
        return hmac.compare_digest(
            computed.lower(),
            expected_signature.strip().lower(),
        )

    def _resolve_policy_secret(self) -> str:
        """Lấy `policy_secret` từ `AuthManager` (ưu tiên) hoặc từ `LocalStorage`."""
        secret = self.auth_manager.policy_secret
        if isinstance(secret, str) and secret.strip():
            return secret.strip()
        cfg = self.storage.get_device_config()
        if cfg is not None and isinstance(cfg.get("policy_secret"), str):
            return str(cfg["policy_secret"]).strip()
        raise AuthError("Không tìm thấy policy_secret để xác thực chữ ký HMAC-SHA256.")

    def sync_policy_if_needed(
        self,
        latest_policy_version: int | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Tải, xác thực chữ ký HMAC-SHA256 và nạp nóng chính sách mới từ `GET /api/v1/policy`:
        - Chỉ gọi `GET /api/v1/policy` khi `force=True` (ví dụ nhận lệnh khẩn `SYNC_POLICY`),
          hoặc khi `latest_policy_version` từ Server lớn hơn `policy_version` đang lưu trong `LocalStorage`
          (hoặc khi `LocalStorage` chưa có bất kỳ bản chính sách nào).
        - Nếu chữ ký HMAC-SHA256 không khớp: từ chối áp dụng, ghi log cảnh báo bảo mật và
          giữ nguyên chính sách cũ.
        - Nếu chữ ký hợp lệ: lưu vào `LocalStorage` và nạp nóng (hot-reload) thẳng vào
          `DnsProxy`, `AppController`, `ScreenTime`.
        """
        local_version = self._current_local_policy_version()
        target_version = (
            int(latest_policy_version)
            if latest_policy_version is not None
            else self.last_seen_policy_version
        )

        should_fetch = (
            bool(force)
            or local_version <= 0
            or (target_version is not None and int(target_version) > local_version)
        )
        if not should_fetch:
            return {
                "ok": True,
                "synced": False,
                "skipped": True,
                "hmac_valid": True,
                "policy_version": local_version,
            }

        try:
            response = self.auth_manager.request("GET", "/api/v1/policy")
        except (DeviceRevokedError, CertificatePinningError, ReEnrollmentRequiredError):
            raise
        except RateLimitedError as exc:
            retry_after = self._record_rate_limit(
                exc.retry_after_sec, endpoint="GET /api/v1/policy"
            )
            return {
                "ok": False,
                "synced": False,
                "rate_limited": True,
                "status_code": 429,
                "retry_after_sec": retry_after,
                "policy_version": local_version,
            }
        except (httpx.HTTPError, AuthError, OSError) as exc:
            logger.warning("Không thể tải Policy từ Server do lỗi mạng: %s", exc)
            return {
                "ok": False,
                "synced": False,
                "offline": True,
                "error": str(exc),
                "policy_version": local_version,
            }

        if response.status_code == 429:
            retry_after = self._handle_429_response(
                response, endpoint="GET /api/v1/policy"
            )
            return {
                "ok": False,
                "synced": False,
                "rate_limited": True,
                "status_code": 429,
                "retry_after_sec": retry_after,
                "policy_version": local_version,
            }

        if response.status_code != 200:
            logger.warning(
                "Tải Policy thất bại với mã HTTP %s.",
                response.status_code,
            )
            return {
                "ok": False,
                "synced": False,
                "status_code": response.status_code,
                "policy_version": local_version,
            }

        data = response.json()
        if not isinstance(data, dict):
            logger.error("Phản hồi GET /api/v1/policy không phải JSON object.")
            return {
                "ok": False,
                "synced": False,
                "hmac_valid": False,
                "policy_version": local_version,
            }

        policy_obj = data.get("policy")
        signature = str(data.get("signature") or "").strip()

        if not isinstance(policy_obj, dict) or not signature:
            logger.error(
                "Phản hồi GET /api/v1/policy thiếu trường 'policy' hoặc 'signature'."
            )
            return {
                "ok": False,
                "synced": False,
                "hmac_valid": False,
                "policy_version": local_version,
            }

        policy_secret = self._resolve_policy_secret()

        if not self.verify_canonical_policy_hmac(policy_obj, policy_secret, signature):
            logger.warning(
                "[CẢNH BÁO BẢO MẬT] Xác thực chữ ký HMAC-SHA256 của Policy thất bại! "
                "Từ chối nạp chính sách mới (version=%s) và giữ nguyên chính sách hiện tại (version=%s).",
                policy_obj.get("policy_version"),
                local_version,
            )
            return {
                "ok": False,
                "synced": False,
                "hmac_valid": False,
                "reason": "hmac_mismatch",
                "policy_version": local_version,
            }

        # Chữ ký hợp lệ -> Lưu vào SQLite policy_cache
        self.storage.save_policy(
            policy_obj=policy_obj,
            signature=signature,
            policy_secret_hex=policy_secret,
        )

        # Đồng bộ tên bé, tên hiển thị thiết bị & mốc tạm nghỉ từ Policy đã xác thực HMAC
        pol_child_name = policy_obj.get("child_name")
        pol_dev_disp = policy_obj.get("device_display_name")
        pol_pause_raw = policy_obj.get("pause_until")
        pol_pause_until = max(0, int(pol_pause_raw)) if pol_pause_raw is not None else None
        if isinstance(pol_child_name, str) or isinstance(pol_dev_disp, str) or pol_pause_until is not None:
            self.storage.update_sync_state(
                child_name=pol_child_name.strip() if isinstance(pol_child_name, str) else None,
                device_display_name=pol_dev_disp.strip() if isinstance(pol_dev_disp, str) else None,
                pause_until=pol_pause_until,
            )
            if pol_pause_until is not None:
                for enforcer in (self.screentime, self.app_controller, self.dns_proxy):
                    if (
                        enforcer is not None
                        and hasattr(enforcer, "set_pause_until")
                        and pol_pause_until != getattr(enforcer, "pause_until", None)
                    ):
                        enforcer.set_pause_until(pol_pause_until)

        # Cập nhật cấu hình ngưỡng lệch đồng hồ và số ngày fail-open từ Policy mới nếu có
        if policy_obj.get("clock_skew_threshold_sec") is not None:
            self.clock_skew_threshold_sec = max(
                1, int(policy_obj["clock_skew_threshold_sec"])
            )
        if policy_obj.get("offline_fail_open_days") is not None:
            self.fail_open_threshold_sec = max(
                1, int(policy_obj["offline_fail_open_days"]) * 86400
            )

        # Nạp nóng (Hot-reload) thẳng vào cả 3 bộ cưỡng chế thực tế
        if self.dns_proxy is not None and hasattr(self.dns_proxy, "reload_policy"):
            self.dns_proxy.reload_policy(policy_obj)
        if self.app_controller is not None and hasattr(
            self.app_controller, "reload_policy"
        ):
            self.app_controller.reload_policy(policy_obj)
        if self.screentime is not None and hasattr(self.screentime, "reload_policy"):
            self.screentime.reload_policy(policy_obj)

        new_version = int(policy_obj.get("policy_version", local_version))
        new_policy_id = int(policy_obj.get("policy_id", 1))
        self.last_seen_policy_version = max(
            self.last_seen_policy_version or 0, new_version
        )

        logger.info(
            "Đã xác thực HMAC-SHA256 và nạp nóng thành công Policy mới (policy_id=%s, version=%s).",
            new_policy_id,
            new_version,
        )
        result = {
            "ok": True,
            "synced": True,
            "hmac_valid": True,
            "policy_id": new_policy_id,
            "policy_version": new_version,
            "policy": policy_obj,
        }
        if self.on_policy_updated is not None:
            try:
                self.on_policy_updated(result)
            except Exception:
                logger.exception("Lỗi trong callback on_policy_updated.")
        return result

    # -------------------------------------------------------------------------
    # 3. Đẩy sự kiện theo lô (POST /api/v1/events/batch)
    # -------------------------------------------------------------------------

    @staticmethod
    def _sanitize_batch_events(
        events: list[dict[str, Any]],
        *,
        active_device_id: str | None = None,
        active_child_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """
        Đảm bảo mỗi sự kiện gửi lên Server tuân thủ nghiêm ngặt ràng buộc F3
        (Mục 2.5 Hợp đồng 1): đúng 7 trường (`ts`, `device_id`, `child_id`, `type`,
        `subject`, `duration_sec`, `policy_id`) và `type` thuộc 9 giá trị chuẩn.
        Tự động chuẩn hóa `device_id`/`child_id` placeholder (trước khi ghép đôi) sang
        định danh thật của thiết bị để tránh lỗi 403 kẹt hàng đợi.
        """
        placeholder_id = "0-00000000-0000-0000-0000-000000000000"
        clean_active_dev = (
            str(active_device_id).strip()
            if active_device_id and str(active_device_id).strip() != placeholder_id
            else None
        )
        clean_active_child = (
            int(active_child_id)
            if active_child_id is not None and int(active_child_id) > 0
            else None
        )
        sanitized: list[dict[str, Any]] = []
        for ev in events:
            raw_type = str(ev.get("type") or "").strip()
            mapped_type = (
                raw_type
                if raw_type in VALID_EVENT_TYPES
                else _EXTENDED_EVENT_TYPE_MAP.get(raw_type, "override_granted")
            )
            ev_dev_id = str(ev["device_id"]).strip()
            ev_child_id = int(ev["child_id"])
            if clean_active_dev and (not ev_dev_id or ev_dev_id == placeholder_id):
                ev_dev_id = clean_active_dev
                if clean_active_child is not None:
                    ev_child_id = clean_active_child
            sanitized.append({
                "ts": int(ev["ts"]),
                "device_id": ev_dev_id,
                "child_id": ev_child_id,
                "type": mapped_type,
                "subject": str(ev["subject"]),
                "duration_sec": max(0, int(ev.get("duration_sec", 0))),
                "policy_id": max(0, int(ev.get("policy_id", 0))),
            })
        return sanitized

    def flush_events(
        self,
        *,
        batch_limit: int = MAX_EVENTS_PER_BATCH,
        max_batches: int = 20,
    ) -> dict[str, Any]:
        """
        Đẩy các sự kiện chưa đồng bộ trong `LocalStorage` lên `POST /api/v1/events/batch`
        theo từng lô tối đa `200` sự kiện:
        - Đính kèm `idempotency_key` ổn định (`<first_seq_id>-<uuidv4>`) của từng lô.
        - Chỉ gọi `storage.mark_batch_synced(idempotency_key)` khi Server trả về HTTP 2xx.
        - Nếu gặp lỗi mạng hoặc HTTP 5xx -> dừng đẩy ngay và giữ nguyên lô chưa gửi trong SQLite
          để lần gọi `flush_events()` tiếp theo gửi lại với đúng `idempotency_key` đó.
        """
        effective_limit = max(1, min(MAX_EVENTS_PER_BATCH, int(batch_limit)))
        batches_sent = 0
        events_sent = 0
        batch_keys: list[str] = []
        batch_sizes: list[int] = []
        auth_dev_id = getattr(self.auth_manager, "device_id", None)
        auth_child_id = getattr(self.auth_manager, "child_id", None)
        rebound_attempted = False

        if (
            auth_dev_id
            and auth_child_id
            and int(auth_child_id) > 0
            and hasattr(self.storage, "rebind_unsynced_events")
        ):
            try:
                rebound_cnt = self.storage.rebind_unsynced_events(
                    str(auth_dev_id), int(auth_child_id)
                )
                if rebound_cnt > 0:
                    logger.info(
                        "Đã chuẩn hóa %d sự kiện chưa đồng bộ trước lúc ghép đôi về device_id=%s.",
                        rebound_cnt,
                        auth_dev_id,
                    )
            except Exception as exc:
                logger.warning("Không thể chuẩn hóa sự kiện trước khi đẩy lô: %s", exc)

        for _ in range(max(1, int(max_batches))):
            batch = self.storage.get_unsynced_batch(limit=effective_limit)
            if batch is None:
                break

            idempotency_key, raw_events = batch
            if not raw_events:
                break

            events_payload = self._sanitize_batch_events(
                raw_events,
                active_device_id=str(auth_dev_id) if auth_dev_id else None,
                active_child_id=int(auth_child_id) if auth_child_id else None,
            )
            request_body = {
                "idempotency_key": idempotency_key,
                "events": events_payload,
            }

            try:
                response = self.auth_manager.request(
                    "POST",
                    "/api/v1/events/batch",
                    content=json.dumps(request_body, ensure_ascii=False).encode("utf-8"),
                )
            except (
                DeviceRevokedError,
                CertificatePinningError,
                ReEnrollmentRequiredError,
            ):
                raise
            except RateLimitedError as exc:
                retry_after = self._record_rate_limit(
                    exc.retry_after_sec, endpoint="POST /api/v1/events/batch"
                )
                return {
                    "ok": False,
                    "offline": False,
                    "rate_limited": True,
                    "status_code": 429,
                    "retry_after_sec": retry_after,
                    "batches_sent": batches_sent,
                    "events_sent": events_sent,
                    "batch_keys": batch_keys,
                    "batch_sizes": batch_sizes,
                    "pending_idempotency_key": idempotency_key,
                }
            except (httpx.HTTPError, AuthError, OSError) as exc:
                logger.warning(
                    "Lỗi mạng khi đẩy lô sự kiện (idempotency_key=%s, count=%d): %s. "
                    "Giữ nguyên trong SQLite để gửi lại ở nhịp sau.",
                    idempotency_key,
                    len(events_payload),
                    exc,
                )
                return {
                    "ok": False,
                    "offline": True,
                    "error": str(exc),
                    "batches_sent": batches_sent,
                    "events_sent": events_sent,
                    "batch_keys": batch_keys,
                    "batch_sizes": batch_sizes,
                    "pending_idempotency_key": idempotency_key,
                }

            if 200 <= response.status_code < 300:
                self.storage.mark_batch_synced(idempotency_key)
                batches_sent += 1
                events_sent += len(events_payload)
                batch_keys.append(idempotency_key)
                batch_sizes.append(len(events_payload))
                logger.info(
                    "Đã đồng bộ lô sự kiện thành công (idempotency_key=%s, events=%d).",
                    idempotency_key,
                    len(events_payload),
                )
                continue

            if response.status_code == 429:
                retry_after = self._handle_429_response(
                    response, endpoint="POST /api/v1/events/batch"
                )
                return {
                    "ok": False,
                    "offline": False,
                    "rate_limited": True,
                    "status_code": 429,
                    "retry_after_sec": retry_after,
                    "batches_sent": batches_sent,
                    "events_sent": events_sent,
                    "batch_keys": batch_keys,
                    "batch_sizes": batch_sizes,
                    "pending_idempotency_key": idempotency_key,
                }

            if (
                response.status_code == 403
                and not rebound_attempted
                and auth_dev_id
                and auth_child_id
                and int(auth_child_id) > 0
                and hasattr(self.storage, "rebind_unsynced_events")
            ):
                err_code = ""
                try:
                    err_body = response.json()
                    if isinstance(err_body, dict):
                        err_code = str(err_body.get("error_code") or "")
                except Exception:
                    err_code = ""
                if err_code in ("DEVICE_ID_MISMATCH", "CHILD_ID_MISMATCH"):
                    rebound_attempted = True
                    rebound_cnt = self.storage.rebind_unsynced_events(
                        str(auth_dev_id), int(auth_child_id)
                    )
                    logger.warning(
                        "Lô sự kiện (%s) bị từ chối %s -> đã chuẩn hóa %d dòng lệch định danh và thử đẩy lại.",
                        idempotency_key,
                        err_code,
                        rebound_cnt,
                    )
                    if rebound_cnt > 0:
                        continue

            # Lỗi HTTP 5xx hoặc 4xx -> KHÔNG đánh dấu đã gửi để bảo toàn tuyệt đối dữ liệu sự kiện
            logger.warning(
                "Đẩy lô sự kiện thất bại (HTTP %s, idempotency_key=%s). "
                "Giữ nguyên trong SQLite để thử lại ở nhịp sau.",
                response.status_code,
                idempotency_key,
            )
            return {
                "ok": False,
                "offline": response.status_code >= 500,
                "status_code": response.status_code,
                "batches_sent": batches_sent,
                "events_sent": events_sent,
                "batch_keys": batch_keys,
                "batch_sizes": batch_sizes,
                "pending_idempotency_key": idempotency_key,
            }

        return {
            "ok": True,
            "offline": False,
            "batches_sent": batches_sent,
            "events_sent": events_sent,
            "batch_keys": batch_keys,
            "batch_sizes": batch_sizes,
        }

    # -------------------------------------------------------------------------
    # Nhiệm vụ thưởng giờ 2 chiều & Báo cáo danh sách ứng dụng thân thiện
    # -------------------------------------------------------------------------

    def fetch_reward_tasks_result(self) -> dict[str, Any]:
        """Lấy danh sách nhiệm vụ thưởng giờ hiện tại của trẻ từ Server (trả rõ trạng thái lỗi)."""
        try:
            resp = self.auth_manager.request("GET", "/api/v1/device/tasks")
        except Exception as exc:
            logger.warning("Không thể tải danh sách nhiệm vụ thưởng giờ: %s", exc)
            return {
                "ok": False,
                "code": "SERVER_UNREACHABLE",
                "message": "Không thể kết nối máy chủ để tải danh sách nhiệm vụ.",
                "tasks": [],
            }
        try:
            body = resp.json()
        except Exception:
            body = {}
        if resp.status_code == 200 and isinstance(body, dict):
            tasks = body.get("tasks")
            if isinstance(tasks, list):
                return {"ok": True, "tasks": [t for t in tasks if isinstance(t, dict)]}
            logger.warning("Phản hồi /api/v1/device/tasks không chứa mảng 'tasks' hợp lệ.")
            return {
                "ok": False,
                "code": "INVALID_RESPONSE",
                "message": "Dữ liệu nhiệm vụ từ máy chủ không hợp lệ.",
                "tasks": [],
            }
        err_msg = (
            str(body.get("message"))
            if isinstance(body, dict) and body.get("message")
            else "Không thể tải danh sách nhiệm vụ từ máy chủ lúc này. Vui lòng thử lại sau."
        )
        err_code = str(body.get("error_code") or "HTTP_ERROR") if isinstance(body, dict) else "HTTP_ERROR"
        logger.warning("GET /api/v1/device/tasks thất bại (HTTP %s, code=%s): %s", resp.status_code, err_code, err_msg)
        return {"ok": False, "code": err_code, "message": err_msg, "tasks": []}

    def fetch_reward_tasks(self) -> list[dict[str, Any]]:
        """Lấy danh sách nhiệm vụ thưởng giờ hiện tại của trẻ từ Server."""
        res = self.fetch_reward_tasks_result()
        return list(res.get("tasks") or []) if res.get("ok") else []

    def mark_reward_task_done(self, task_id: int) -> dict[str, Any]:
        """Báo lên Server rằng bé đã hoàn thành nhiệm vụ (`PENDING -> CHILD_DONE`)."""
        resp = self.auth_manager.request(
            "POST",
            f"/api/v1/device/tasks/{int(task_id)}/child-done",
        )
        try:
            body = resp.json()
        except Exception:
            body = {}
        if resp.status_code == 200 and isinstance(body, dict):
            return {"ok": True, **body}
        err_msg = (
            str(body.get("message"))
            if isinstance(body, dict) and body.get("message")
            else "Không thể gửi báo cáo hoàn thành nhiệm vụ lúc này. Vui lòng thử lại sau."
        )
        err_code = str(body.get("error_code") or "HTTP_ERROR") if isinstance(body, dict) else "HTTP_ERROR"
        logger.warning("POST /api/v1/device/tasks/%s/child-done thất bại (HTTP %s): %s", task_id, resp.status_code, err_msg)
        return {"ok": False, "code": err_code, "message": err_msg}

    def report_observed_apps(self, apps: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Gửi danh sách ứng dụng người dùng đang mở / vừa dùng lên Server (chỉ đọc, không sửa policy)."""
        if apps is None:
            if self.app_controller is not None and hasattr(self.app_controller, "collect_user_apps"):
                apps = self.app_controller.collect_user_apps()
            else:
                apps = []
        try:
            resp = self.auth_manager.request(
                "POST",
                "/api/v1/device/apps",
                json={"apps": apps[:200]},
            )
            if resp.status_code == 200:
                return {"ok": True, "reported": len(apps[:200])}
            logger.warning("POST /api/v1/device/apps thất bại (HTTP %s).", resp.status_code)
            return {"ok": False, "status_code": resp.status_code}
        except Exception as exc:
            logger.warning("Không thể gửi danh sách ứng dụng lên Server: %s", exc)
            return {"ok": False, "error": str(exc)}

    # -------------------------------------------------------------------------
    # Chu kỳ đồng bộ tổng hợp 1 vòng (Heartbeat -> Policy -> Events)
    # -------------------------------------------------------------------------

    def sync_once(self, *, force_policy: bool = False) -> dict[str, Any]:
        """
        Thực hiện trọn vẹn 1 vòng đồng bộ:
        1. `send_heartbeat()`
        2. `sync_policy_if_needed(latest_policy_version, force=force_policy)`
        3. `flush_events()`
        Nếu bất kỳ bước nào gặp HTTP 429 (`rate_limited=True`), dừng ngay các bước kế tiếp
        trong chu kỳ và trả kèm `retry_after_sec` để vòng đồng bộ tạm hoãn đúng thời lượng.
        """
        hb_res = self.send_heartbeat()
        if hb_res.get("rate_limited"):
            retry_after = float(
                hb_res.get("retry_after_sec") or self.rate_limit_default_sec
            )
            return {
                "heartbeat": hb_res,
                "policy": {
                    "ok": False,
                    "synced": False,
                    "skipped": True,
                    "rate_limited": True,
                    "retry_after_sec": retry_after,
                    "policy_version": self._current_local_policy_version(),
                },
                "events": {
                    "ok": False,
                    "offline": False,
                    "rate_limited": True,
                    "retry_after_sec": retry_after,
                    "batches_sent": 0,
                    "events_sent": 0,
                },
                "rate_limited": True,
                "retry_after_sec": retry_after,
            }

        pol_res = self.sync_policy_if_needed(
            hb_res.get("latest_policy_version"),
            force=force_policy,
        )
        if pol_res.get("rate_limited"):
            retry_after = float(
                pol_res.get("retry_after_sec") or self.rate_limit_default_sec
            )
            return {
                "heartbeat": hb_res,
                "policy": pol_res,
                "events": {
                    "ok": False,
                    "offline": False,
                    "rate_limited": True,
                    "retry_after_sec": retry_after,
                    "batches_sent": 0,
                    "events_sent": 0,
                },
                "rate_limited": True,
                "retry_after_sec": retry_after,
            }

        ev_res = self.flush_events()
        try:
            if self.app_controller is not None:
                self.report_observed_apps()
        except Exception as exc:
            logger.debug("Bỏ qua lỗi gửi danh sách ứng dụng định kỳ: %s", exc)
        result: dict[str, Any] = {
            "heartbeat": hb_res,
            "policy": pol_res,
            "events": ev_res,
        }
        if ev_res.get("rate_limited"):
            result["rate_limited"] = True
            result["retry_after_sec"] = float(
                ev_res.get("retry_after_sec") or self.rate_limit_default_sec
            )
        return result
