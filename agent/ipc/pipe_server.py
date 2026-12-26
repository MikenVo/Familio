"""
Module Local IPC Server qua Windows Named Pipe (`\\\\.\\pipe\\FamilioAgent`) cho Familio Agent (Bước 5).

Tuân thủ 100% Hợp đồng giao tiếp nội bộ v2 (`docs/api_contract_v2.md`):
- Kênh truyền chính thức trên Windows: Named Pipe `\\\\.\\pipe\\FamilioAgent` (cho phép tùy chỉnh khi test).
- Đóng khung bản tin: NDJSON (Newline-Delimited JSON, UTF-8, kết thúc bằng `\\n`, tối đa 64 KB/bản tin).
- Bảo mật DACL chuẩn Windows (`build_pipe_security_attributes`):
  + `SYSTEM` (`WinLocalSystemSid`) & `Administrators` (`WinBuiltinAdministratorsSid`): `GENERIC_ALL`.
  + `Authenticated Users` (`WinAuthenticatedUserSid`): chỉ `GENERIC_READ | GENERIC_WRITE`
    (Tray UI chạy quyền User thường kết nối được tới Agent quyền Admin/SYSTEM mà không gặp Error 5,
    nhưng không có quyền chiếm quản trị pipe).
  + Bật cứng cờ `PIPE_REJECT_REMOTE_CLIENTS` để chặn tuyệt đối kết nối từ máy khác qua mạng LAN.
- I/O bất đồng bộ (`FILE_FLAG_OVERLAPPED` + `win32event`) để `stop()` / `Ctrl+C` thoát ngay < 1 giây,
  hỗ trợ nhiều phiên kết nối và tự phục hồi khi Tray UI ngắt kết nối đột ngột hoặc khởi động lại.
- Đấu dây thực tế (Dependency Injection) với `LocalStorage`, `ScreenTimeEnforcer`, `AppController`,
  `LocalDnsProxy` và `SyncClient`. Tuyệt đối không lộ `access_token`, `refresh_token`, `policy_secret`.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import json
import logging
import math
from pathlib import Path
import re
import socket
import sys
import threading
import time
from typing import Any
import uuid

import pywintypes
import win32con
import win32event
import win32file
import win32pipe
import win32security
import winerror

from agent.config import DB_PATH
from agent.enforcer.screentime import get_schedule_slot
from agent.storage.db import TZ_UTC7, LocalStorage

logger = logging.getLogger(__name__)

# Tên ống dẫn mặc định theo Hợp đồng 2 (Mục 2.1)
DEFAULT_PIPE_NAME: str = r"\\.\pipe\FamilioAgent"

# Giới hạn kích thước tối đa mỗi bản tin NDJSON theo Hợp đồng 2 (Mục 2.2): 64 KB
MAX_MESSAGE_BYTES: int = 64 * 1024
PIPE_BUFFER_SIZE: int = MAX_MESSAGE_BYTES
READ_CHUNK_SIZE: int = 4096

# Cờ chặn tuyệt đối kết nối từ xa qua mạng LAN (Windows Vista+)
PIPE_REJECT_REMOTE_CLIENTS: int = getattr(
    win32pipe, "PIPE_REJECT_REMOTE_CLIENTS", 0x00000008
)

# Chế độ mở ống dẫn chuẩn (hai chiều + I/O bất đồng bộ Overlapped)
DEFAULT_PIPE_OPEN_MODE: int = (
    win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
)

# Chế độ truyền gói tin chuẩn (byte-stream cho NDJSON + chặn máy từ xa qua LAN)
DEFAULT_PIPE_MODE: int = (
    win32pipe.PIPE_TYPE_BYTE
    | win32pipe.PIPE_READMODE_BYTE
    | win32pipe.PIPE_WAIT
    | PIPE_REJECT_REMOTE_CLIENTS
)

# Danh sách hành động được phép từ Tray UI:
# - 4 hành động cốt lõi chuẩn Hợp đồng 2 (Mục 3.1): get_status, request_extra_time, force_sync, ping
# - 2 bí danh tùy chọn tương thích ngược (Bước 8): report_activity / tray_heartbeat
# - Hành động ghép đôi thiết bị (ủy quyền Agent ghi DPAPI & nạp nóng phiên): enroll
ALLOWED_ACTIONS: frozenset[str] = frozenset({
    "get_status",
    "get_today_activity",
    "get_audit_logs",
    "get_reward_tasks",
    "mark_reward_task_done",
    "request_extra_time",
    "force_sync",
    "ping",
    "report_activity",
    "tray_heartbeat",
    "enroll",
    "verify_parent_password",
})

# Các hành động IPC có gọi HTTPS đồng bộ lên Server — được chuyển sang ThreadPoolExecutor riêng
# để không bao giờ chặn luồng đọc IPC xử lý get_status / ping / report_activity.
_SLOW_IPC_ACTIONS: frozenset[str] = frozenset({
    "enroll",
    "verify_parent_password",
    "get_audit_logs",
    "get_reward_tasks",
    "mark_reward_task_done",
    "complete_reward_task",
})

# Tập các hành động đặc quyền bị nghiêm cấm từ phía Tray UI -> trả mã lỗi FORBIDDEN
FORBIDDEN_ACTIONS: frozenset[str] = frozenset({
    "unlock",
    "unlock_screen",
    "unlock_workstation",
    "lock",
    "lock_screen",
    "lock_workstation",
    "stop_service",
    "stop_agent",
    "stop",
    "shutdown",
    "kill_agent",
    "disable",
    "disable_protection",
    "unblock",
    "unblock_app",
    "unblock_domain",
    "set_quota",
    "add_time",
    "change_policy",
    "update_policy",
    "reload_policy",
    "wipe_local_data",
    "bypass",
    "audio_mute",
    "audio_restore",
})

# Các loại sự kiện đẩy Agent -> Tray UI (Mục 4.2 Hợp đồng 2 + policy_updated, blocked_domain, device_revoked)
VALID_IPC_EVENT_TYPES: frozenset[str] = frozenset({
    "quota_warning",
    "lock_countdown",
    "group_warning",
    "app_blocked",
    "blocked_domain",
    "extra_time_result",
    "policy_updated",
    "device_revoked",
    "device_unlocked",
    "data_wiped",
    "pause_updated",
    "reward_task_created",
})

# Các sự kiện quan trọng được đệm tạm khi chưa có Tray UI kết nối và phát lại ngay khi reconnect
BUFFERED_IPC_EVENT_TYPES: frozenset[str] = frozenset({
    "device_unlocked",
    "extra_time_result",
    "policy_updated",
    "reward_task_created",
})
PENDING_EVENT_BUFFER_MAX: int = 20
PENDING_EVENT_TTL_SEC: float = 120.0

# Các lệnh ủy quyền Agent -> Tray UI (Mục 4.3 Hợp đồng 2)
VALID_IPC_COMMAND_ACTIONS: frozenset[str] = frozenset({
    "audio_mute",
    "audio_restore",
})

# Ràng buộc đầu vào & giới hạn tần suất (Mục 4.1 Hợp đồng 2)
EXTRA_TIME_MIN_MINUTES: int = 5
EXTRA_TIME_MAX_MINUTES: int = 120
EXTRA_TIME_MAX_REASON_LEN: int = 200
EXTRA_TIME_RATE_LIMIT_SEC: float = 60.0
FORCE_SYNC_RATE_LIMIT_SEC: float = 10.0
ENROLL_RATE_LIMIT_SEC: float = 3.0
_ENROLL_CODE_ALNUM_RE = re.compile(r"^[A-Z0-9]{8}$")

# Bảng mã lỗi chuẩn theo Mục 4.4 Hợp đồng 2
ERR_INVALID_JSON: str = "INVALID_JSON"
ERR_UNKNOWN_ACTION: str = "UNKNOWN_ACTION"
ERR_FORBIDDEN: str = "FORBIDDEN"
ERR_RATE_LIMITED: str = "RATE_LIMITED"
ERR_SERVER_UNREACHABLE: str = "SERVER_UNREACHABLE"
ERR_AUDIO_UNAVAILABLE: str = "AUDIO_UNAVAILABLE"
ERR_INTERNAL_ERROR: str = "INTERNAL_ERROR"

# Các mã lỗi Win32 thể hiện client đã đóng kết nối bình thường hoặc đột ngột
_DISCONNECT_WINERRORS: frozenset[int] = frozenset({
    winerror.ERROR_BROKEN_PIPE,
    winerror.ERROR_NO_DATA,
    winerror.ERROR_PIPE_NOT_CONNECTED,
    winerror.ERROR_OPERATION_ABORTED,
    winerror.ERROR_INVALID_HANDLE,
})

# Tên nhóm ứng dụng & danh mục web tiếng Việt thân thiện cho thông báo sự kiện
_GROUP_LABELS_VI: dict[str, str] = {
    "games": "Trò chơi",
    "creative": "Sáng tạo",
    "study": "Học tập",
}

_WEB_CATEGORY_LABELS_VI: dict[str, str] = {
    "social_media": "Mạng xã hội",
    "inappropriate": "Nội dung không phù hợp",
    "games": "Trò chơi",
    "entertainment": "Giải trí",
    "education": "Giáo dục",
    "uncategorized": "Chưa phân loại",
}


def build_pipe_security_attributes() -> Any:
    """
    Khởi tạo `SECURITY_ATTRIBUTES` + `SECURITY_DESCRIPTOR` + `DACL` chuẩn Windows cho Named Pipe:
    - `SYSTEM` (`WinLocalSystemSid`, S-1-5-18): `GENERIC_ALL`
    - `Administrators` (`WinBuiltinAdministratorsSid`, S-1-5-32-544): `GENERIC_ALL`
    - `Authenticated Users` (`WinAuthenticatedUserSid`, S-1-5-11): `GENERIC_READ | GENERIC_WRITE`

    Giải quyết bài toán lệch cấp quyền (Session 0 SYSTEM/Admin <-> Session 1 User thường):
    Tray UI chạy quyền User thường kết nối đọc/ghi được tới `\\\\.\\pipe\\FamilioAgent`
    mà không gặp `Access Denied (Error 5)`, đồng thời không có quyền chiếm quyền quản trị
    hoặc thay đổi ACL của ống dẫn.
    """
    sd = win32security.SECURITY_DESCRIPTOR()
    dacl = win32security.ACL()

    sid_system = win32security.CreateWellKnownSid(
        win32security.WinLocalSystemSid, None
    )
    sid_admins = win32security.CreateWellKnownSid(
        win32security.WinBuiltinAdministratorsSid, None
    )
    sid_auth_users = win32security.CreateWellKnownSid(
        win32security.WinAuthenticatedUserSid, None
    )

    dacl.AddAccessAllowedAce(
        win32security.ACL_REVISION,
        win32con.GENERIC_ALL,
        sid_system,
    )
    dacl.AddAccessAllowedAce(
        win32security.ACL_REVISION,
        win32con.GENERIC_ALL,
        sid_admins,
    )
    dacl.AddAccessAllowedAce(
        win32security.ACL_REVISION,
        win32con.GENERIC_READ | win32con.GENERIC_WRITE,
        sid_auth_users,
    )

    sd.SetSecurityDescriptorDacl(1, dacl, 0)

    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


def _to_utc7_datetime(value: datetime | float | int | None = None) -> datetime:
    """Chuyển đổi mốc thời gian về `datetime` có múi giờ UTC+7."""
    if value is None:
        return datetime.now(TZ_UTC7)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=TZ_UTC7)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=TZ_UTC7)
        return value.astimezone(TZ_UTC7)
    return datetime.now(TZ_UTC7)


def format_iso_utc7(value: datetime | float | int | None = None) -> str:
    """Định dạng thời gian chuẩn ISO-8601 theo múi giờ UTC+7 (không kèm microsecond)."""
    return _to_utc7_datetime(value).replace(microsecond=0).isoformat()


def encode_ndjson(message: dict[str, Any]) -> bytes:
    """Mã hóa dict sang một dòng NDJSON UTF-8 chuẩn Hợp đồng 2 (kết thúc bằng `\\n`)."""
    raw = json.dumps(
        message,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return (raw + "\n").encode("utf-8")


def _build_ok_response(req_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    """Tạo khung bản tin `response` thành công chuẩn Mục 4.1 Hợp đồng 2."""
    return {
        "kind": "response",
        "id": req_id,
        "ok": True,
        "payload": payload,
    }


def _build_error_response(
    req_id: Any,
    code: str,
    message: str,
) -> dict[str, Any]:
    """Tạo khung bản tin `response` lỗi chuẩn Mục 4.4 Hợp đồng 2."""
    return {
        "kind": "response",
        "id": req_id,
        "ok": False,
        "error": {
            "code": str(code),
            "message": str(message),
        },
    }


def _is_strict_int(value: Any) -> bool:
    """Kiểm tra kiểu int thuần (loại trừ bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_lock_reason(raw_reason: str) -> str:
    """Chuẩn hóa lý do khóa theo quy ước Mục 4.1 Hợp đồng 2."""
    clean = str(raw_reason or "").strip()
    if clean == "schedule_restricted":
        return "outside_schedule"
    return clean


def _compute_next_allowed_time(
    *,
    wall_dt: datetime,
    lock_active: bool,
    lock_reason: str,
    lock_remaining_sec: float,
    schedule_7x48: list[list[int]] | None,
) -> str | None:
    """
    Tính mốc thời gian dự kiến được sử dụng lại (`next_allowed_time`, ISO-8601 UTC+7 hoặc `None`)
    khi máy đang ở trạng thái khóa cưỡng chế.
    """
    if not lock_active:
        return None

    if lock_remaining_sec > 0.0:
        return format_iso_utc7(wall_dt + timedelta(seconds=float(lock_remaining_sec)))

    has_valid_schedule = (
        isinstance(schedule_7x48, list)
        and len(schedule_7x48) == 7
        and all(isinstance(row, list) and len(row) == 48 for row in schedule_7x48)
    )

    if lock_reason == "quota_exceeded":
        # Hết hạn mức ngày -> tìm ô 30 phút đầu tiên được phép từ 00:00 ngày hôm sau
        start_dt = (wall_dt + timedelta(days=1)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        if not has_valid_schedule:
            return format_iso_utc7(start_dt)
        for step in range(7 * 48):
            candidate = start_dt + timedelta(minutes=30 * step)
            wd, sl = get_schedule_slot(candidate)
            if schedule_7x48[wd][sl] == 1:  # type: ignore[index]
                return format_iso_utc7(candidate)
        return None

    if lock_reason in ("outside_schedule", "schedule_restricted") and has_valid_schedule:
        # Khóa ngoài khung giờ -> tìm ô 30 phút kế tiếp được phép trong lịch tuần 7x48
        base_minute = 30 if wall_dt.minute < 30 else 0
        base_dt = wall_dt.replace(minute=base_minute, second=0, microsecond=0)
        if wall_dt.minute >= 30:
            base_dt += timedelta(hours=1)
        for step in range(7 * 48):
            candidate = base_dt + timedelta(minutes=30 * step)
            wd, sl = get_schedule_slot(candidate)
            if schedule_7x48[wd][sl] == 1:  # type: ignore[index]
                return format_iso_utc7(candidate)
        return None

    return None


# Thời gian chờ ghi tối đa mặc định trên Named Pipe (ms) để broadcast_event không bao giờ treo
DEFAULT_WRITE_TIMEOUT_MS: int = 2000

_kernel32 = ctypes.windll.kernel32
_kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
_kernel32.CancelIoEx.restype = wintypes.BOOL


@dataclass
class _ClientSession:
    """
    Thông tin một phiên kết nối IPC Full-Duplex của Tray UI (Windows Named Pipe hoặc localhost TCP).
    Tách biệt hoàn toàn 2 cặp `OVERLAPPED` + `hEvent` (manual-reset) cho chiều Đọc và chiều Ghi:
    - Luồng đọc (`_handle_client_session`) chỉ dùng `read_ov` / `read_event_handle` và KHÔNG giữ khóa.
    - Hàm ghi (`_write_session_bytes`) chỉ dùng `write_ov` / `write_event_handle` dưới `write_lock`.
    """

    session_id: str
    pipe_handle: Any = None
    close_event_handle: Any = None
    read_ov: Any = None
    read_event_handle: Any = None
    write_ov: Any = None
    write_event_handle: Any = None
    tcp_sock: Any = None
    write_lock: threading.Lock = field(default_factory=threading.Lock)
    closed: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None


@dataclass
class _PendingCommand:
    """Trạng thái chờ phản hồi cho một lệnh ủy quyền Agent -> Tray UI (`command`)."""

    cmd_id: str
    event: threading.Event = field(default_factory=threading.Event)
    response: dict[str, Any] | None = None


class IpcPipeServer:
    """
    Máy chủ Local IPC qua Windows Named Pipe (`\\\\.\\pipe\\FamilioAgent`) dùng `pywin32`.

    - Hỗ trợ Dependency Injection đầy đủ với `LocalStorage`, `ScreenTimeEnforcer`,
      `AppController`, `LocalDnsProxy`, `SyncClient` (hoặc `EnforcerCoordinator`).
    - Dùng Overlapped I/O (`FILE_FLAG_OVERLAPPED` + `win32event`) để dừng sạch trong < 1s.
    - Bảo mật DACL chuẩn Windows (`SYSTEM`/`Administrators`: `GENERIC_ALL`,
      `Authenticated Users`: `GENERIC_READ | GENERIC_WRITE`) và cờ `PIPE_REJECT_REMOTE_CLIENTS`.
    """

    def __init__(
        self,
        *,
        pipe_name: str = DEFAULT_PIPE_NAME,
        storage: LocalStorage | None = None,
        screentime: Any = None,
        app_controller: Any = None,
        dns_proxy: Any = None,
        sync_client: Any = None,
        coordinator: Any = None,
        on_enroll: Callable[[str, str], dict[str, Any]] | None = None,
        on_verify_parent: Callable[[str, str, bool], dict[str, Any]] | None = None,
        on_get_audit_logs: Callable[[int], list[dict[str, Any]]] | None = None,
        tcp_address: tuple[str, int] | None = None,
        max_message_bytes: int = MAX_MESSAGE_BYTES,
        extra_time_cooldown_sec: float = EXTRA_TIME_RATE_LIMIT_SEC,
        force_sync_cooldown_sec: float = FORCE_SYNC_RATE_LIMIT_SEC,
        enroll_cooldown_sec: float = ENROLL_RATE_LIMIT_SEC,
        monotonic_fn: Callable[[], float] | None = None,
        wall_time_fn: Callable[[], datetime | float | int] | None = None,
        security_attributes: Any | None = None,
        auto_wire_enforcer_callbacks: bool = True,
    ) -> None:
        if not isinstance(pipe_name, str) or not pipe_name.strip():
            raise ValueError("pipe_name không được để trống.")

        self.pipe_name: str = pipe_name.strip()
        self.coordinator: Any = coordinator
        self.storage: LocalStorage | None = (
            storage
            if storage is not None
            else getattr(coordinator, "storage", None)
        )
        self.screentime: Any = (
            screentime
            if screentime is not None
            else getattr(coordinator, "screentime", None)
        )
        self.app_controller: Any = (
            app_controller
            if app_controller is not None
            else getattr(coordinator, "app_controller", None)
        )
        self.dns_proxy: Any = dns_proxy
        self.sync_client: Any = sync_client
        self.on_enroll: Callable[[str, str], dict[str, Any]] | None = on_enroll
        self.on_verify_parent: Callable[[str, str, bool], dict[str, Any]] | None = on_verify_parent
        self.on_get_audit_logs: Callable[[int], list[dict[str, Any]]] | None = on_get_audit_logs

        # Chế độ lắng nghe TCP cục bộ tùy chọn (CHỈ chấp nhận loopback 127.0.0.1)
        if tcp_address is not None:
            tcp_host, tcp_port = str(tcp_address[0]).strip(), int(tcp_address[1])
            if tcp_host not in ("127.0.0.1", "localhost"):
                raise ValueError(
                    f"IPC TCP chỉ được phép lắng nghe trên 127.0.0.1, từ chối: {tcp_host!r}"
                )
            self.tcp_address: tuple[str, int] | None = ("127.0.0.1", tcp_port)
        else:
            self.tcp_address = None
        self.tcp_bound_port: int | None = None

        self.max_message_bytes: int = max(256, int(max_message_bytes))
        self.extra_time_cooldown_sec: float = max(0.0, float(extra_time_cooldown_sec))
        self.force_sync_cooldown_sec: float = max(0.0, float(force_sync_cooldown_sec))
        self.enroll_cooldown_sec: float = max(0.0, float(enroll_cooldown_sec))

        self.monotonic_fn: Callable[[], float] = monotonic_fn or time.monotonic
        self.wall_time_fn: Callable[[], datetime | float | int] = (
            wall_time_fn or (lambda: datetime.now(TZ_UTC7))
        )

        # Cấu hình bảo mật DACL & chế độ pipe bắt buộc chặn kết nối mạng LAN
        self.security_attributes: Any = (
            security_attributes
            if security_attributes is not None
            else build_pipe_security_attributes()
        )
        self.pipe_open_mode: int = DEFAULT_PIPE_OPEN_MODE
        self.pipe_mode: int = DEFAULT_PIPE_MODE | PIPE_REJECT_REMOTE_CLIENTS

        # Giới hạn tần suất (Rate Limiting) cho request_extra_time (60s), force_sync (10s), enroll (3s)
        self._rate_lock = threading.Lock()
        self._last_extra_time_mono: float | None = None
        self._last_force_sync_mono: float | None = None
        self._last_enroll_mono: float | None = None

        # Quản lý vòng đời máy chủ, danh sách phiên client và các lệnh đang chờ phản hồi
        self._state_lock = threading.RLock()
        self._running: bool = False
        self._stop_threading_event = threading.Event()
        self._stop_event_handle: Any = None
        self._accept_thread: threading.Thread | None = None
        self._tcp_sock: socket.socket | None = None
        self._tcp_accept_thread: threading.Thread | None = None
        self._slow_executor: ThreadPoolExecutor | None = None
        self._sessions: dict[str, _ClientSession] = {}
        self._pending_commands: dict[str, _PendingCommand] = {}
        self._pending_events: list[tuple[float, bytes]] = []

        # Theo dõi hiện diện & báo cáo idle của Tray UI (thread-safe dưới self._state_lock)
        self._last_tray_seen_mono: float | None = None
        self._last_reported_idle_sec: float | None = None
        self._last_idle_report_mono: float | None = None
        self._last_extra_time_request_id: str | None = None
        self._domain_block_notify_dedup: dict[str, float] = {}

        if auto_wire_enforcer_callbacks:
            self.attach_enforcer_callbacks()

    # -------------------------------------------------------------------------
    # Thuộc tính trạng thái & Gắn callback đẩy sự kiện từ Enforcers
    # -------------------------------------------------------------------------

    @property
    def is_running(self) -> bool:
        """Trả về True nếu máy chủ Named Pipe đang lắng nghe."""
        with self._state_lock:
            return self._running

    @property
    def active_client_count(self) -> int:
        """Số lượng máy khách Tray UI đang kết nối hiện tại."""
        with self._state_lock:
            return len(self._sessions)

    @property
    def last_tray_seen_mono(self) -> float | None:
        """
        Mốc `monotonic()` gần nhất phát hiện Tray UI hiện diện (cập nhật liên tục
        khi có phiên đang kết nối, khi kết nối mới, nhận bản tin hoặc ngay lúc ngắt kết nối).
        """
        with self._state_lock:
            if self._sessions:
                self._last_tray_seen_mono = float(self.monotonic_fn())
            return self._last_tray_seen_mono

    @property
    def last_reported_idle_sec(self) -> float | None:
        """Giá trị `idle_sec` gần nhất do Tray UI báo cáo qua `report_activity`."""
        with self._state_lock:
            return self._last_reported_idle_sec

    @property
    def last_idle_report_mono(self) -> float | None:
        """Mốc `monotonic()` khi nhận báo cáo `report_activity` gần nhất từ Tray UI."""
        with self._state_lock:
            return self._last_idle_report_mono

    def _touch_tray_seen(self) -> float:
        """Cập nhật mốc `last_tray_seen_mono` một cách an toàn đa luồng."""
        now_m = float(self.monotonic_fn())
        with self._state_lock:
            self._last_tray_seen_mono = now_m
        return now_m

    def get_fresh_tray_idle_sec(self, max_age_sec: float = 15.0) -> float | None:
        """
        Trả về `last_reported_idle_sec + (now_mono - last_idle_report_mono)` nếu báo cáo
        hoạt động từ Tray UI còn tươi trong vòng `<= max_age_sec` giây; ngược lại trả `None`.
        """
        limit = max(0.0, float(max_age_sec))
        with self._state_lock:
            if (
                self._last_reported_idle_sec is None
                or self._last_idle_report_mono is None
            ):
                return None
            now_m = float(self.monotonic_fn())
            age = max(0.0, now_m - self._last_idle_report_mono)
            if age > limit:
                return None
            return max(0.0, float(self._last_reported_idle_sec) + age)

    def attach_enforcer_callbacks(self) -> None:
        """
        Gắn nối tiếp (chain) các callback của `ScreenTimeEnforcer` và `AppController`
        để tự động đẩy sự kiện `quota_warning`, `group_warning`, `app_blocked` sang Tray UI
        mà không làm mất các callback đã đăng ký trước đó.
        """
        if self.screentime is not None and not getattr(
            self.screentime, "_ipc_callbacks_attached", False
        ):
            orig_on_warning = getattr(self.screentime, "on_warning", None)

            def _chained_on_warning(threshold_sec: int, remaining_sec: int) -> None:
                if callable(orig_on_warning):
                    orig_on_warning(threshold_sec, remaining_sec)
                remaining_min = max(1, int(round(threshold_sec / 60.0)))
                self.push_quota_warning(remaining_min=remaining_min)

            self.screentime.on_warning = _chained_on_warning
            setattr(self.screentime, "_ipc_callbacks_attached", True)

        if self.app_controller is not None and not getattr(
            self.app_controller, "_ipc_callbacks_attached", False
        ):
            orig_on_group_warning = getattr(
                self.app_controller, "on_group_warning", None
            )
            orig_on_block = getattr(self.app_controller, "on_block", None)

            def _chained_on_group_warning(
                group_name: str,
                grace_sec: int,
                used_sec: int,
                limit_sec: int,
            ) -> None:
                if callable(orig_on_group_warning):
                    orig_on_group_warning(group_name, grace_sec, used_sec, limit_sec)
                self.push_group_warning(group=group_name, grace_sec=int(grace_sec))

            def _chained_on_block(block_ev: dict[str, Any]) -> None:
                if callable(orig_on_block):
                    orig_on_block(block_ev)
                app_name = str(
                    block_ev.get("app_name")
                    or block_ev.get("process_name")
                    or "unknown.exe"
                )
                reason = str(block_ev.get("reason") or "blacklist")
                group_name = block_ev.get("group")
                self.push_app_blocked(
                    app_name=app_name,
                    reason=reason,
                    group=str(group_name) if group_name else None,
                )

            self.app_controller.on_group_warning = _chained_on_group_warning
            self.app_controller.on_block = _chained_on_block
            setattr(self.app_controller, "_ipc_callbacks_attached", True)

        if self.dns_proxy is not None and not getattr(
            self.dns_proxy, "_ipc_callbacks_attached", False
        ):
            orig_on_decision = getattr(self.dns_proxy, "on_decision", None)

            def _chained_on_decision(decision: dict[str, Any]) -> None:
                if callable(orig_on_decision):
                    orig_on_decision(decision)
                if not isinstance(decision, dict):
                    return
                if str(decision.get("action") or "").upper() != "BLOCK":
                    return
                domain = str(
                    decision.get("subject") or decision.get("qname") or ""
                ).strip().lower()
                if not domain:
                    return
                now_m = float(self.monotonic_fn())
                with self._state_lock:
                    last_m = self._domain_block_notify_dedup.get(domain)
                    if last_m is not None and (now_m - last_m) < 5.0:
                        return
                    self._domain_block_notify_dedup[domain] = now_m
                    if len(self._domain_block_notify_dedup) > 256:
                        cutoff = now_m - 60.0
                        self._domain_block_notify_dedup = {
                            k: v
                            for k, v in self._domain_block_notify_dedup.items()
                            if v >= cutoff
                        }

                raw_reason = str(decision.get("reason") or "blocked_domain").strip()
                category: str | None = None
                if raw_reason.startswith("category:"):
                    cat_part = raw_reason[len("category:") :].strip()
                    category = cat_part.split(" ", 1)[0].strip() or None
                    reason_code = "blocked_category"
                else:
                    reason_code = "blocked_domain"
                self.push_domain_blocked(
                    domain=domain,
                    reason=reason_code,
                    category=category,
                )

            self.dns_proxy.on_decision = _chained_on_decision
            setattr(self.dns_proxy, "_ipc_callbacks_attached", True)

    # -------------------------------------------------------------------------
    # Vòng đời Named Pipe Server (`start` / `stop` không treo)
    # -------------------------------------------------------------------------

    def _create_pipe_instance(self) -> Any:
        """Tạo một thực thể Windows Named Pipe mới có DACL bảo mật và `PIPE_REJECT_REMOTE_CLIENTS`."""
        return win32pipe.CreateNamedPipe(
            self.pipe_name,
            self.pipe_open_mode,
            self.pipe_mode,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            self.security_attributes,
        )

    def start(self) -> None:
        """
        Khởi động máy chủ Named Pipe trên luồng nền.
        Thực thể ống dẫn đầu tiên được tạo đồng bộ ngay trong `start()` để đảm bảo
        ngay khi `start()` trả về, máy khách có thể kết nối tức thì mà không bị race condition.
        """
        with self._state_lock:
            if self._running:
                return

            self._stop_threading_event.clear()
            self._stop_event_handle = win32event.CreateEvent(None, True, False, None)
            try:
                initial_handle = self._create_pipe_instance()
            except Exception:
                self._safe_close_handle(self._stop_event_handle)
                self._stop_event_handle = None
                raise

            self._running = True
            self._slow_executor = ThreadPoolExecutor(
                max_workers=4,
                thread_name_prefix="FamilioIpcSlow",
            )
            pipe_leaf = self.pipe_name.rsplit("\\", 1)[-1]
            self._accept_thread = threading.Thread(
                target=self._accept_loop,
                args=(initial_handle,),
                name=f"FamilioIpcAccept-{pipe_leaf}",
                daemon=True,
            )
            self._accept_thread.start()

            if self.tcp_address is not None:
                tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tcp_sock.bind(self.tcp_address)
                tcp_sock.listen(16)
                tcp_sock.settimeout(0.25)
                self._tcp_sock = tcp_sock
                self.tcp_bound_port = int(tcp_sock.getsockname()[1])
                self._tcp_accept_thread = threading.Thread(
                    target=self._tcp_accept_loop,
                    args=(tcp_sock,),
                    name=f"FamilioIpcTcpAccept-{self.tcp_bound_port}",
                    daemon=True,
                )
                self._tcp_accept_thread.start()
                logger.info(
                    "Đã bật thêm kênh IPC TCP cục bộ 127.0.0.1:%d (loopback-only).",
                    self.tcp_bound_port,
                )

            logger.info(
                "Đã khởi động IpcPipeServer tại %s (PIPE_REJECT_REMOTE_CLIENTS=True, max_msg=%dB).",
                self.pipe_name,
                self.max_message_bytes,
            )

    def stop(self, timeout: float = 2.0) -> None:
        """
        Dừng gọn máy chủ Named Pipe (và kênh TCP loopback nếu bật) và đóng toàn bộ phiên kết nối.
        Sử dụng `win32event.SetEvent` để đánh thức tức thì `ConnectNamedPipe` và `ReadFile`,
        đảm bảo thoát sạch trong < 1 giây mà không treo vô hạn.
        """
        with self._state_lock:
            if not self._running and self._accept_thread is None and self._tcp_accept_thread is None:
                return
            self._running = False
            self._stop_threading_event.set()
            stop_handle = self._stop_event_handle
            accept_thread = self._accept_thread
            tcp_sock = self._tcp_sock
            tcp_accept_thread = self._tcp_accept_thread
            slow_executor = self._slow_executor
            self._slow_executor = None
            sessions_snapshot = list(self._sessions.values())
            pending_snapshot = list(self._pending_commands.values())

        if slow_executor is not None:
            try:
                slow_executor.shutdown(wait=False, cancel_futures=True)
            except Exception as exc:
                logger.warning("Lỗi khi đóng ThreadPoolExecutor IPC: %s", exc)

        if tcp_sock is not None:
            try:
                tcp_sock.close()
            except OSError:
                pass

        # Đánh thức toàn bộ pending WaitForMultipleObjects (accept + mọi client đang đọc/ghi)
        if stop_handle is not None:
            try:
                win32event.SetEvent(stop_handle)
            except pywintypes.error:
                pass

        for sess in sessions_snapshot:
            sess.closed.set()
            if sess.close_event_handle is not None:
                try:
                    win32event.SetEvent(sess.close_event_handle)
                except pywintypes.error:
                    pass
            if sess.tcp_sock is not None:
                try:
                    sess.tcp_sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sess.tcp_sock.close()
                except OSError:
                    pass

        for pending in pending_snapshot:
            pending.event.set()

        deadline = time.monotonic() + max(0.2, float(timeout))

        if accept_thread is not None and accept_thread is not threading.current_thread():
            remaining = max(0.05, deadline - time.monotonic())
            accept_thread.join(timeout=remaining)

        if tcp_accept_thread is not None and tcp_accept_thread is not threading.current_thread():
            remaining = max(0.05, deadline - time.monotonic())
            tcp_accept_thread.join(timeout=remaining)

        for sess in sessions_snapshot:
            t = sess.thread
            if t is not None and t is not threading.current_thread():
                remaining = max(0.05, deadline - time.monotonic())
                t.join(timeout=remaining)

        with self._state_lock:
            self._accept_thread = None
            self._tcp_accept_thread = None
            self._tcp_sock = None
            self.tcp_bound_port = None
            self._sessions.clear()
            self._pending_commands.clear()
            if self._stop_event_handle is not None:
                self._safe_close_handle(self._stop_event_handle)
                self._stop_event_handle = None

        logger.info("Đã dừng gọn IpcPipeServer (%s).", self.pipe_name)

    def __enter__(self) -> IpcPipeServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    @staticmethod
    def _safe_close_handle(handle: Any) -> None:
        if handle is None:
            return
        try:
            win32file.CloseHandle(handle)
        except Exception:
            pass

    @staticmethod
    def _cancel_and_drain_overlapped(
        pipe_handle: Any,
        ov: Any,
        *,
        cancel_all_threads: bool = False,
    ) -> None:
        """Hủy I/O bất đồng bộ đang chờ và chờ kernel hoàn tất an toàn trước khi giải phóng OVERLAPPED."""
        try:
            if cancel_all_threads:
                _kernel32.CancelIoEx(int(pipe_handle), None)
            else:
                win32file.CancelIo(pipe_handle)
        except Exception:
            try:
                _kernel32.CancelIoEx(int(pipe_handle), None)
            except Exception:
                pass
        try:
            win32file.GetOverlappedResult(pipe_handle, ov, True)
        except Exception:
            pass

    def _accept_loop(self, initial_pipe_handle: Any) -> None:
        """
        Vòng lặp chấp nhận kết nối máy khách bằng `ConnectNamedPipe` bất đồng bộ (Overlapped).
        Mỗi khi một client kết nối xong, đẩy sang luồng phiên riêng và tạo ngay thực thể pipe mới.
        """
        pipe_handle: Any = initial_pipe_handle
        stop_handle = self._stop_event_handle

        while not self._stop_threading_event.is_set():
            if pipe_handle is None:
                try:
                    pipe_handle = self._create_pipe_instance()
                except pywintypes.error as exc:
                    if self._stop_threading_event.is_set():
                        break
                    logger.warning(
                        "Lỗi CreateNamedPipe(%s): winerror=%s (%s). Thử lại sau 100ms.",
                        self.pipe_name,
                        exc.winerror,
                        exc.strerror,
                    )
                    self._stop_threading_event.wait(0.1)
                    continue

            connect_ov = pywintypes.OVERLAPPED()
            connect_ov.hEvent = win32event.CreateEvent(None, True, False, None)
            connected = False

            try:
                try:
                    rc = win32pipe.ConnectNamedPipe(pipe_handle, connect_ov)
                except pywintypes.error as exc:
                    rc = exc.winerror

                if rc == 0 or rc == winerror.ERROR_PIPE_CONNECTED:
                    connected = True
                elif rc == winerror.ERROR_IO_PENDING:
                    wait_rc = win32event.WaitForMultipleObjects(
                        [stop_handle, connect_ov.hEvent],
                        False,
                        win32event.INFINITE,
                    )
                    if wait_rc == win32event.WAIT_OBJECT_0:
                        # Nhận tín hiệu stop() -> hủy ConnectNamedPipe và thoát ngay
                        self._cancel_and_drain_overlapped(pipe_handle, connect_ov)
                        self._safe_close_handle(pipe_handle)
                        pipe_handle = None
                        break
                    if wait_rc == win32event.WAIT_OBJECT_0 + 1:
                        try:
                            win32file.GetOverlappedResult(pipe_handle, connect_ov, True)
                            connected = True
                        except pywintypes.error as exc:
                            if exc.winerror not in _DISCONNECT_WINERRORS:
                                logger.debug(
                                    "ConnectNamedPipe GetOverlappedResult lỗi: %s", exc
                                )
                elif rc in _DISCONNECT_WINERRORS:
                    connected = False
                else:
                    logger.warning(
                        "ConnectNamedPipe trả mã lỗi bất thường: %s", rc
                    )
            finally:
                self._safe_close_handle(connect_ov.hEvent)

            if self._stop_threading_event.is_set():
                if pipe_handle is not None:
                    self._safe_close_handle(pipe_handle)
                    pipe_handle = None
                break

            if connected:
                client_handle = pipe_handle
                pipe_handle = None
                self._spawn_client_session(client_handle)
            else:
                self._safe_close_handle(pipe_handle)
                pipe_handle = None

        if pipe_handle is not None:
            self._safe_close_handle(pipe_handle)

    def _spawn_client_session(self, pipe_handle: Any) -> None:
        """
        Đăng ký phiên kết nối mới với 2 cặp OVERLAPPED + hEvent (manual-reset) tách biệt
        hoàn toàn cho chiều Đọc và chiều Ghi theo chuẩn Full-Duplex Overlapped I/O của Windows.
        """
        session_id = f"cli-{uuid.uuid4().hex[:8]}"
        close_ev = win32event.CreateEvent(None, True, False, None)
        read_ev = win32event.CreateEvent(None, True, False, None)
        write_ev = win32event.CreateEvent(None, True, False, None)
        read_ov = pywintypes.OVERLAPPED()
        read_ov.hEvent = read_ev
        write_ov = pywintypes.OVERLAPPED()
        write_ov.hEvent = write_ev

        session = _ClientSession(
            session_id=session_id,
            pipe_handle=pipe_handle,
            close_event_handle=close_ev,
            read_ov=read_ov,
            read_event_handle=read_ev,
            write_ov=write_ov,
            write_event_handle=write_ev,
        )
        worker = threading.Thread(
            target=self._handle_client_session,
            args=(session,),
            name=f"FamilioIpcClient-{session_id}",
            daemon=True,
        )
        session.thread = worker

        with self._state_lock:
            if not self._running:
                self._safe_close_handle(read_ev)
                self._safe_close_handle(write_ev)
                self._safe_close_handle(close_ev)
                self._safe_close_handle(pipe_handle)
                return
            self._sessions[session_id] = session
            self._last_tray_seen_mono = float(self.monotonic_fn())

        worker.start()

    def _tcp_accept_loop(self, server_sock: socket.socket) -> None:
        """Vòng lặp chấp nhận kết nối TCP loopback (127.0.0.1-only) cho môi trường không có quyền Admin."""
        while not self._stop_threading_event.is_set():
            try:
                conn, peer = server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            peer_host = str(peer[0]) if peer else ""
            if peer_host not in ("127.0.0.1", "::1"):
                try:
                    conn.close()
                except OSError:
                    pass
                continue

            self._spawn_tcp_client_session(conn)

    def _spawn_tcp_client_session(self, conn: socket.socket) -> None:
        """Đăng ký một phiên Tray UI kết nối qua TCP loopback, dùng chung logic NDJSON với Named Pipe."""
        session_id = f"tcp-{uuid.uuid4().hex[:8]}"
        conn.settimeout(0.25)
        session = _ClientSession(
            session_id=session_id,
            tcp_sock=conn,
        )
        worker = threading.Thread(
            target=self._handle_tcp_client_session,
            args=(session,),
            name=f"FamilioIpcTcpClient-{session_id}",
            daemon=True,
        )
        session.thread = worker

        with self._state_lock:
            if not self._running:
                try:
                    conn.close()
                except OSError:
                    pass
                return
            self._sessions[session_id] = session
            self._last_tray_seen_mono = float(self.monotonic_fn())

        worker.start()

    def _handle_tcp_client_session(self, session: _ClientSession) -> None:
        """Vòng lặp đọc NDJSON cho phiên TCP loopback (tương đương `_handle_client_session`)."""
        sock = session.tcp_sock
        recv_buf = bytearray()
        self._replay_pending_events(session)
        try:
            while not self._stop_threading_event.is_set() and not session.closed.is_set():
                try:
                    chunk = sock.recv(READ_CHUNK_SIZE)
                except socket.timeout:
                    continue
                except OSError:
                    break

                if not chunk:
                    break

                recv_buf.extend(chunk)
                should_close_session = False

                while True:
                    nl_pos = recv_buf.find(b"\n")
                    if nl_pos == -1:
                        break
                    line_total_bytes = nl_pos + 1
                    raw_line = bytes(recv_buf[:nl_pos])
                    del recv_buf[:line_total_bytes]

                    if line_total_bytes > self.max_message_bytes:
                        err_resp = _build_error_response(
                            None,
                            ERR_INVALID_JSON,
                            f"Bản tin vượt quá giới hạn tối đa {self.max_message_bytes} byte (64 KB).",
                        )
                        self._send_json(session, err_resp)
                        should_close_session = True
                        break

                    if raw_line.endswith(b"\r"):
                        raw_line = raw_line[:-1]
                    if not raw_line.strip():
                        continue

                    if not self._dispatch_raw_line_for_session(session, raw_line):
                        should_close_session = True
                        break

                if should_close_session:
                    break

                if len(recv_buf) > self.max_message_bytes:
                    err_resp = _build_error_response(
                        None,
                        ERR_INVALID_JSON,
                        f"Bản tin vượt quá giới hạn tối đa {self.max_message_bytes} byte (64 KB).",
                    )
                    self._send_json(session, err_resp)
                    recv_buf.clear()
                    break
        finally:
            session.closed.set()
            with self._state_lock:
                self._sessions.pop(session.session_id, None)
                self._last_tray_seen_mono = float(self.monotonic_fn())
            with session.write_lock:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass

    def _write_session_bytes(
        self,
        session: _ClientSession,
        data: bytes,
        *,
        timeout_ms: int = DEFAULT_WRITE_TIMEOUT_MS,
    ) -> bool:
        """
        Ghi nguyên tử một gói tin NDJSON sang phiên client (TCP loopback hoặc Named Pipe Overlapped I/O).
        """
        if session.closed.is_set() or self._stop_threading_event.is_set():
            return False

        if session.tcp_sock is not None:
            with session.write_lock:
                if session.closed.is_set() or self._stop_threading_event.is_set():
                    return False
                try:
                    session.tcp_sock.sendall(data)
                    return True
                except OSError:
                    session.closed.set()
                    return False

        stop_handle = self._stop_event_handle
        effective_timeout = max(100, int(timeout_ms))

        with session.write_lock:
            if session.closed.is_set() or self._stop_threading_event.is_set():
                return False

            write_ov = session.write_ov
            write_ev = session.write_event_handle
            view = memoryview(data)
            total_written = 0
            total_len = len(data)

            while total_written < total_len:
                win32event.ResetEvent(write_ev)
                try:
                    hr, written = win32file.WriteFile(
                        session.pipe_handle,
                        bytes(view[total_written:]),
                        write_ov,
                    )
                except pywintypes.error as exc:
                    if exc.winerror == winerror.ERROR_IO_PENDING:
                        hr = winerror.ERROR_IO_PENDING
                        written = 0
                    else:
                        return False

                if hr == winerror.ERROR_IO_PENDING:
                    wait_handles = [write_ev, session.close_event_handle]
                    if stop_handle is not None:
                        wait_handles.append(stop_handle)
                    wait_rc = win32event.WaitForMultipleObjects(
                        wait_handles,
                        False,
                        effective_timeout,
                    )
                    if wait_rc != win32event.WAIT_OBJECT_0:
                        self._cancel_and_drain_overlapped(
                            session.pipe_handle, write_ov
                        )
                        if wait_rc == win32event.WAIT_TIMEOUT:
                            # Client bị treo/không đọc buffer quá timeout -> đóng phiên an toàn
                            session.closed.set()
                            try:
                                win32event.SetEvent(session.close_event_handle)
                            except Exception:
                                pass
                        return False
                    try:
                        written = win32file.GetOverlappedResult(
                            session.pipe_handle, write_ov, True
                        )
                    except pywintypes.error:
                        return False
                elif written <= 0:
                    try:
                        written = win32file.GetOverlappedResult(
                            session.pipe_handle, write_ov, False
                        )
                    except pywintypes.error:
                        return False

                if written <= 0:
                    return False
                total_written += int(written)

            return True

    def _send_json(self, session: _ClientSession, message: dict[str, Any]) -> bool:
        """Mã hóa NDJSON và gửi sang phiên client."""
        try:
            encoded = encode_ndjson(message)
        except Exception:
            logger.exception("Lỗi mã hóa JSON phản hồi IPC.")
            return False
        return self._write_session_bytes(session, encoded)

    def _handle_client_session(self, session: _ClientSession) -> None:
        """
        Vòng lặp đọc NDJSON độc lập cho một phiên client (KHÔNG giữ bất kỳ Lock nào khi chờ đọc):
        - Sử dụng riêng `session.read_ov` + `session.read_event_handle` (manual-reset).
        - Hỗ trợ client ngắt kết nối đột ngột (không ném lỗi ra ngoài, không treo server).
        - Bảo vệ tràn bộ nhớ: bất kỳ dòng hoặc bộ đệm chưa có `\\n` nào vượt quá `max_message_bytes`
          (64 KB) sẽ nhận ngay phản hồi lỗi `INVALID_JSON` và đóng phiên đó gọn gàng.
        """
        stop_handle = self._stop_event_handle
        read_ov = session.read_ov
        read_ev = session.read_event_handle
        read_buf = win32file.AllocateReadBuffer(READ_CHUNK_SIZE)
        recv_buf = bytearray()
        self._replay_pending_events(session)

        try:
            while not self._stop_threading_event.is_set() and not session.closed.is_set():
                win32event.ResetEvent(read_ev)
                try:
                    hr, _data = win32file.ReadFile(
                        session.pipe_handle, read_buf, read_ov
                    )
                except pywintypes.error as exc:
                    if exc.winerror == winerror.ERROR_IO_PENDING:
                        hr = winerror.ERROR_IO_PENDING
                    elif exc.winerror in _DISCONNECT_WINERRORS:
                        break
                    else:
                        logger.debug(
                            "ReadFile phiên %s kết thúc với lỗi Win32 %s.",
                            session.session_id,
                            exc.winerror,
                        )
                        break

                if hr == winerror.ERROR_IO_PENDING:
                    wait_handles = [read_ev, session.close_event_handle]
                    if stop_handle is not None:
                        wait_handles.append(stop_handle)
                    wait_rc = win32event.WaitForMultipleObjects(
                        wait_handles,
                        False,
                        win32event.INFINITE,
                    )
                    if wait_rc != win32event.WAIT_OBJECT_0:
                        self._cancel_and_drain_overlapped(
                            session.pipe_handle, read_ov
                        )
                        break
                    try:
                        nbytes = win32file.GetOverlappedResult(
                            session.pipe_handle, read_ov, True
                        )
                    except pywintypes.error as exc:
                        if exc.winerror not in _DISCONNECT_WINERRORS:
                            logger.debug(
                                "GetOverlappedResult phiên %s lỗi Win32 %s.",
                                session.session_id,
                                exc.winerror,
                            )
                        break
                    chunk = bytes(read_buf[:nbytes])
                else:
                    try:
                        nbytes = win32file.GetOverlappedResult(
                            session.pipe_handle, read_ov, False
                        )
                    except pywintypes.error as exc:
                        if exc.winerror not in _DISCONNECT_WINERRORS:
                            logger.debug(
                                "GetOverlappedResult đồng bộ phiên %s lỗi Win32 %s.",
                                session.session_id,
                                exc.winerror,
                            )
                        break
                    chunk = bytes(read_buf[:nbytes])

                if not chunk:
                    break

                recv_buf.extend(chunk)
                should_close_session = False

                while True:
                    nl_pos = recv_buf.find(b"\n")
                    if nl_pos == -1:
                        break

                    # Độ dài thực tế của dòng NDJSON (bao gồm cả ký tự `\n`)
                    line_total_bytes = nl_pos + 1
                    raw_line = bytes(recv_buf[:nl_pos])
                    del recv_buf[:line_total_bytes]

                    if line_total_bytes > self.max_message_bytes:
                        err_resp = _build_error_response(
                            None,
                            ERR_INVALID_JSON,
                            f"Bản tin vượt quá giới hạn tối đa {self.max_message_bytes} byte (64 KB).",
                        )
                        self._send_json(session, err_resp)
                        should_close_session = True
                        break

                    if raw_line.endswith(b"\r"):
                        raw_line = raw_line[:-1]
                    if not raw_line.strip():
                        continue

                    if not self._dispatch_raw_line_for_session(session, raw_line):
                        should_close_session = True
                        break

                if should_close_session:
                    break

                # Chống tấn công tràn bộ nhớ khi client bơm > 64 KB mà không gửi '\n'
                if len(recv_buf) > self.max_message_bytes:
                    err_resp = _build_error_response(
                        None,
                        ERR_INVALID_JSON,
                        f"Bản tin vượt quá giới hạn tối đa {self.max_message_bytes} byte (64 KB).",
                    )
                    self._send_json(session, err_resp)
                    recv_buf.clear()
                    break
        finally:
            session.closed.set()
            try:
                win32event.SetEvent(session.close_event_handle)
            except Exception:
                pass
            with self._state_lock:
                self._sessions.pop(session.session_id, None)
                self._last_tray_seen_mono = float(self.monotonic_fn())
            # Chờ mọi thao tác ghi đang dở (nếu có) thoát xong rồi mới đóng handle an toàn
            with session.write_lock:
                try:
                    _kernel32.CancelIoEx(int(session.pipe_handle), None)
                except Exception:
                    pass
                try:
                    win32pipe.DisconnectNamedPipe(session.pipe_handle)
                except Exception:
                    pass
                self._safe_close_handle(session.pipe_handle)
                self._safe_close_handle(session.write_event_handle)
            self._safe_close_handle(session.read_event_handle)
            self._safe_close_handle(session.close_event_handle)

    # -------------------------------------------------------------------------
    # Phân tích & Điều phối bản tin NDJSON theo Hợp đồng 2
    # -------------------------------------------------------------------------

    def _dispatch_raw_line_for_session(
        self,
        session: _ClientSession,
        raw_line: bytes,
    ) -> bool:
        """
        Giải mã một dòng NDJSON và gửi phản hồi cho `session`:
        - Các hành động mạng chậm (`_SLOW_IPC_ACTIONS`) được đẩy sang `_slow_executor` (4 luồng)
          để không bao giờ chặn vòng lặp đọc các lệnh nhanh như `get_status`, `ping`, `report_activity`.
        - Mọi lệnh ghi lại trên `session` đều đồng bộ hóa qua `session.write_lock` trong `_write_session_bytes`.
        Trả về False nếu kênh ghi đã lỗi và cần đóng phiên, ngược lại True.
        """
        if len(raw_line) > self.max_message_bytes:
            return self._send_json(
                session,
                _build_error_response(
                    None,
                    ERR_INVALID_JSON,
                    f"Bản tin vượt quá giới hạn tối đa {self.max_message_bytes} byte (64 KB).",
                ),
            )

        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            return self._send_json(
                session,
                _build_error_response(
                    None,
                    ERR_INVALID_JSON,
                    "Bản tin không đúng mã hóa UTF-8.",
                ),
            )

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return self._send_json(
                session,
                _build_error_response(
                    None,
                    ERR_INVALID_JSON,
                    "Bản tin sai cú pháp JSON.",
                ),
            )

        executor = self._slow_executor
        if (
            executor is not None
            and isinstance(parsed, dict)
            and str(parsed.get("kind") or "").strip() == "request"
            and str(parsed.get("action") or "").strip() in _SLOW_IPC_ACTIONS
        ):
            def _run_slow_request() -> None:
                if session.closed.is_set() or self._stop_threading_event.is_set():
                    return
                resp = self.handle_message_dict(parsed)
                if resp is not None and not session.closed.is_set():
                    self._send_json(session, resp)

            try:
                executor.submit(_run_slow_request)
                return True
            except RuntimeError:
                return False

        response_obj = self.handle_message_dict(parsed)
        if response_obj is not None:
            return self._send_json(session, response_obj)
        return True

    def _process_raw_line(self, raw_line: bytes) -> dict[str, Any] | None:
        """Giải mã UTF-8 + JSON một dòng NDJSON và điều phối xử lý."""
        if len(raw_line) > self.max_message_bytes:
            return _build_error_response(
                None,
                ERR_INVALID_JSON,
                f"Bản tin vượt quá giới hạn tối đa {self.max_message_bytes} byte (64 KB).",
            )

        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            return _build_error_response(
                None,
                ERR_INVALID_JSON,
                "Bản tin không đúng mã hóa UTF-8.",
            )

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return _build_error_response(
                None,
                ERR_INVALID_JSON,
                "Bản tin sai cú pháp JSON.",
            )

        return self.handle_message_dict(parsed)

    def handle_message_dict(self, message: Any) -> dict[str, Any] | None:
        """
        Xử lý một bản tin JSON đã giải mã từ Tray UI theo Hợp đồng 2:
        - `kind == "response"`: phản hồi của Tray UI cho lệnh `command` từ Agent (`audio_mute`, `audio_restore`).
        - `kind == "request"`: kiểm tra Allowlist 4 hành động (`get_status`, `request_extra_time`,
          `force_sync`, `ping`); từ chối mọi lệnh đặc quyền bằng `FORBIDDEN` và lệnh lạ bằng `UNKNOWN_ACTION`.
        - `kind` giả mạo (`command`, `event`): từ chối bằng `FORBIDDEN`.
        """
        if not isinstance(message, dict):
            return _build_error_response(
                None,
                ERR_INVALID_JSON,
                "Bản tin phải là một đối tượng JSON (JSON object).",
            )

        req_id = message.get("id")
        kind = message.get("kind")

        if not isinstance(kind, str) or not kind.strip():
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Thiếu trường bắt buộc 'kind'.",
            )

        kind_clean = kind.strip()

        # Tray UI phản hồi lại lệnh ủy quyền (audio_mute / audio_restore) từ Agent
        if kind_clean == "response":
            self._resolve_command_response(message)
            return None

        # Chống Tray UI giả mạo bản tin chiều Agent -> Tray UI
        if kind_clean in ("command", "event"):
            return _build_error_response(
                req_id,
                ERR_FORBIDDEN,
                f"Tray UI không được phép gửi bản tin loại '{kind_clean}'.",
            )

        if kind_clean != "request":
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                f"Giá trị 'kind' không hợp lệ: {kind_clean!r}.",
            )

        if not isinstance(req_id, str) or not req_id.strip():
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Thiếu trường bắt buộc 'id' dạng chuỗi không rỗng.",
            )

        action = message.get("action")
        if not isinstance(action, str) or not action.strip():
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Thiếu trường bắt buộc 'action'.",
            )

        action_clean = action.strip()
        payload = message.get("payload", {})
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Trường 'payload' phải là một đối tượng JSON.",
            )

        if action_clean not in ALLOWED_ACTIONS:
            if action_clean.lower() in FORBIDDEN_ACTIONS:
                return _build_error_response(
                    req_id,
                    ERR_FORBIDDEN,
                    f"Hành động '{action_clean}' không được phép thực hiện từ phía Tray UI.",
                )
            return _build_error_response(
                req_id,
                ERR_UNKNOWN_ACTION,
                f"Hành động '{action_clean}' không tồn tại trong Hợp đồng giao tiếp v2.",
            )

        try:
            self._touch_tray_seen()
            if action_clean == "ping":
                return self._handle_ping(req_id)
            if action_clean == "get_status":
                return self._handle_get_status(req_id)
            if action_clean == "get_today_activity":
                return self._handle_get_today_activity(req_id)
            if action_clean == "get_audit_logs":
                return self._handle_get_audit_logs(req_id, payload)
            if action_clean == "get_reward_tasks":
                return self._handle_get_reward_tasks(req_id)
            if action_clean == "mark_reward_task_done":
                return self._handle_mark_reward_task_done(req_id, payload)
            if action_clean == "request_extra_time":
                return self._handle_request_extra_time(req_id, payload)
            if action_clean == "force_sync":
                return self._handle_force_sync(req_id)
            if action_clean == "enroll":
                return self._handle_enroll(req_id, payload)
            if action_clean == "verify_parent_password":
                return self._handle_verify_parent_password(req_id, payload)
            if action_clean in ("report_activity", "tray_heartbeat"):
                return self._handle_report_activity(req_id, payload)
        except Exception as exc:
            logger.exception("Lỗi nội bộ khi xử lý hành động IPC '%s': %s", action_clean, exc)
            return _build_error_response(
                req_id,
                ERR_INTERNAL_ERROR,
                "Lỗi nội bộ không mong muốn khi xử lý yêu cầu.",
            )

        return _build_error_response(
            req_id,
            ERR_UNKNOWN_ACTION,
            f"Hành động '{action_clean}' không được hỗ trợ.",
        )

    # -------------------------------------------------------------------------
    # Xử lý chi tiết 4 hành động chuẩn Hợp đồng 2 (đấu dây thực tế)
    # -------------------------------------------------------------------------

    def _handle_ping(self, req_id: str) -> dict[str, Any]:
        """Xử lý `ping` (Mục 4.1.D Hợp đồng 2)."""
        return _build_ok_response(req_id, {"status": "alive"})

    def _handle_report_activity(
        self,
        req_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Xử lý lệnh tùy chọn `report_activity` (bí danh `tray_heartbeat`):
        Nhận `{"idle_sec": <float >= 0>}` từ Tray UI (Session 1+), kiểm tra hợp lệ
        (loại trừ bool, âm, NaN, Inf), cập nhật `last_reported_idle_sec`,
        `last_idle_report_mono` và `last_tray_seen_mono`.
        """
        raw_idle = payload.get("idle_sec")
        if (
            raw_idle is None
            or isinstance(raw_idle, bool)
            or not isinstance(raw_idle, (int, float))
        ):
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Trường 'idle_sec' phải là số thực không âm hợp lệ (>= 0).",
            )

        idle_val = float(raw_idle)
        if math.isnan(idle_val) or math.isinf(idle_val) or idle_val < 0.0:
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Trường 'idle_sec' phải là số hữu hạn không âm (>= 0).",
            )

        now_m = float(self.monotonic_fn())
        with self._state_lock:
            self._last_reported_idle_sec = idle_val
            self._last_idle_report_mono = now_m
            self._last_tray_seen_mono = now_m

        return _build_ok_response(
            req_id,
            {"accepted": True, "idle_sec": idle_val},
        )

    def _resolve_live_status_payload(self) -> dict[str, Any]:
        """
        Thu thập trạng thái tổng hợp thực tế từ `ScreenTimeEnforcer`, `AppController`,
        `LocalDnsProxy` và `LocalStorage` theo đúng 14 trường của Mục 4.1.A Hợp đồng 2.
        Tuyệt đối không bao gồm bất kỳ trường bí mật nào.
        """
        wall_dt = _to_utc7_datetime(self.wall_time_fn())
        sync_state: dict[str, Any] = (
            self.storage.get_sync_state() if self.storage is not None else {}
        )
        if self.storage is not None:
            if hasattr(self.storage, "get_device_identity"):
                paired = self.storage.get_device_identity() is not None
            else:
                dev_cfg = self.storage.get_device_config()
                paired = bool(dev_cfg is not None and not dev_cfg.get("is_revoked"))
        else:
            paired = False
        cached_policy_rec: dict[str, Any] | None = (
            self.storage.get_policy() if self.storage is not None else None
        )
        cached_policy: dict[str, Any] = (
            dict(cached_policy_rec["policy"])
            if cached_policy_rec and isinstance(cached_policy_rec.get("policy"), dict)
            else {}
        )
        has_policy: bool = bool(paired and cached_policy)

        # Khi chưa ghép đôi (không có device_config hoạt động): trả về trạng thái rỗng sạch
        # để Child Tray UI không bao giờ hiện hạn mức mặc định 2:00 / 2 giờ.
        if self.storage is not None and not paired:
            return {
                "paired": False,
                "has_policy": False,
                "quota_date": str(sync_state.get("quota_date") or wall_dt.strftime("%Y-%m-%d")),
                "daily_quota_sec": 0,
                "quota_used_sec": 0.0,
                "quota_remaining_sec": 0.0,
                "is_counting": False,
                "is_idle": False,
                "is_locked_screen": False,
                "fail_open_active": False,
                "pause_active": False,
                "pause_until": 0,
                "pause_remaining_sec": 0,
                "child_name": "",
                "device_display_name": "",
                "lock_active": False,
                "lock_remaining_sec": 0.0,
                "lock_reason": "",
                "next_allowed_time": None,
                "group_usage": {},
                "active_monitored_apps": [],
            }

        # 1. Dữ liệu từ ScreenTimeEnforcer (hoặc fallback từ LocalStorage)
        if self.screentime is not None:
            quota_date = str(
                getattr(self.screentime, "quota_date", None)
                or sync_state.get("quota_date")
                or wall_dt.strftime("%Y-%m-%d")
            )
            daily_quota_sec = int(self.screentime.daily_quota_sec)
            raw_used = getattr(
                self.screentime,
                "_quota_used_float",
                float(getattr(self.screentime, "quota_used_sec", 0)),
            )
            quota_used_sec = round(max(0.0, float(raw_used)), 2)
            quota_remaining_sec = round(max(0.0, float(daily_quota_sec) - quota_used_sec), 2)
            fail_open_active = bool(getattr(self.screentime, "fail_open_active", False))
            lock_active = bool(getattr(self.screentime, "lock_active", False))
            lock_remaining_sec = round(
                max(0.0, float(getattr(self.screentime, "lock_remaining_sec", 0.0))), 2
            )
            lock_reason = _normalize_lock_reason(
                str(getattr(self.screentime, "lock_reason", ""))
            )
            schedule_7x48 = getattr(self.screentime, "schedule_7x48", None)

            # Đọc trạng thái Idle & khóa màn hình thực tế từ Enforcer / Coordinator
            is_idle = False
            is_locked_screen = False
            try:
                idle_fn = getattr(self.screentime, "idle_sec_fn", None)
                if callable(idle_fn):
                    idle_limit = float(getattr(self.screentime, "idle_timeout_sec", 300))
                    raw_idle = idle_fn()
                    is_idle = (raw_idle is not None) and (float(raw_idle) >= idle_limit)
            except Exception:
                is_idle = bool(getattr(self.coordinator, "_last_is_idle", False))

            try:
                locked_fn = getattr(self.screentime, "is_locked_fn", None)
                if callable(locked_fn):
                    is_locked_screen = bool(locked_fn())
            except Exception:
                is_locked_screen = bool(
                    getattr(self.coordinator, "_last_is_locked_screen", False)
                )

            is_counting = bool(
                not lock_active and not is_locked_screen and not is_idle
            )
        else:
            quota_date = str(
                sync_state.get("quota_date") or wall_dt.strftime("%Y-%m-%d")
            )
            raw_quota_min = cached_policy.get("daily_quota_min", 0)
            if isinstance(raw_quota_min, dict):
                day_key = "weekend" if wall_dt.weekday() >= 5 else "weekday"
                base_min = float(raw_quota_min.get(day_key, 0))
            else:
                base_min = float(raw_quota_min or 0)
            bonus_sec = max(0, int(sync_state.get("bonus_quota_sec") or 0))
            daily_quota_sec = max(0, int(round(base_min * 60.0))) + bonus_sec
            quota_used_sec = round(max(0.0, float(sync_state.get("quota_used_sec") or 0)), 2)
            quota_remaining_sec = round(max(0.0, float(daily_quota_sec) - quota_used_sec), 2)
            fail_open_active = bool(sync_state.get("fail_open_active", False))
            lock_active = bool(sync_state.get("lock_active", False))
            lock_remaining_sec = round(
                max(0.0, float(sync_state.get("lock_remaining_sec") or 0.0)), 2
            )
            lock_reason = _normalize_lock_reason(str(sync_state.get("lock_reason") or ""))
            schedule_7x48 = cached_policy.get("schedule_7x48") or cached_policy.get(
                "weekly_schedule"
            )
            is_idle = False
            is_locked_screen = lock_active
            is_counting = not lock_active

        # Phản ánh đồng bộ trạng thái Fail-Open từ DnsProxy / AppController / SyncState
        if not fail_open_active:
            if self.dns_proxy is not None and bool(
                getattr(self.dns_proxy, "fail_open_active", False)
            ):
                fail_open_active = True
            elif self.app_controller is not None and bool(
                getattr(self.app_controller, "fail_open_active", False)
            ):
                fail_open_active = True
            elif bool(sync_state.get("fail_open_active", False)):
                fail_open_active = True

        # 2. Dữ liệu nhóm ứng dụng & tiến trình giám sát từ AppController (hoặc LocalStorage)
        group_usage: dict[str, dict[str, Any]] = {}
        active_monitored_apps: list[str] = []

        if self.app_controller is not None:
            for g_name, g_cfg in self.app_controller.group_budgets.items():
                raw_g_used = getattr(self.app_controller, "_group_used_float", {}).get(
                    g_name,
                    float(self.app_controller.get_group_used_sec(g_name)),
                )
                used_s = round(max(0.0, float(raw_g_used)), 2)
                limit_s = int(g_cfg.limit_sec) if g_cfg.limit_sec is not None else None
                rem_s = (
                    round(max(0.0, float(limit_s) - used_s), 2)
                    if limit_s is not None
                    else None
                )
                exhausted = g_name in getattr(
                    self.app_controller, "_group_exhausted_today", set()
                )
                group_usage[str(g_name)] = {
                    "used_sec": used_s,
                    "limit_sec": limit_s,
                    "remaining_sec": rem_s,
                    "exceeded": bool(
                        (limit_s is not None and used_s >= limit_s) or exhausted
                    ),
                    "kill_on_lock": bool(g_cfg.kill_on_lock),
                }

            seen_apps: set[str] = set()
            for app_info in getattr(
                self.app_controller, "_last_monitored_apps_summary", []
            ):
                app_name = str(
                    app_info.get("app_name") or app_info.get("process_name") or ""
                ).strip()
                if app_name and app_name not in seen_apps:
                    seen_apps.add(app_name)
                    active_monitored_apps.append(app_name)
        else:
            saved_groups = sync_state.get("group_used_sec")
            if isinstance(saved_groups, dict):
                for g_name, g_used in saved_groups.items():
                    used_s = round(max(0.0, float(g_used)), 2)
                    group_usage[str(g_name)] = {
                        "used_sec": used_s,
                        "limit_sec": 0,
                        "remaining_sec": 0.0,
                        "exceeded": False,
                        "kill_on_lock": str(g_name).lower() in ("games", "game", "gaming"),
                    }

        next_allowed_time = _compute_next_allowed_time(
            wall_dt=wall_dt,
            lock_active=lock_active,
            lock_reason=lock_reason,
            lock_remaining_sec=lock_remaining_sec,
            schedule_7x48=schedule_7x48,
        )

        now_utc_ts = int(wall_dt.timestamp())
        raw_pause_until = max(
            0,
            int(
                getattr(self.screentime, "pause_until", 0)
                if self.screentime is not None
                else (sync_state.get("pause_until") or 0)
            ),
        )
        pause_active = raw_pause_until > now_utc_ts
        pause_until = raw_pause_until if pause_active else 0
        pause_remaining_sec = max(0, pause_until - now_utc_ts) if pause_active else 0
        child_name = (
            str(sync_state.get("child_name") or "").strip()
            or str(cached_policy.get("child_name") or "").strip()
        )
        device_display_name = (
            str(sync_state.get("device_display_name") or "").strip()
            or str(cached_policy.get("device_display_name") or "").strip()
        )
        if pause_active:
            is_counting = False

        return {
            "paired": paired,
            "has_policy": has_policy,
            "quota_date": quota_date,
            "daily_quota_sec": daily_quota_sec,
            "quota_used_sec": quota_used_sec,
            "quota_remaining_sec": quota_remaining_sec,
            "is_counting": is_counting,
            "is_idle": is_idle,
            "is_locked_screen": is_locked_screen,
            "fail_open_active": fail_open_active,
            "pause_active": pause_active,
            "pause_until": pause_until,
            "pause_remaining_sec": pause_remaining_sec,
            "child_name": child_name,
            "device_display_name": device_display_name,
            "lock_active": lock_active,
            "lock_remaining_sec": lock_remaining_sec,
            "lock_reason": lock_reason,
            "next_allowed_time": next_allowed_time,
            "group_usage": group_usage,
            "active_monitored_apps": active_monitored_apps,
        }

    def _handle_get_status(self, req_id: str) -> dict[str, Any]:
        """Xử lý `get_status` (Mục 4.1.A Hợp đồng 2)."""
        payload = self._resolve_live_status_payload()
        return _build_ok_response(req_id, payload)

    def _handle_get_today_activity(self, req_id: str) -> dict[str, Any]:
        """
        Trả về dữ liệu hoạt động thật trong ngày của máy trẻ (ứng dụng, trang web đã truy cập/chặn,
        lịch tuần 7x48, hạn mức ngày thường/cuối tuần và phiên bản chính sách) phục vụ minh bạch F3.
        """
        wall_dt = _to_utc7_datetime(self.wall_time_fn())
        quota_date = str(
            getattr(self.screentime, "quota_date", None) or wall_dt.strftime("%Y-%m-%d")
        )
        summary = (
            self.storage.get_today_activity_summary(quota_date=quota_date)
            if self.storage is not None and hasattr(self.storage, "get_today_activity_summary")
            else {"quota_date": quota_date, "apps": [], "domains": []}
        )
        apps_list = summary.get("apps", [])
        if self.app_controller is not None and hasattr(self.app_controller, "get_live_today_activity_apps"):
            try:
                live_apps = self.app_controller.get_live_today_activity_apps()
                if live_apps:
                    apps_list = live_apps
            except Exception:
                pass
        policy_version = 0
        weekly_schedule = None
        daily_quota_min: dict[str, int] = {"weekday": 0, "weekend": 0}
        if self.storage is not None:
            cached = self.storage.get_policy()
            if cached is not None:
                policy_version = int(cached.get("policy_version") or 0)
                pol = cached.get("policy")
                if isinstance(pol, dict):
                    weekly_schedule = pol.get("weekly_schedule") or pol.get("schedule_7x48")
                    raw_q = pol.get("daily_quota_min")
                    if isinstance(raw_q, dict):
                        daily_quota_min = {
                            "weekday": int(raw_q.get("weekday", 0)),
                            "weekend": int(raw_q.get("weekend", 0)),
                        }
                    elif isinstance(raw_q, (int, float)):
                        daily_quota_min = {"weekday": int(raw_q), "weekend": int(raw_q)}
        if weekly_schedule is None and self.screentime is not None:
            weekly_schedule = getattr(self.screentime, "schedule_7x48", None)
        return _build_ok_response(
            req_id,
            {
                "quota_date": quota_date,
                "policy_version": policy_version,
                "daily_quota_min": daily_quota_min,
                "weekly_schedule": weekly_schedule,
                "apps": apps_list,
                "domains": summary.get("domains", []),
            },
        )

    def _handle_get_audit_logs(self, req_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Lấy nhật ký thay đổi thật (audit_logs) của trẻ từ Server thông qua Agent."""
        raw_limit = payload.get("limit", 50)
        limit = max(1, min(100, int(raw_limit))) if _is_strict_int(raw_limit) else 50
        if self.on_get_audit_logs is None:
            return _build_ok_response(req_id, {"audit_logs": []})
        try:
            logs = self.on_get_audit_logs(limit)
            return _build_ok_response(req_id, {"audit_logs": list(logs or [])})
        except Exception as exc:
            logger.warning("Không thể tải audit_logs từ Server qua IPC: %s", exc)
            return _build_error_response(
                req_id,
                ERR_SERVER_UNREACHABLE,
                "Chưa thể tải nhật ký thay đổi từ máy chủ.",
            )

    def _handle_verify_parent_password(
        self,
        req_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Xác thực mật khẩu phụ huynh thật qua Agent -> Server (POST /api/v1/device/verify-parent).
        Tuyệt đối không lưu hay in mật khẩu ra log.
        """
        raw_pwd = payload.get("password")
        raw_purpose = str(payload.get("purpose") or "manage").strip().lower()
        confirm_uninstall = bool(payload.get("confirm_uninstall", False))
        if not isinstance(raw_pwd, str) or not raw_pwd:
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Vui lòng nhập mật khẩu phụ huynh.",
            )
        if raw_purpose not in ("manage", "uninstall"):
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Mục đích xác thực không hợp lệ.",
            )
        if self.on_verify_parent is None:
            return _build_error_response(
                req_id,
                ERR_SERVER_UNREACHABLE,
                "Thiết bị chưa kết nối máy chủ để xác thực mật khẩu phụ huynh.",
            )
        try:
            res = self.on_verify_parent(raw_pwd, raw_purpose, confirm_uninstall)
        except Exception as exc:
            logger.warning("Xác thực phụ huynh qua IPC thất bại: %s", type(exc).__name__)
            return _build_error_response(
                req_id,
                ERR_SERVER_UNREACHABLE,
                "Không thể kết nối máy chủ để xác thực mật khẩu phụ huynh.",
            )
        if isinstance(res, dict) and res.get("ok"):
            return _build_ok_response(req_id, res)
        code = str(res.get("error_code") or ERR_FORBIDDEN) if isinstance(res, dict) else ERR_FORBIDDEN
        msg = str(res.get("message") or "Mật khẩu phụ huynh chưa đúng.") if isinstance(res, dict) else "Mật khẩu phụ huynh chưa đúng."
        err_frame = _build_error_response(req_id, code, msg)
        if isinstance(res, dict):
            if "attempts_left" in res:
                err_frame["error"]["attempts_left"] = res["attempts_left"]
            if "retry_after" in res:
                err_frame["error"]["retry_after"] = res["retry_after"]
        return err_frame

    def _resolve_device_identity_safe(self) -> tuple[str, int, int]:
        """Lấy `(device_id, child_id, policy_id)` không nhạy cảm từ `LocalStorage` / `ScreenTime`."""
        device_id = "0-00000000-0000-0000-0000-000000000000"
        child_id = 1
        policy_id = 0

        if self.storage is not None:
            try:
                if hasattr(self.storage, "get_device_identity"):
                    ident = self.storage.get_device_identity()
                    if ident is not None:
                        device_id = str(ident[0] or device_id)
                        child_id = max(1, int(ident[1] or child_id))
                else:
                    cfg = self.storage.get_device_config()
                    if cfg is not None:
                        device_id = str(cfg.get("device_id") or device_id)
                        child_id = max(1, int(cfg.get("child_id") or child_id))
            except Exception:
                pass
            try:
                pol = self.storage.get_policy()
                if pol is not None and pol.get("policy_id") is not None:
                    policy_id = max(0, int(pol["policy_id"]))
            except Exception:
                pass

        if policy_id == 0 and self.screentime is not None:
            policy_id = max(0, int(getattr(self.screentime, "policy_id", 0)))

        return device_id, child_id, policy_id

    def consume_last_extra_time_request_id(self) -> str | None:
        """Lấy và xóa `request_id` xin thêm giờ gần nhất để gắn vào sự kiện `extra_time_result`."""
        with self._state_lock:
            req_id = self._last_extra_time_request_id
            self._last_extra_time_request_id = None
            return req_id

    @staticmethod
    def _format_unlock_request_subject(
        request_id: str,
        requested_minutes: int,
        reason_clean: str,
        *,
        max_len: int = 120,
    ) -> str:
        """
        Định dạng trường `subject` của sự kiện `unlock_request` (giữ đúng 7 trường chuẩn F3):
        - Nếu có lý do (`reason_clean` không rỗng): `{request_id}:{requested_minutes}m:{clean_reason}`,
          loại bỏ ký tự xuống dòng/khoảng trắng thừa, khử `://` và cắt gọn tối đa `max_len` (~120) ký tự.
        - Nếu lý do rỗng: `{request_id}:{requested_minutes}m`.
        """
        prefix = f"{request_id}:{int(requested_minutes)}m"
        single_line_reason = " ".join(reason_clean.split()).replace("://", "_")
        if not single_line_reason:
            return prefix[:max_len]
        combined = f"{prefix}:{single_line_reason}"
        if len(combined) > max_len:
            return combined[:max_len].rstrip()
        return combined

    def _handle_request_extra_time(
        self,
        req_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Xử lý `request_extra_time` (Mục 4.1.B Hợp đồng 2):
        - Kiểm tra `requested_minutes` nguyên trong `[5, 120]` và `reason` chuỗi `<= 200` ký tự.
        - Giới hạn tần suất: tối đa 1 yêu cầu mỗi 60 giây (`RATE_LIMITED`).
        - Ghi sự kiện `unlock_request` vào `LocalStorage.event_queue` và chuyển tiếp qua `SyncClient`
          nếu đang gắn kết nối mạng.
        """
        requested_minutes = payload.get("requested_minutes")
        if not _is_strict_int(requested_minutes) or not (
            EXTRA_TIME_MIN_MINUTES <= requested_minutes <= EXTRA_TIME_MAX_MINUTES
        ):
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                f"Trường 'requested_minutes' phải là số nguyên trong khoảng "
                f"{EXTRA_TIME_MIN_MINUTES}..{EXTRA_TIME_MAX_MINUTES}.",
            )

        reason = payload.get("reason", "")
        if not isinstance(reason, str):
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Trường 'reason' phải là chuỗi ký tự.",
            )
        reason_clean = reason.strip()
        if len(reason_clean) > EXTRA_TIME_MAX_REASON_LEN:
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                f"Trường 'reason' không được vượt quá {EXTRA_TIME_MAX_REASON_LEN} ký tự.",
            )

        now_mono = float(self.monotonic_fn())
        with self._rate_lock:
            if (
                self._last_extra_time_mono is not None
                and (now_mono - self._last_extra_time_mono)
                < (self.extra_time_cooldown_sec - 1e-9)
            ):
                wait_sec = max(
                    1,
                    int(
                        round(
                            self.extra_time_cooldown_sec
                            - (now_mono - self._last_extra_time_mono)
                        )
                    ),
                )
                return _build_error_response(
                    req_id,
                    ERR_RATE_LIMITED,
                    f"Vui lòng chờ {wait_sec} giây trước khi gửi yêu cầu xin thêm giờ mới.",
                )

        request_id = f"ext-{uuid.uuid4().hex[:8]}"
        now_ts = (
            int(self.sync_client.get_trusted_time())
            if self.sync_client is not None
            and hasattr(self.sync_client, "get_trusted_time")
            else int(_to_utc7_datetime(self.wall_time_fn()).timestamp())
        )

        # Ghi nhận sự kiện unlock_request vào hàng đợi SQLite cục bộ (giữ đúng 7 trường chuẩn F3)
        subject_str = self._format_unlock_request_subject(
            request_id=request_id,
            requested_minutes=requested_minutes,
            reason_clean=reason_clean,
        )
        if self.storage is not None:
            device_id, child_id, policy_id = self._resolve_device_identity_safe()
            self.storage.enqueue_event(
                ts=max(0, now_ts),
                device_id=device_id,
                child_id=child_id,
                event_type="unlock_request",
                subject=subject_str,
                duration_sec=int(requested_minutes) * 60,
                policy_id=policy_id,
            )

        # Cập nhật ngay mốc rate-limit & request_id trước khi đẩy bất đồng bộ để chống gửi trùng
        with self._rate_lock:
            self._last_extra_time_mono = now_mono
        with self._state_lock:
            self._last_extra_time_request_id = request_id

        # Kích hoạt đẩy sự kiện bất đồng bộ ở luồng nền — tuyệt đối không chặn luồng đọc IPC
        if self.sync_client is not None and hasattr(self.sync_client, "flush_events"):
            sync_ref = self.sync_client

            def _bg_flush_extra_time() -> None:
                try:
                    sync_ref.flush_events(max_batches=20)
                except Exception as exc:
                    logger.warning(
                        "Không thể đẩy ngay yêu cầu xin thêm giờ (%s) lên Server (sẽ tự đồng bộ lại): %s",
                        request_id,
                        exc,
                    )

            threading.Thread(
                target=_bg_flush_extra_time,
                name=f"FamilioIpcFlush-{request_id}",
                daemon=True,
            ).start()

        return _build_ok_response(
            req_id,
            {
                "request_id": request_id,
                "status": "pending",
                "message": "Đã gửi yêu cầu tới phụ huynh. Vui lòng chờ phê duyệt.",
            },
        )

    def _handle_force_sync(self, req_id: str) -> dict[str, Any]:
        """
        Xử lý `force_sync` (Mục 4.1.C Hợp đồng 2):
        - Giới hạn tần suất: tối đa 1 lần mỗi 10 giây (`RATE_LIMITED`).
        - Kích hoạt `SyncClient.sync_policy_if_needed(force=True)` bất đồng bộ ở luồng nền
          để không bao giờ chặn luồng đọc IPC gây rớt Pipe khi mạng chậm; ở chế độ ngoại tuyến
          cục bộ (`sync_client is None`) thì nạp lại từ `LocalStorage`.
        """
        now_mono = float(self.monotonic_fn())
        with self._rate_lock:
            if (
                self._last_force_sync_mono is not None
                and (now_mono - self._last_force_sync_mono)
                < (self.force_sync_cooldown_sec - 1e-9)
            ):
                return _build_error_response(
                    req_id,
                    ERR_RATE_LIMITED,
                    "Vui lòng chờ 10 giây trước khi đồng bộ lại.",
                )
            self._last_force_sync_mono = now_mono

        local_version = 0
        local_policy_obj: dict[str, Any] | None = None
        if self.storage is not None:
            cached = self.storage.get_policy()
            if cached is not None:
                local_version = int(cached.get("policy_version") or 0)
                if isinstance(cached.get("policy"), dict):
                    local_policy_obj = dict(cached["policy"])

        if self.sync_client is not None:
            sync_ref = self.sync_client

            def _bg_force_sync() -> None:
                try:
                    res = sync_ref.sync_policy_if_needed(force=True)
                    policy_obj = res.get("policy") if isinstance(res, dict) else None
                    if isinstance(policy_obj, dict):
                        if (
                            self.dns_proxy is not None
                            and self.dns_proxy is not getattr(sync_ref, "dns_proxy", None)
                            and hasattr(self.dns_proxy, "reload_policy")
                        ):
                            self.dns_proxy.reload_policy(policy_obj)
                        if (
                            self.app_controller is not None
                            and self.app_controller
                            is not getattr(sync_ref, "app_controller", None)
                            and hasattr(self.app_controller, "reload_policy")
                        ):
                            self.app_controller.reload_policy(policy_obj)
                        if (
                            self.screentime is not None
                            and self.screentime
                            is not getattr(sync_ref, "screentime", None)
                            and hasattr(self.screentime, "reload_policy")
                        ):
                            self.screentime.reload_policy(policy_obj)
                except Exception as exc:
                    logger.warning("force_sync nền gặp lỗi khi gọi SyncClient: %s", exc)

            threading.Thread(
                target=_bg_force_sync,
                name="FamilioIpcForceSync",
                daemon=True,
            ).start()

            return _build_ok_response(
                req_id,
                {
                    "synced": True,
                    "policy_version": local_version,
                    "message": "Đang đồng bộ chính sách mới nhất từ máy chủ.",
                },
            )

        # Chế độ cục bộ (chưa đấu nối SyncClient tới Server): nạp lại policy từ LocalStorage
        for enf in (self.dns_proxy, self.app_controller, self.screentime):
            if enf is not None and hasattr(enf, "reload_policy"):
                enf.reload_policy(local_policy_obj)

        return _build_ok_response(
            req_id,
            {
                "synced": False,
                "policy_version": local_version,
                "message": "Đã nạp lại chính sách cục bộ (chưa kết nối máy chủ).",
            },
        )

    def _handle_enroll(
        self,
        req_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Xử lý `enroll`: Tray UI gửi địa chỉ máy chủ và mã ghép đôi 8 ký tự cho Agent.
        Chính tiến trình Agent (chạy quyền Admin/SYSTEM) gọi `AuthManager.enroll(...)`,
        lưu DPAPI + `device_config`, và khởi động nóng vòng đồng bộ/WebSocket mà
        TUYỆT ĐỐI không để Tray UI chạm tệp DPAPI hay nhận về token/policy_secret.
        """
        raw_url = payload.get("server_url")
        raw_code = payload.get("enroll_code")
        if not isinstance(raw_url, str) or not isinstance(raw_code, str):
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Thiếu hoặc sai kiểu dữ liệu cho 'server_url' / 'enroll_code'.",
            )
        clean_url = raw_url.strip().rstrip("/")
        if not (clean_url.startswith("https://") or clean_url.startswith("http://")):
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Địa chỉ máy chủ phải bắt đầu bằng https:// (hoặc http:// khi test cục bộ).",
            )
        alnum = re.sub(r"[^A-Za-z0-9]", "", raw_code.strip()).upper()
        if not _ENROLL_CODE_ALNUM_RE.match(alnum):
            return _build_error_response(
                req_id,
                ERR_INVALID_JSON,
                "Mã ghép đôi phải gồm đúng 8 ký tự chữ hoặc số (dạng XXXX-XXXX).",
            )
        clean_code = f"{alnum[:4]}-{alnum[4:]}"

        now_mono = float(self.monotonic_fn())
        with self._rate_lock:
            if (
                self._last_enroll_mono is not None
                and (now_mono - self._last_enroll_mono)
                < (self.enroll_cooldown_sec - 1e-9)
            ):
                wait_sec = max(
                    1,
                    int(round(self.enroll_cooldown_sec - (now_mono - self._last_enroll_mono))),
                )
                return _build_error_response(
                    req_id,
                    ERR_RATE_LIMITED,
                    f"Vui lòng chờ {wait_sec} giây trước khi thử ghép đôi lại.",
                )

        if self.on_enroll is None:
            return _build_error_response(
                req_id,
                ERR_INTERNAL_ERROR,
                "Agent chưa cấu hình luồng ghép đôi thiết bị qua IPC.",
            )

        with self._rate_lock:
            self._last_enroll_mono = now_mono

        try:
            res = self.on_enroll(clean_url, clean_code)
        except Exception as exc:
            exc_name = type(exc).__name__
            if exc_name == "RateLimitedError":
                return _build_error_response(
                    req_id,
                    ERR_RATE_LIMITED,
                    "Bạn đã thử ghép đôi quá nhiều lần. Vui lòng chờ một lát rồi thử lại.",
                )
            if (
                exc_name in ("CertificatePinningError", "ConnectError", "ConnectTimeout", "TimeoutException", "ReadTimeout", "RemoteProtocolError", "HTTPError")
                or isinstance(exc, (OSError, ConnectionError, TimeoutError))
            ):
                logger.warning("Ghép đôi qua IPC thất bại do kết nối/TLS: %s", exc)
                friendly_net_msg = (
                    "Không thể xác minh kết nối an toàn tới máy chủ gia đình. Vui lòng kiểm tra lại cấu hình mạng hoặc báo phụ huynh."
                    if exc_name == "CertificatePinningError"
                    else "Không thể kết nối tới máy chủ gia đình. Vui lòng kiểm tra địa chỉ máy chủ và kết nối mạng."
                )
                return _build_error_response(
                    req_id,
                    ERR_SERVER_UNREACHABLE,
                    friendly_net_msg,
                )
            if exc_name in ("AuthError", "DeviceRevokedError") or isinstance(exc, PermissionError):
                logger.warning("Ghép đôi qua IPC bị từ chối: %s", exc)
                friendly_auth_msg = (
                    "Thiết bị này đã bị phụ huynh gỡ khỏi tài khoản. Vui lòng tạo mã ghép đôi mới."
                    if exc_name == "DeviceRevokedError"
                    else "Mã ghép đôi không đúng hoặc đã hết hạn. Vui lòng kiểm tra lại mã trên ứng dụng phụ huynh."
                )
                return _build_error_response(
                    req_id,
                    ERR_FORBIDDEN,
                    friendly_auth_msg,
                )
            if isinstance(exc, ValueError):
                return _build_error_response(
                    req_id,
                    ERR_INVALID_JSON,
                    "Địa chỉ máy chủ hoặc mã ghép đôi chưa hợp lệ. Vui lòng kiểm tra lại.",
                )
            logger.warning("Lỗi nội bộ khi ghép đôi qua IPC: %s", exc)
            return _build_error_response(
                req_id,
                ERR_INTERNAL_ERROR,
                "Không thể ghép đôi thiết bị lúc này. Vui lòng thử lại sau.",
            )

        # Tuyệt đối chỉ trả về định danh không nhạy cảm (không lộ token/policy_secret)
        device_id = str(res.get("device_id", "")) if isinstance(res, dict) else ""
        child_id = int(res.get("child_id", 0)) if isinstance(res, dict) and res.get("child_id") is not None else 0
        child_name = str(res.get("child_name", "")) if isinstance(res, dict) else ""
        display_name = str(res.get("display_name", "")) if isinstance(res, dict) else ""
        return _build_ok_response(
            req_id,
            {
                "enrolled": True,
                "device_id": device_id,
                "child_id": child_id,
                "child_name": child_name,
                "display_name": display_name,
                "server_url": clean_url,
                "message": "Đã ghép đôi thiết bị thành công và kích hoạt đồng bộ máy chủ.",
            },
        )

    def _handle_get_reward_tasks(self, req_id: str) -> dict[str, Any]:
        """Lấy danh sách nhiệm vụ thưởng giờ hiện tại của trẻ qua SyncClient (trả lỗi rõ khi thất bại)."""
        if self.sync_client is None:
            return _build_error_response(
                req_id,
                ERR_SERVER_UNREACHABLE,
                "Chưa kết nối tới máy chủ gia đình.",
            )
        if hasattr(self.sync_client, "fetch_reward_tasks_result"):
            try:
                res = self.sync_client.fetch_reward_tasks_result()
            except Exception as exc:
                logger.warning("Không thể tải danh sách nhiệm vụ thưởng giờ qua IPC: %s", exc)
                return _build_error_response(
                    req_id,
                    ERR_SERVER_UNREACHABLE,
                    "Chưa thể tải danh sách nhiệm vụ từ máy chủ. Vui lòng thử lại sau.",
                )
            if not isinstance(res, dict) or not res.get("ok"):
                err_code = str(res.get("code") or ERR_SERVER_UNREACHABLE) if isinstance(res, dict) else ERR_SERVER_UNREACHABLE
                err_msg = (
                    str(res.get("message") or "Không thể tải danh sách nhiệm vụ từ máy chủ.")
                    if isinstance(res, dict)
                    else "Không thể tải danh sách nhiệm vụ từ máy chủ."
                )
                return _build_error_response(req_id, err_code, err_msg)
            raw_tasks = res.get("tasks")
            tasks = [dict(t) for t in raw_tasks if isinstance(t, dict)] if isinstance(raw_tasks, list) else []
            return _build_ok_response(req_id, {"tasks": tasks})

        if hasattr(self.sync_client, "fetch_reward_tasks"):
            try:
                raw_tasks = self.sync_client.fetch_reward_tasks()
                tasks = [dict(t) for t in raw_tasks if isinstance(t, dict)] if isinstance(raw_tasks, list) else []
                return _build_ok_response(req_id, {"tasks": tasks})
            except Exception as exc:
                logger.warning("Không thể tải danh sách nhiệm vụ thưởng giờ qua IPC: %s", exc)
                return _build_error_response(
                    req_id,
                    ERR_SERVER_UNREACHABLE,
                    "Chưa thể tải danh sách nhiệm vụ từ máy chủ. Vui lòng thử lại sau.",
                )

        return _build_error_response(
            req_id,
            ERR_SERVER_UNREACHABLE,
            "Chưa hỗ trợ đồng bộ nhiệm vụ thưởng giờ.",
        )

    def _handle_mark_reward_task_done(
        self,
        req_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Máy trẻ báo đã hoàn thành nhiệm vụ thưởng giờ (`PENDING -> CHILD_DONE`)."""
        raw_id = payload.get("task_id")
        if raw_id is None or isinstance(raw_id, bool):
            return _build_error_response(req_id, ERR_INVALID_JSON, "Thiếu mã nhiệm vụ hợp lệ.")
        try:
            task_id = int(raw_id)
        except (TypeError, ValueError):
            return _build_error_response(req_id, ERR_INVALID_JSON, "Mã nhiệm vụ không hợp lệ.")
        if task_id <= 0:
            return _build_error_response(req_id, ERR_INVALID_JSON, "Mã nhiệm vụ không hợp lệ.")
        if self.sync_client is None or not hasattr(self.sync_client, "mark_reward_task_done"):
            return _build_error_response(
                req_id,
                ERR_SERVER_UNREACHABLE,
                "Chưa kết nối tới máy chủ gia đình.",
            )
        try:
            res = self.sync_client.mark_reward_task_done(task_id)
        except Exception as exc:
            logger.warning("Không thể gửi báo cáo hoàn thành nhiệm vụ qua IPC: %s", exc)
            return _build_error_response(
                req_id,
                ERR_SERVER_UNREACHABLE,
                "Chưa thể gửi báo cáo hoàn thành nhiệm vụ lúc này. Vui lòng thử lại sau.",
            )
        if not res.get("ok"):
            return _build_error_response(
                req_id,
                str(res.get("code") or ERR_INTERNAL_ERROR),
                str(res.get("message") or "Không thể cập nhật trạng thái nhiệm vụ."),
            )
        return _build_ok_response(req_id, res)

    def push_reward_task_created(
        self,
        *,
        task_id: int,
        title: str,
        reward_min: int,
        message: str | None = None,
    ) -> int:
        """Đẩy thông báo có nhiệm vụ thưởng giờ mới từ ba mẹ sang Child Tray UI."""
        msg = (
            message
            if message is not None
            else f"Bố mẹ vừa giao nhiệm vụ mới: \"{title}\" (+{int(reward_min)} phút thưởng)."
        )
        return self.broadcast_event(
            "reward_task_created",
            {
                "task_id": int(task_id),
                "title": str(title),
                "reward_min": int(reward_min),
                "message": msg,
            },
        )

    # -------------------------------------------------------------------------
    # Đẩy sự kiện cảnh báo tức thời Agent -> Tray UI (`event`, Mục 4.2)
    # -------------------------------------------------------------------------

    def _replay_pending_events(self, session: _ClientSession) -> int:
        """Phát lại các sự kiện quan trọng còn hạn (TTL 120s) vừa được đệm khi Tray UI reconnect."""
        now_mono = float(self.monotonic_fn())
        with self._state_lock:
            if not self._pending_events:
                return 0
            valid_items = [
                (ts, data)
                for ts, data in self._pending_events
                if (now_mono - ts) <= PENDING_EVENT_TTL_SEC
            ]
            self._pending_events.clear()

        if not valid_items:
            return 0

        replayed = 0
        for idx, (ts, encoded) in enumerate(valid_items):
            if self._write_session_bytes(session, encoded):
                replayed += 1
            else:
                # Đưa lại phần chưa gửi được về đầu hàng đợi để phiên sau nhận
                with self._state_lock:
                    self._pending_events = valid_items[idx:] + self._pending_events
                    if len(self._pending_events) > PENDING_EVENT_BUFFER_MAX:
                        self._pending_events = self._pending_events[-PENDING_EVENT_BUFFER_MAX:]
                break
        return replayed

    def broadcast_event(
        self,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        """
        Chủ động đẩy một bản tin `event` chuẩn Mục 4.2 Hợp đồng 2 tới tất cả
        các phiên Tray UI đang kết nối. Nếu chưa có phiên nào kết nối và sự kiện thuộc
        nhóm quan trọng (`BUFFERED_IPC_EVENT_TYPES`), tự động đệm tạm (tối đa 20 sự kiện,
        TTL 120s) để phát lại ngay khi Tray UI reconnect.
        """
        clean_type = str(event_type).strip()
        if clean_type not in VALID_IPC_EVENT_TYPES:
            raise ValueError(
                f"Loại sự kiện IPC không hợp lệ: {clean_type!r}. "
                f"Chỉ chấp nhận: {sorted(VALID_IPC_EVENT_TYPES)}"
            )

        frame = {
            "kind": "event",
            "type": clean_type,
            "timestamp": format_iso_utc7(self.wall_time_fn()),
            "payload": dict(payload),
        }
        encoded = encode_ndjson(frame)

        with self._state_lock:
            sessions = list(self._sessions.values())

        delivered = 0
        for sess in sessions:
            if self._write_session_bytes(sess, encoded):
                delivered += 1

        if delivered == 0 and clean_type in BUFFERED_IPC_EVENT_TYPES:
            now_mono = float(self.monotonic_fn())
            with self._state_lock:
                self._pending_events = [
                    (ts, data)
                    for ts, data in self._pending_events
                    if (now_mono - ts) <= PENDING_EVENT_TTL_SEC
                ]
                self._pending_events.append((now_mono, encoded))
                if len(self._pending_events) > PENDING_EVENT_BUFFER_MAX:
                    self._pending_events = self._pending_events[-PENDING_EVENT_BUFFER_MAX:]
        return delivered

    def push_quota_warning(
        self,
        remaining_min: int,
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `quota_warning` (Mục 4.2.A Hợp đồng 2)."""
        mins = max(1, int(remaining_min))
        msg = (
            message
            if message is not None
            else f"Bạn chỉ còn {mins} phút sử dụng máy tính hôm nay. Hãy lưu lại bài làm."
        )
        return self.broadcast_event(
            "quota_warning",
            {"remaining_min": mins, "message": msg},
        )

    def push_lock_countdown(
        self,
        grace_sec: int,
        reason: str = "quota_exceeded",
        next_allowed_time: str | None = None,
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `lock_countdown` (Mục 4.2.B Hợp đồng 2) với lý do khóa chính xác."""
        clean_reason = _normalize_lock_reason(reason) or "quota_exceeded"
        sec = max(0, int(grace_sec))
        if message is not None:
            msg = message
        elif clean_reason == "outside_schedule":
            msg = (
                f"Hiện đang ngoài khung giờ cho phép. Máy sẽ tự động khóa sau {sec} giây."
                if sec > 0
                else "Hiện đang ngoài khung giờ cho phép. Máy đang được khóa."
            )
        elif clean_reason == "quota_exceeded":
            msg = (
                f"Đã hết thời gian sử dụng hôm nay. Máy sẽ tự động khóa sau {sec} giây."
                if sec > 0
                else "Đã hết thời gian sử dụng hôm nay. Máy đang được khóa."
            )
        elif clean_reason == "parent_lock":
            msg = (
                f"Phụ huynh đã yêu cầu khóa máy khẩn cấp. Máy sẽ khóa sau {sec} giây."
                if sec > 0
                else "Phụ huynh đã yêu cầu khóa máy khẩn cấp."
            )
        else:
            msg = (
                f"Máy sẽ tự động khóa sau {sec} giây ({clean_reason})."
                if sec > 0
                else f"Phụ huynh đã tạm khóa máy: {clean_reason}"
            )
        return self.broadcast_event(
            "lock_countdown",
            {
                "grace_sec": sec,
                "reason": clean_reason,
                "next_allowed_time": next_allowed_time,
                "message": msg,
            },
        )

    def push_device_unlocked(
        self,
        reason: str = "parent_unlock",
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `device_unlocked` khi phụ huynh gửi lệnh mở khóa máy."""
        clean_reason = str(reason or "parent_unlock").strip()
        msg = (
            message
            if message is not None
            else "Phụ huynh đã mở khóa thiết bị. Em có thể tiếp tục sử dụng."
        )
        return self.broadcast_event(
            "device_unlocked",
            {"reason": clean_reason, "message": msg},
        )

    def push_data_wiped(
        self,
        deleted_events: int = 0,
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `data_wiped` khi phụ huynh xóa dữ liệu hoạt động cục bộ (F3)."""
        msg = (
            message
            if message is not None
            else "Phụ huynh đã xóa lịch sử hoạt động cục bộ trên thiết bị này."
        )
        return self.broadcast_event(
            "data_wiped",
            {"deleted_events": max(0, int(deleted_events)), "message": msg},
        )

    def push_group_warning(
        self,
        group: str,
        grace_sec: int,
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `group_warning` (Mục 4.2.C Hợp đồng 2)."""
        clean_group = str(group).strip()
        sec = max(0, int(grace_sec))
        group_label = _GROUP_LABELS_VI.get(clean_group.lower(), clean_group)
        msg = (
            message
            if message is not None
            else f"Nhóm ứng dụng {group_label} đã hết hạn mức hôm nay và sẽ tự đóng sau {sec} giây."
        )
        return self.broadcast_event(
            "group_warning",
            {"group": clean_group, "grace_sec": sec, "message": msg},
        )

    def push_app_blocked(
        self,
        app_name: str,
        reason: str = "group_budget_exceeded",
        *,
        group: str | None = None,
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `app_blocked` (Mục 4.2.D Hợp đồng 2)."""
        clean_app = str(app_name).strip()
        clean_reason = str(reason).strip() or "blacklist"
        if message is not None:
            msg = message
        elif clean_reason == "group_budget_exceeded":
            group_label = _GROUP_LABELS_VI.get(
                str(group or "").lower(), str(group or "")
            )
            suffix = f" nhóm {group_label}" if group_label else ""
            msg = f"Ứng dụng {clean_app} đã bị đóng do vượt hạn mức thời gian{suffix}."
        elif clean_reason == "allowlist_not_permitted":
            msg = f"Ứng dụng {clean_app} đã bị đóng vì không nằm trong danh sách ứng dụng được phép."
        else:
            msg = f"Ứng dụng {clean_app} đã bị đóng theo chính sách bảo vệ của phụ huynh."
        return self.broadcast_event(
            "app_blocked",
            {"app_name": clean_app, "reason": clean_reason, "message": msg},
        )

    def push_domain_blocked(
        self,
        domain: str,
        reason: str = "blocked_domain",
        *,
        category: str | None = None,
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `blocked_domain` (thông báo minh bạch F1/F2 khi DNS Proxy chặn trang web)."""
        clean_domain = str(domain).strip().lower()
        clean_reason = str(reason).strip() or "blocked_domain"
        clean_category = str(category).strip() if category else ""
        if message is not None:
            msg = message
        elif clean_category:
            cat_label = _WEB_CATEGORY_LABELS_VI.get(
                clean_category.lower(), clean_category
            )
            msg = (
                f"Trang web {clean_domain} đã bị chặn do thuộc danh mục "
                f"'{cat_label}' theo chính sách bảo vệ của phụ huynh."
            )
        else:
            msg = (
                f"Trang web {clean_domain} đã bị chặn theo danh sách hạn chế "
                "của phụ huynh."
            )
        return self.broadcast_event(
            "blocked_domain",
            {
                "domain": clean_domain,
                "reason": clean_reason,
                "category": clean_category or None,
                "message": msg,
            },
        )

    def push_extra_time_result(
        self,
        request_id: str,
        approved: bool,
        granted_minutes: int = 0,
        message: str | None = None,
        task_title: str | None = None,
        reason: str | None = None,
    ) -> int:
        """Đẩy sự kiện `extra_time_result` (Mục 4.2.E Hợp đồng 2, hỗ trợ cả thưởng nhiệm vụ)."""
        is_ok = bool(approved)
        mins = max(0, int(granted_minutes)) if is_ok else 0
        clean_task = str(task_title or "").strip() or None
        clean_reason = str(reason or "").strip() or None
        if message is not None:
            msg = message
        elif is_ok and clean_task:
            msg = f"Chúc mừng! Em được thưởng +{mins} phút vì hoàn thành nhiệm vụ: {clean_task}"
        elif is_ok:
            msg = f"Phụ huynh đã đồng ý cấp thêm {mins} phút sử dụng."
        else:
            msg = "Phụ huynh chưa chấp thuận yêu cầu xin thêm giờ lần này."
        ev_payload: dict[str, Any] = {
            "request_id": str(request_id).strip(),
            "approved": is_ok,
            "granted_minutes": mins,
            "message": msg,
        }
        if clean_task:
            ev_payload["task_title"] = clean_task
        if clean_reason:
            ev_payload["reason"] = clean_reason
        return self.broadcast_event("extra_time_result", ev_payload)

    def push_pause_updated(
        self,
        pause_active: bool,
        pause_until: int = 0,
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `pause_updated` khi phụ huynh bật/tắt chế độ tạm nghỉ (F4 Bonus)."""
        active = bool(pause_active)
        until = max(0, int(pause_until)) if active else 0
        msg = (
            message
            if message is not None
            else (
                "Phụ huynh đã bật chế độ tạm nghỉ. Các giới hạn tạm thời được nới lỏng."
                if active
                else "Chế độ tạm nghỉ đã kết thúc. Các giới hạn kiểm soát đã được bật lại."
            )
        )
        return self.broadcast_event(
            "pause_updated",
            {
                "pause_active": active,
                "pause_until": until,
                "message": msg,
            },
        )

    def push_policy_updated(
        self,
        policy_version: int,
        policy_id: int = 0,
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `policy_updated` thông báo Tray UI khi chính sách mới vừa được nạp nóng."""
        ver = max(0, int(policy_version))
        pid = max(0, int(policy_id))
        msg = (
            message
            if message is not None
            else f"Chính sách bảo vệ đã được cập nhật lên phiên bản {ver}."
        )
        return self.broadcast_event(
            "policy_updated",
            {
                "policy_id": pid,
                "policy_version": ver,
                "message": msg,
            },
        )

    def push_device_revoked(
        self,
        reason: str = "device_revoked",
        message: str | None = None,
    ) -> int:
        """Đẩy sự kiện `device_revoked` thông báo Tray UI khi phụ huynh thu hồi thiết bị."""
        clean_reason = str(reason or "device_revoked").strip()
        msg = (
            message
            if message is not None
            else "Thiết bị đã bị phụ huynh thu hồi khỏi tài khoản. Vui lòng ghép đôi lại bằng mã mới."
        )
        return self.broadcast_event(
            "device_revoked",
            {
                "reason": clean_reason,
                "message": msg,
            },
        )

    # -------------------------------------------------------------------------
    # Ủy quyền điều khiển âm thanh Agent -> Tray UI (`command` -> `response`, Mục 4.3)
    # -------------------------------------------------------------------------

    def _resolve_command_response(self, message: dict[str, Any]) -> None:
        """Khớp bản tin `response` từ Tray UI với lệnh `command` đang chờ theo `id`."""
        cmd_id = message.get("id")
        if not isinstance(cmd_id, str) or not cmd_id.strip():
            return
        with self._state_lock:
            pending = self._pending_commands.get(cmd_id)
        if pending is not None:
            pending.response = dict(message)
            pending.event.set()

    def send_command(
        self,
        action: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        """
        Gửi lệnh ủy quyền (`audio_mute` hoặc `audio_restore`) tới phiên Tray UI đang kết nối
        và chờ bản tin `response` khớp trường `id` trong thời gian `timeout`.
        """
        clean_action = str(action).strip()
        if clean_action not in VALID_IPC_COMMAND_ACTIONS:
            raise ValueError(
                f"Lệnh ủy quyền IPC không hợp lệ: {clean_action!r}. "
                f"Chỉ chấp nhận: {sorted(VALID_IPC_COMMAND_ACTIONS)}"
            )

        with self._state_lock:
            sessions = list(self._sessions.values())
            if not sessions:
                return _build_error_response(
                    None,
                    ERR_AUDIO_UNAVAILABLE,
                    "Chưa có phiên Tray UI nào đang kết nối để điều khiển âm thanh.",
                )
            target_session = sessions[-1]
            cmd_id = f"cmd-{uuid.uuid4().hex[:8]}"
            pending = _PendingCommand(cmd_id=cmd_id)
            self._pending_commands[cmd_id] = pending

        frame = {
            "kind": "command",
            "id": cmd_id,
            "action": clean_action,
            "timestamp": format_iso_utc7(self.wall_time_fn()),
            "payload": dict(payload or {}),
        }

        try:
            if not self._send_json(target_session, frame):
                return _build_error_response(
                    cmd_id,
                    ERR_AUDIO_UNAVAILABLE,
                    "Không thể gửi lệnh điều khiển âm thanh tới Tray UI.",
                )

            if not pending.event.wait(timeout=max(0.1, float(timeout))):
                return _build_error_response(
                    cmd_id,
                    ERR_AUDIO_UNAVAILABLE,
                    "Hết thời gian chờ phản hồi điều khiển âm thanh từ Tray UI.",
                )

            resp = pending.response
            if not isinstance(resp, dict):
                return _build_error_response(
                    cmd_id,
                    ERR_AUDIO_UNAVAILABLE,
                    "Phản hồi điều khiển âm thanh từ Tray UI không hợp lệ.",
                )

            # Lưu ngay trạng thái was_muted xuống SQLite để chống mất trạng thái khi Reboot
            if (
                clean_action == "audio_mute"
                and resp.get("ok") is True
                and isinstance(resp.get("payload"), dict)
                and "was_muted" in resp["payload"]
            ):
                was_muted = bool(resp["payload"]["was_muted"])
                if self.storage is not None:
                    self.storage.update_sync_state(was_muted_before_lock=was_muted)
                if self.screentime is not None:
                    self.screentime.was_muted_before_lock = was_muted

            return resp
        finally:
            with self._state_lock:
                self._pending_commands.pop(cmd_id, None)

    def send_audio_mute(
        self,
        *,
        send_media_stop: bool = True,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        """Ủy quyền Tray UI dừng phát media (`VK_MEDIA_STOP`) và tắt tiếng loa hệ thống."""
        return self.send_command(
            "audio_mute",
            {"send_media_stop": bool(send_media_stop)},
            timeout=timeout,
        )

    def send_audio_restore(
        self,
        was_muted: bool,
        *,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        """Ủy quyền Tray UI khôi phục trạng thái âm thanh trước khi khóa."""
        return self.send_command(
            "audio_restore",
            {"was_muted": bool(was_muted)},
            timeout=timeout,
        )


# -----------------------------------------------------------------------------
# Giao diện dòng lệnh CLI chạy thử trực tiếp: `python -m agent.ipc.pipe_server`
# -----------------------------------------------------------------------------


def _configure_console_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="[%(asctime)s] [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m agent.ipc.pipe_server",
        description=(
            "Chạy Windows Named Pipe Local IPC Server (\\\\.\\pipe\\FamilioAgent) "
            "đấu dây thực tế với LocalStorage + Enforcers theo Hợp đồng 2."
        ),
    )
    parser.add_argument(
        "--pipe-name",
        type=str,
        default=DEFAULT_PIPE_NAME,
        help=f"Tên Windows Named Pipe (mặc định: {DEFAULT_PIPE_NAME}).",
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=str(DB_PATH),
        help="Đường dẫn tệp SQLite LocalStorage (mặc định: C:\\ProgramData\\Familio\\ogk_agent.db).",
    )
    parser.add_argument(
        "--safe-mode",
        action="store_true",
        help="Chế độ an toàn: bật dry_run cho Enforcers (không khóa màn hình / không tắt ứng dụng / không sửa DNS).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Bật nhật ký chi tiết mức DEBUG.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Điểm khởi chạy CLI `python -m agent.ipc.pipe_server` hỗ trợ `Ctrl+C` thoát sạch."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    _configure_console_logging(verbose=bool(args.verbose))

    from agent.enforcer.app_controller import AppController, EnforcerCoordinator
    from agent.enforcer.dns_proxy import LocalDnsProxy
    from agent.enforcer.screentime import ScreenTimeEnforcer

    safe_mode = bool(args.safe_mode)
    storage = LocalStorage(db_path=Path(args.db_path))
    screentime = ScreenTimeEnforcer(storage=storage, dry_run=safe_mode)
    app_controller = AppController(storage=storage, dry_run=safe_mode)
    coordinator = EnforcerCoordinator(
        storage=storage,
        screentime=screentime,
        app_controller=app_controller,
        dry_run_lock=safe_mode,
        dry_run_apps=safe_mode,
    )
    dns_proxy = LocalDnsProxy(storage=storage, host="127.0.0.1", port=0)

    server = IpcPipeServer(
        pipe_name=args.pipe_name,
        storage=storage,
        screentime=screentime,
        app_controller=app_controller,
        dns_proxy=dns_proxy,
        coordinator=coordinator,
    )

    try:
        server.start()
        print("=" * 78)
        print("FAMILIO AGENT — WINDOWS NAMED PIPE IPC SERVER (HỢP ĐỒNG 2)")
        print(f"- Named Pipe : {server.pipe_name}")
        print(f"- SQLite DB  : {storage.db_path}")
        print(f"- Safe Mode  : {safe_mode}")
        print(
            "- Security   : DACL (SYSTEM & Administrators=GENERIC_ALL; "
            "Authenticated Users=GENERIC_READ|GENERIC_WRITE) + PIPE_REJECT_REMOTE_CLIENTS"
        )
        print("- Nhấn Ctrl+C để dừng máy chủ gọn gàng.")
        print("=" * 78)

        while server.is_running:
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n[DỪNG] Nhận tín hiệu Ctrl+C -> Đang đóng Named Pipe Server...")
    finally:
        server.stop(timeout=2.0)
        screentime.stop()
        app_controller.stop()
        storage.close()
        print("[HOÀN TẤT] Đã dừng gọn IpcPipeServer.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
