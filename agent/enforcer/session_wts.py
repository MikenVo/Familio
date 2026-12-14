"""
Module tương tác xuyên Session Windows (WTS API — Session 0 Isolation) cho Familio Agent (Bước 8).

Giải quyết triệt để vấn đề Session 0 Isolation khi Agent chạy dưới Windows Service (`LocalSystem`):
- `get_current_process_session_id()` / `is_running_in_session_zero()`: xác định chính xác tiến trình
  có đang chạy trong Session 0 hay không qua `kernel32.ProcessIdToSessionId`.
- `get_active_console_session_id()`: lấy Session ID của phiên tương tác console đang hoạt động
  qua `kernel32.WTSGetActiveConsoleSessionId` (`0xFFFFFFFF` -> `None`).
- `is_console_session_locked()` & `has_unlocked_interactive_user()`: kiểm tra trạng thái khóa
  của phiên người dùng Session 1+ từ Session 0 qua `wtsapi32.WTSQuerySessionInformationW`
  (`WTSConnectState` + `WTSSessionInfoEx` / `WTSINFOEXW`), bắt buộc giải phóng bộ nhớ bằng
  `WTSFreeMemory` trong khối `try...finally`, kèm cơ chế đối chiếu dự phòng `LogonUI.exe`
  trên đúng `active_console_session_id` khi `SessionFlags == WTS_SESSIONSTATE_UNKNOWN`.
- `get_wts_idle_duration_sec()`: đọc `LastInputTime` và `CurrentTime` (FILETIME 100ns) từ `WTSINFOEXW`
  (trả `None` nếu local console trả `0` để tầng trên rơi về cơ chế Idle lai).
- `lock_active_console_session()`: gọi `wtsapi32.WTSDisconnectSession` để khóa thẳng phiên người dùng
  Session 1+ từ Session 0 (không phụ thuộc Tray UI, không bị trẻ cản trở).
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from typing import Any

import psutil

# Hằng số Windows Terminal Services (WTS API)
WTS_CURRENT_SERVER_HANDLE: Any = None
WTS_INVALID_SESSION_ID: int = 0xFFFFFFFF

# WTS_INFO_CLASS
WTS_CONNECT_STATE: int = 8
WTS_SESSION_INFO_EX: int = 25

# WTS_CONNECTSTATE_CLASS
WTS_ACTIVE: int = 0
WTS_CONNECTED: int = 1
WTS_CONNECT_QUERY: int = 2
WTS_SHADOW: int = 3
WTS_DISCONNECTED: int = 4
WTS_IDLE: int = 5
WTS_LISTEN: int = 6
WTS_RESET: int = 7
WTS_DOWN: int = 8
WTS_INIT: int = 9

# WTSINFOEX_LEVEL1_W.SessionFlags (chuẩn Windows 8 / 10 / 11)
WTS_SESSIONSTATE_LOCK: int = 0
WTS_SESSIONSTATE_UNLOCK: int = 1
WTS_SESSIONSTATE_UNKNOWN: int = 0xFFFFFFFF

# Độ dài bộ đệm WCHAR trong WTSINFOEX_LEVEL1_W
WINSTATIONNAME_LENGTH: int = 32
USERNAME_LENGTH: int = 20
DOMAIN_LENGTH: int = 17

# 1 giây = 10,000,000 khoảng 100-nanosecond (Windows FILETIME)
FILETIME_TICKS_PER_SEC: float = 10_000_000.0


class _WTSINFOEX_LEVEL1_W(ctypes.Structure):
    """Cấu trúc WTSINFOEX_LEVEL1_W chuẩn Win32 SDK (`wtsapi32.h`, Windows 10/11 x64)."""

    _fields_ = [
        ("SessionId", wintypes.ULONG),
        ("SessionState", ctypes.c_int),
        ("SessionFlags", wintypes.LONG),
        ("WinStationName", wintypes.WCHAR * (WINSTATIONNAME_LENGTH + 1)),
        ("UserName", wintypes.WCHAR * (USERNAME_LENGTH + 1)),
        ("DomainName", wintypes.WCHAR * (DOMAIN_LENGTH + 1)),
        ("LogonTime", ctypes.c_int64),
        ("ConnectTime", ctypes.c_int64),
        ("DisconnectTime", ctypes.c_int64),
        ("LastInputTime", ctypes.c_int64),
        ("CurrentTime", ctypes.c_int64),
        ("IncomingBytes", wintypes.DWORD),
        ("OutgoingBytes", wintypes.DWORD),
        ("IncomingFrames", wintypes.DWORD),
        ("OutgoingFrames", wintypes.DWORD),
        ("IncomingCompressedBytes", wintypes.DWORD),
        ("OutgoingCompressedBytes", wintypes.DWORD),
    ]


class _WTSINFOEX_LEVEL_W(ctypes.Union):
    """Union WTSINFOEX_LEVEL_W chuẩn Win32 SDK."""

    _fields_ = [
        ("WTSInfoExLevel1", _WTSINFOEX_LEVEL1_W),
    ]


class _WTSINFOEXW(ctypes.Structure):
    """Cấu trúc WTSINFOEXW chuẩn Win32 SDK (`sizeof == 232` trên Windows x64)."""

    _fields_ = [
        ("Level", wintypes.DWORD),
        ("Data", _WTSINFOEX_LEVEL_W),
    ]


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)

_kernel32.ProcessIdToSessionId.argtypes = [
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_kernel32.ProcessIdToSessionId.restype = wintypes.BOOL

_kernel32.WTSGetActiveConsoleSessionId.argtypes = []
_kernel32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD

_wtsapi32.WTSQuerySessionInformationW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.c_int,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wintypes.DWORD),
]
_wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL

_wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
_wtsapi32.WTSFreeMemory.restype = None

_wtsapi32.WTSDisconnectSession.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.BOOL,
]
_wtsapi32.WTSDisconnectSession.restype = wintypes.BOOL


def get_process_session_id(pid: int | None = None) -> int | None:
    """
    Truy vấn Windows Session ID của một PID bất kỳ qua `kernel32.ProcessIdToSessionId`.
    Trả về `None` nếu không truy vấn được (ví dụ tiến trình đã thoát hoặc không đủ quyền).
    """
    target_pid = os.getpid() if pid is None else int(pid)
    session_id = wintypes.DWORD(0)
    try:
        ok = _kernel32.ProcessIdToSessionId(target_pid, ctypes.byref(session_id))
        if not ok:
            return None
        return int(session_id.value)
    except Exception:
        return None


def get_current_process_session_id() -> int:
    """
    Trả về Session ID của tiến trình hiện tại qua `kernel32.ProcessIdToSessionId(os.getpid(), ...)`.
    - `0`: Windows Service chạy trong Session 0 (`LocalSystem`).
    - `>= 1`: Phiên desktop tương tác của người dùng.
    - `-1`: Lỗi không xác định được.
    """
    sid = get_process_session_id(os.getpid())
    return -1 if sid is None else int(sid)


def is_running_in_session_zero() -> bool:
    """Trả về `True` nếu tiến trình hiện tại đang chạy trong Windows Session 0."""
    return get_current_process_session_id() == 0


def get_active_console_session_id() -> int | None:
    """
    Lấy Session ID của phiên console vật lý đang hoạt động qua `kernel32.WTSGetActiveConsoleSessionId()`.
    Trả về `None` nếu Windows trả về `0xFFFFFFFF` (chưa có phiên tương tác nào gắn console).
    """
    try:
        sid = int(_kernel32.WTSGetActiveConsoleSessionId()) & 0xFFFFFFFF
        if sid == WTS_INVALID_SESSION_ID:
            return None
        return sid
    except Exception:
        return None


def query_session_connect_state(session_id: int) -> int | None:
    """
    Truy vấn `WTSConnectState` (class `8`) cho `session_id` qua `WTSQuerySessionInformationW`.
    Luôn giải phóng bộ nhớ bằng `WTSFreeMemory` trong khối `try...finally`.
    """
    buf = ctypes.c_void_p()
    bytes_returned = wintypes.DWORD(0)
    try:
        ok = _wtsapi32.WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            int(session_id),
            WTS_CONNECT_STATE,
            ctypes.byref(buf),
            ctypes.byref(bytes_returned),
        )
        if not ok or not buf.value or int(bytes_returned.value) < ctypes.sizeof(ctypes.c_int):
            return None
        return int(ctypes.cast(buf, ctypes.POINTER(ctypes.c_int)).contents.value)
    except Exception:
        return None
    finally:
        if buf.value:
            try:
                _wtsapi32.WTSFreeMemory(buf)
            except Exception:
                pass


def query_session_info_ex(session_id: int) -> dict[str, Any] | None:
    """
    Truy vấn `WTSSessionInfoEx` (class `25`, `WTSINFOEXW`) cho `session_id` qua
    `WTSQuerySessionInformationW`, bắt buộc gọi `WTSFreeMemory` trong khối `try...finally`.
    Trả về dict chuẩn hóa nếu `Level == 1`, hoặc `None` nếu truy vấn thất bại.
    """
    buf = ctypes.c_void_p()
    bytes_returned = wintypes.DWORD(0)
    try:
        ok = _wtsapi32.WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            int(session_id),
            WTS_SESSION_INFO_EX,
            ctypes.byref(buf),
            ctypes.byref(bytes_returned),
        )
        if not ok or not buf.value or int(bytes_returned.value) < ctypes.sizeof(_WTSINFOEXW):
            return None

        info = ctypes.cast(buf, ctypes.POINTER(_WTSINFOEXW)).contents
        level = int(info.Level)
        if level != 1:
            return None

        l1 = info.Data.WTSInfoExLevel1
        return {
            "level": level,
            "session_id": int(l1.SessionId),
            "session_state": int(l1.SessionState),
            "session_flags": int(l1.SessionFlags) & 0xFFFFFFFF,
            "win_station_name": str(l1.WinStationName or ""),
            "user_name": str(l1.UserName or ""),
            "domain_name": str(l1.DomainName or ""),
            "last_input_time": int(l1.LastInputTime),
            "current_time": int(l1.CurrentTime),
        }
    except Exception:
        return None
    finally:
        if buf.value:
            try:
                _wtsapi32.WTSFreeMemory(buf)
            except Exception:
                pass


def is_logonui_running_in_session(session_id: int) -> bool:
    """
    Cơ chế đối chiếu dự phòng: kiểm tra xem có tiến trình `LogonUI.exe` đang chạy
    trong đúng `session_id` hay không (nếu có -> phiên đang ở màn hình khóa/đăng nhập).
    """
    target_sid = int(session_id)
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                info = getattr(proc, "info", None) or {}
                raw_name = info.get("name")
                if not raw_name:
                    name_attr = getattr(proc, "name", None)
                    raw_name = name_attr() if callable(name_attr) else name_attr
                if not raw_name or str(raw_name).strip().lower() != "logonui.exe":
                    continue
                pid_val = info.get("pid") if info.get("pid") is not None else getattr(proc, "pid", None)
                if pid_val is None:
                    continue
                proc_sid = get_process_session_id(int(pid_val))
                if proc_sid == target_sid:
                    return True
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception:
                continue
    except Exception:
        return False
    return False


def is_console_session_locked(session_id: int | None = None) -> bool:
    """
    Kiểm tra phiên console tương tác có đang bị khóa (hoặc không có phiên hoạt động) hay không:
    1. Nếu không có active console session (`None`) -> trả `True`.
    2. Kiểm tra `WTSConnectState`: nếu khác `WTSActive (0)` -> trả `True`.
    3. Kiểm tra `WTSSessionInfoEx` (`Level == 1`):
       - Nếu `SessionState != WTSActive` -> trả `True`.
       - `SessionFlags == WTS_SESSIONSTATE_LOCK (0)` -> trả `True`.
       - `SessionFlags == WTS_SESSIONSTATE_UNLOCK (1)` -> trả `False`.
    4. Dự phòng khi `SessionFlags == WTS_SESSIONSTATE_UNKNOWN` hoặc `WTSSessionInfoEx` lỗi:
       kiểm tra xem `LogonUI.exe` có đang chạy trong đúng `target_sid` không.
    """
    target_sid = get_active_console_session_id() if session_id is None else int(session_id)
    if target_sid is None or (int(target_sid) & 0xFFFFFFFF) == WTS_INVALID_SESSION_ID:
        return True

    connect_state = query_session_connect_state(target_sid)
    if connect_state is not None and connect_state != WTS_ACTIVE:
        return True

    info_ex = query_session_info_ex(target_sid)
    if info_ex is not None and info_ex.get("level") == 1:
        ex_state = info_ex.get("session_state")
        if ex_state is not None and int(ex_state) != WTS_ACTIVE:
            return True
        flags = int(info_ex.get("session_flags", WTS_SESSIONSTATE_UNKNOWN)) & 0xFFFFFFFF
        if flags == WTS_SESSIONSTATE_LOCK:
            return True
        if flags == WTS_SESSIONSTATE_UNLOCK:
            return False

    # Dự phòng an toàn khi SessionFlags == UNKNOWN hoặc không đọc được WTSSessionInfoEx
    return is_logonui_running_in_session(target_sid)


def has_unlocked_interactive_user(session_id: int | None = None) -> bool:
    """
    Trả về `True` CHỈ KHI:
    - Có active console session (`!= None`),
    - `WTSConnectState == WTSActive (0)`, và
    - Phiên đó đang mở khóa (`not is_console_session_locked(target_sid)`).
    """
    target_sid = get_active_console_session_id() if session_id is None else int(session_id)
    if target_sid is None or (int(target_sid) & 0xFFFFFFFF) == WTS_INVALID_SESSION_ID:
        return False

    connect_state = query_session_connect_state(target_sid)
    if connect_state != WTS_ACTIVE:
        return False

    return not is_console_session_locked(target_sid)


def get_wts_idle_duration_sec(session_id: int | None = None) -> float | None:
    """
    Đọc thời gian không thao tác (idle, giây) từ `WTSINFOEXW.LastInputTime` và `CurrentTime`
    (FILETIME 100-nanosecond).
    - Nếu `LastInputTime > 0` và `CurrentTime >= LastInputTime` -> trả `(CurrentTime - LastInputTime) / 10_000_000.0`.
    - Nếu local console trả `0` hoặc không có dữ liệu hợp lệ -> trả `None` để tầng trên rơi về cơ chế Idle lai.
    """
    target_sid = get_active_console_session_id() if session_id is None else int(session_id)
    if target_sid is None or (int(target_sid) & 0xFFFFFFFF) == WTS_INVALID_SESSION_ID:
        return None

    info_ex = query_session_info_ex(target_sid)
    if info_ex is None or info_ex.get("level") != 1:
        return None

    last_input = int(info_ex.get("last_input_time", 0))
    curr_time = int(info_ex.get("current_time", 0))
    if last_input > 0 and curr_time >= last_input:
        return max(0.0, float(curr_time - last_input) / FILETIME_TICKS_PER_SEC)

    return None


def lock_active_console_session(session_id: int | None = None) -> bool:
    """
    Khóa thẳng phiên người dùng Session 1+ từ Session 0 thông qua
    `wtsapi32.WTSDisconnectSession(WTS_CURRENT_SERVER_HANDLE, target_sid, False)`.
    Đưa phiên tương tác về màn hình khóa Windows mà không phụ thuộc Tray UI.
    """
    target_sid = get_active_console_session_id() if session_id is None else int(session_id)
    if target_sid is None or (int(target_sid) & 0xFFFFFFFF) == WTS_INVALID_SESSION_ID:
        return False

    try:
        ok = _wtsapi32.WTSDisconnectSession(
            WTS_CURRENT_SERVER_HANDLE,
            int(target_sid),
            False,
        )
        return bool(ok)
    except Exception:
        return False
