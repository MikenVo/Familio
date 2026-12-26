"""
Module thực thi chính sách kiểm soát thời gian sử dụng máy tính (Screen Time Enforcer).
Tách bạch Monotonic Clock (đo thời lượng, ân hạn, đếm lùi thời gian khóa) và Wall Clock UTC+7
(lịch tuần 7x48, qua ngày mới), hỗ trợ chống bẫy Sleep/Hibernate, phát hiện Idle/Lock qua Windows API,
vòng lặp Re-lock chống đăng nhập lại (có debounce 1.5s), chống lách bằng Reboot qua SQLite sync_state,
điều khiển dừng media (VK_MEDIA_STOP) & tắt/khôi phục loa hệ thống (pycaw), nạp nóng chính sách (reload_policy),
chế độ Test có thời hạn khóa (tự mở khóa và reset chu kỳ) và cơ chế Fail-open 4 ngày.
"""

import argparse
from collections.abc import Callable
import ctypes
from ctypes import wintypes
from datetime import datetime
import logging
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

from agent.enforcer.session_wts import (
    get_wts_idle_duration_sec,
    has_unlocked_interactive_user,
    is_console_session_locked,
    is_running_in_session_zero,
    lock_active_console_session,
)
from agent.storage.db import TZ_UTC7, LocalStorage

logger = logging.getLogger(__name__)

# Ngưỡng mất kết nối Server tối đa trước khi kích hoạt chế độ Fail-Open (4 ngày = 345,600 giây)
FAIL_OPEN_THRESHOLD_SEC: int = 345600

# Các mốc thời gian còn lại trong ngày (tính bằng giây) cần phát cảnh báo quota_warning
WARNING_THRESHOLDS_SEC: tuple[int, ...] = (600, 300, 60)

# Giới hạn cứng tối đa của tham số --lock-min trong chế độ Test CLI (5.0 phút = 300 giây)
MAX_TEST_LOCK_MIN: float = 5.0

# Thư mục tạm an toàn bên trong repository phục vụ chạy thử CLI và Unit Test
REPO_ROOT: Path = Path(__file__).resolve().parents[2]
DEFAULT_TMP_TEST_DIR: Path = REPO_ROOT / ".tmp_test"

# Hằng số Windows API phục vụ kiểm tra trạng thái khóa màn hình, thời gian không thao tác và phím Media
DESKTOP_READOBJECTS: int = 0x0001
DESKTOP_SWITCHDESKTOP: int = 0x0100
UOI_NAME: int = 2

VK_MEDIA_STOP: int = 0xB2
KEYEVENTF_EXTENDEDKEY: int = 0x0001
KEYEVENTF_KEYUP: int = 0x0002


class _LASTINPUTINFO(ctypes.Structure):
    """Cấu trúc LASTINPUTINFO của Win32 user32.GetLastInputInfo."""

    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("dwTime", wintypes.DWORD),
    ]


_user32 = ctypes.WinDLL("user32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_user32.GetLastInputInfo.argtypes = [ctypes.POINTER(_LASTINPUTINFO)]
_user32.GetLastInputInfo.restype = wintypes.BOOL

_kernel32.GetTickCount64.argtypes = []
_kernel32.GetTickCount64.restype = ctypes.c_uint64

_user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_user32.OpenInputDesktop.restype = wintypes.HANDLE

_user32.GetUserObjectInformationW.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_user32.GetUserObjectInformationW.restype = wintypes.BOOL

_user32.CloseDesktop.argtypes = [wintypes.HANDLE]
_user32.CloseDesktop.restype = wintypes.BOOL

_user32.LockWorkStation.argtypes = []
_user32.LockWorkStation.restype = wintypes.BOOL

_user32.keybd_event.argtypes = [
    wintypes.BYTE,
    wintypes.BYTE,
    wintypes.DWORD,
    ctypes.c_size_t,
]
_user32.keybd_event.restype = None


def send_vk_media_stop() -> bool:
    """
    Gửi phím cứng ảo VK_MEDIA_STOP (0xB2) qua user32.keybd_event để buộc trình phát nhạc/video
    (YouTube trên trình duyệt, Windows Media Player, Spotify...) dừng phát ngay lập tức.
    Sử dụng VK_MEDIA_STOP thay vì VK_MEDIA_PLAY_PAUSE để không vô tình bật phát video đang tạm dừng.
    """
    try:
        _user32.keybd_event(VK_MEDIA_STOP, 0, KEYEVENTF_EXTENDEDKEY, 0)
        _user32.keybd_event(
            VK_MEDIA_STOP, 0, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP, 0
        )
        return True
    except Exception:
        return False


MAX_HISTORY_ENTRIES: int = 200


class SystemAudioController:
    """
    Bộ điều khiển âm thanh và dừng phát media khi khóa / mở khóa máy tính:
    - Khi vào khóa (on_lock_enter): gửi phím VK_MEDIA_STOP (0xB2), đọc trạng thái GetMute()
      gốc lưu vào was_muted_before_lock, sau đó gọi SetMute(1, None) qua pycaw.
    - Khi mở khóa (on_lock_exit): khôi phục chính xác trạng thái âm thanh trước khi khóa
      (SetMute(1 if was_muted_before_lock else 0, None)).
    - Bọc comtypes.CoInitialize() / CoUninitialize() trong try...finally để tránh rò rỉ COM.
    - Hỗ trợ Dependency Injection (send_media_stop_fn, get_mute_fn, set_mute_fn) cho Unit Test.
    """

    def __init__(
        self,
        enabled: bool = True,
        send_media_stop_fn: Callable[[], bool] | None = None,
        get_mute_fn: Callable[[], bool] | None = None,
        set_mute_fn: Callable[[bool], bool] | None = None,
    ) -> None:
        self.enabled: bool = bool(enabled)
        self._send_media_stop_fn: Callable[[], bool] | None = send_media_stop_fn
        self._get_mute_fn: Callable[[], bool] | None = get_mute_fn
        self._set_mute_fn: Callable[[bool], bool] | None = set_mute_fn
        self.was_muted_before_lock: bool = False
        self.media_stop_count: int = 0
        self.set_mute_history: list[bool] = []

    @staticmethod
    def _resolve_endpoint_volume(
        audio_utilities: Any,
        endpoint_volume_cls: Any,
        comtypes_mod: Any,
    ) -> Any:
        """Tương thích với cả pycaw bản mới (AudioDevice.EndpointVolume) và bản cũ (Activate)."""
        speakers = audio_utilities.GetSpeakers()
        if speakers is None:
            return None
        if hasattr(speakers, "EndpointVolume") and speakers.EndpointVolume is not None:
            return speakers.EndpointVolume
        if hasattr(speakers, "Activate"):
            interface = speakers.Activate(
                endpoint_volume_cls._iid_, comtypes_mod.CLSCTX_ALL, None
            )
            return ctypes.cast(interface, ctypes.POINTER(endpoint_volume_cls))
        raw_dev = getattr(speakers, "_dev", None)
        if raw_dev is not None and hasattr(raw_dev, "Activate"):
            interface = raw_dev.Activate(
                endpoint_volume_cls._iid_, comtypes_mod.CLSCTX_ALL, None
            )
            return ctypes.cast(interface, ctypes.POINTER(endpoint_volume_cls))
        return None

    def send_media_stop(self) -> bool:
        """Gửi tín hiệu dừng phát media (VK_MEDIA_STOP)."""
        if not self.enabled:
            return False
        self.media_stop_count += 1
        if self._send_media_stop_fn is not None:
            try:
                return bool(self._send_media_stop_fn())
            except Exception:
                return False
        return send_vk_media_stop()

    def get_mute(self) -> bool:
        """Đọc trạng thái Mute hiện tại của loa hệ thống (True = đang tắt tiếng)."""
        if not self.enabled:
            return False
        if self._get_mute_fn is not None:
            try:
                return bool(self._get_mute_fn())
            except Exception:
                return False

        co_initialized = False
        try:
            import comtypes
            from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume

            comtypes.CoInitialize()
            co_initialized = True
            vol = self._resolve_endpoint_volume(
                AudioUtilities, IAudioEndpointVolume, comtypes
            )
            if vol is None:
                return False
            return bool(vol.GetMute())
        except Exception as exc:
            logger.warning("[AUDIO] Không thể đọc trạng thái tắt tiếng hệ thống (get_mute): %s", exc)
            return False
        finally:
            if co_initialized:
                try:
                    import comtypes

                    comtypes.CoUninitialize()
                except Exception:
                    pass

    def set_mute(self, mute: bool) -> bool:
        """Đặt trạng thái Mute cho loa hệ thống (True = tắt tiếng, False = bật tiếng)."""
        if not self.enabled:
            return False
        target = bool(mute)
        self.set_mute_history.append(target)
        if len(self.set_mute_history) > MAX_HISTORY_ENTRIES:
            del self.set_mute_history[:-MAX_HISTORY_ENTRIES]
        if self._set_mute_fn is not None:
            try:
                return bool(self._set_mute_fn(target))
            except Exception:
                return False

        co_initialized = False
        try:
            import comtypes
            from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume

            comtypes.CoInitialize()
            co_initialized = True
            vol = self._resolve_endpoint_volume(
                AudioUtilities, IAudioEndpointVolume, comtypes
            )
            if vol is None:
                return False
            vol.SetMute(1 if target else 0, None)
            return True
        except Exception as exc:
            logger.warning("[AUDIO] Không thể đặt trạng thái tắt tiếng hệ thống (set_mute=%s): %s", target, exc)
            return False
        finally:
            if co_initialized:
                try:
                    import comtypes

                    comtypes.CoUninitialize()
                except Exception:
                    pass

    def on_lock_enter(self) -> bool:
        """
        Thực thi khi bắt đầu khóa máy:
        1. Gửi phím VK_MEDIA_STOP để dừng phát video/nhạc.
        2. Lưu trạng thái mute hiện tại vào was_muted_before_lock.
        3. Gọi set_mute(True) để tắt tiếng hệ thống.
        Trả về giá trị was_muted_before_lock.
        """
        if not self.enabled:
            return self.was_muted_before_lock
        self.send_media_stop()
        current_muted = self.get_mute()
        self.was_muted_before_lock = bool(current_muted)
        self.set_mute(True)
        return self.was_muted_before_lock

    def enforce_locked_silence(self) -> None:
        """
        Đảm bảo dừng media và giữ tắt tiếng khi Re-lock hoặc khôi phục khóa sau Reboot
        mà KHÔNG ghi đè mất giá trị was_muted_before_lock gốc.
        """
        if not self.enabled:
            return
        self.send_media_stop()
        self.set_mute(True)

    def on_lock_exit(self, was_muted_before_lock: bool | None = None) -> bool:
        """
        Thực thi khi mở khóa máy:
        Khôi phục nguyên trạng âm thanh trước khi khóa (nếu trước đó đang bật thì bật lại,
        nếu trước đó người dùng đã tắt tiếng thì giữ nguyên tắt tiếng).
        """
        if was_muted_before_lock is not None:
            self.was_muted_before_lock = bool(was_muted_before_lock)
        if not self.enabled:
            return self.was_muted_before_lock
        self.set_mute(self.was_muted_before_lock)
        return self.was_muted_before_lock


class IpcDelegatedAudioController(SystemAudioController):
    """
    Bộ điều khiển âm thanh tương thích Session 0 Isolation:
    - Khi tiến trình chạy trong **Session 0** và có `IpcPipeServer`, tự động ủy quyền
      điều khiển âm thanh sang Tray UI (Session 1+) qua lệnh `audio_mute` và `audio_restore`
      của `IpcPipeServer.send_command(...)` (bắt mọi ngoại lệ an toàn khi chưa có Tray kết nối).
    - Khi chạy trong **Session >= 1** (console thường) hoặc chưa có `ipc_server`, giữ nguyên
      hành vi `pycaw` + `VK_MEDIA_STOP` của `SystemAudioController`.
    """

    def __init__(
        self,
        ipc_server: Any = None,
        *,
        enabled: bool = True,
        command_timeout_sec: float = 3.0,
        session_zero_fn: Callable[[], bool] | None = None,
        send_media_stop_fn: Callable[[], bool] | None = None,
        get_mute_fn: Callable[[], bool] | None = None,
        set_mute_fn: Callable[[bool], bool] | None = None,
    ) -> None:
        super().__init__(
            enabled=enabled,
            send_media_stop_fn=send_media_stop_fn,
            get_mute_fn=get_mute_fn,
            set_mute_fn=set_mute_fn,
        )
        self.ipc_server: Any = ipc_server
        self.command_timeout_sec: float = max(0.2, float(command_timeout_sec))
        self._session_zero_fn: Callable[[], bool] = (
            session_zero_fn or is_running_in_session_zero
        )
        self.ipc_commands_sent: list[tuple[str, dict[str, Any]]] = []

    def _should_delegate_via_ipc(self) -> bool:
        try:
            in_s0 = bool(self._session_zero_fn())
        except Exception:
            in_s0 = False
        return in_s0 and self.ipc_server is not None and hasattr(self.ipc_server, "send_command")

    def _safe_send_ipc_audio_command(
        self,
        action: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        cmd_payload = dict(payload or {})
        self.ipc_commands_sent.append((action, cmd_payload))
        if len(self.ipc_commands_sent) > MAX_HISTORY_ENTRIES:
            del self.ipc_commands_sent[:-MAX_HISTORY_ENTRIES]
        try:
            resp = self.ipc_server.send_command(
                action,
                cmd_payload,
                timeout=self.command_timeout_sec,
            )
            return resp if isinstance(resp, dict) else None
        except Exception as exc:
            logger.warning("[AUDIO IPC] Không thể gửi lệnh '%s' sang Tray UI: %s", action, exc)
            return None

    def on_lock_enter(self) -> bool:
        if not self.enabled:
            return self.was_muted_before_lock
        if self._should_delegate_via_ipc():
            resp = self._safe_send_ipc_audio_command("audio_mute", {"send_media_stop": True})
            if (
                resp is not None
                and resp.get("ok") is True
                and isinstance(resp.get("payload"), dict)
                and "was_muted" in resp["payload"]
            ):
                self.was_muted_before_lock = bool(resp["payload"]["was_muted"])
            self.set_mute_history.append(True)
            return self.was_muted_before_lock
        return super().on_lock_enter()

    def enforce_locked_silence(self) -> None:
        if not self.enabled:
            return
        if self._should_delegate_via_ipc():
            self._safe_send_ipc_audio_command("audio_mute", {"send_media_stop": True})
            self.set_mute_history.append(True)
            return
        super().enforce_locked_silence()

    def on_lock_exit(self, was_muted_before_lock: bool | None = None) -> bool:
        if was_muted_before_lock is not None:
            self.was_muted_before_lock = bool(was_muted_before_lock)
        if not self.enabled:
            return self.was_muted_before_lock
        if self._should_delegate_via_ipc():
            self._safe_send_ipc_audio_command(
                "audio_restore",
                {"was_muted": bool(self.was_muted_before_lock)},
            )
            self.set_mute_history.append(bool(self.was_muted_before_lock))
            return self.was_muted_before_lock
        return super().on_lock_exit(was_muted_before_lock)


def _get_local_last_input_idle_sec() -> float:
    """Đo idle cục bộ trong phiên tương tác (Session >= 1) qua `GetLastInputInfo` + `GetTickCount64`."""
    try:
        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if not _user32.GetLastInputInfo(ctypes.byref(lii)):
            return 0.0

        tick64 = int(_kernel32.GetTickCount64())
        # dwTime là DWORD 32-bit mili-giây; đồng bộ modulo 32-bit với GetTickCount64 để chống tràn số
        elapsed_ms = ((tick64 & 0xFFFFFFFF) - int(lii.dwTime)) & 0xFFFFFFFF
        return max(0.0, float(elapsed_ms) / 1000.0)
    except Exception:
        return 0.0


def create_hybrid_idle_provider(
    *,
    ipc_server: Any = None,
    max_tray_age_sec: float = 15.0,
    session_zero_fn: Callable[[], bool] | None = None,
    wts_idle_fn: Callable[[], float | None] | None = None,
    has_unlocked_user_fn: Callable[[], bool] | None = None,
    local_idle_fn: Callable[[], float] | None = None,
) -> Callable[[], float | None]:
    """
    Tạo hàm đo thời gian Idle lai 2 tầng an toàn cho Session 0 Isolation:
    - Nếu chạy trong phiên người dùng thường (Session >= 1): giữ nguyên `GetLastInputInfo` + `GetTickCount64`.
    - Nếu chạy trong **Session 0**:
      1. Ưu tiên đọc `idle_sec` mới nhất từ Tray UI qua `IpcPipeServer.get_fresh_tray_idle_sec(max_age_sec)`
         (đã cộng độ trôi monotonic `now_mono - reported_at_mono` nếu báo cáo còn tươi <= 15s).
      2. Nếu chưa có báo cáo tươi từ Tray -> gọi `get_wts_idle_duration_sec()` (WTS `LastInputTime`).
      3. Nếu WTS trả `None` (local console trả `0`) -> kiểm tra `has_unlocked_interactive_user()`:
         * Nếu phiên đang mở khóa -> trả `0.0` (coi là đang sử dụng, tuyệt đối không đóng băng bộ đếm giờ).
         * Nếu đang khóa / chưa có người dùng -> trả `None` (giữ trạng thái khóa).
    """
    check_s0 = session_zero_fn or is_running_in_session_zero
    read_wts_idle = wts_idle_fn or get_wts_idle_duration_sec
    check_unlocked = has_unlocked_user_fn or has_unlocked_interactive_user
    read_local_idle = local_idle_fn or _get_local_last_input_idle_sec
    fresh_limit = max(0.0, float(max_tray_age_sec))

    def _provide_idle() -> float | None:
        try:
            in_s0 = bool(check_s0())
        except Exception:
            in_s0 = False

        if not in_s0:
            return max(0.0, float(read_local_idle()))

        # Tầng 1: Báo cáo từ Tray UI qua Named Pipe IPC (nếu còn tươi <= max_tray_age_sec)
        if ipc_server is not None and hasattr(ipc_server, "get_fresh_tray_idle_sec"):
            try:
                tray_idle = ipc_server.get_fresh_tray_idle_sec(max_age_sec=fresh_limit)
                if tray_idle is not None:
                    return max(0.0, float(tray_idle))
            except Exception:
                pass

        # Tầng 2: WTS LastInputTime từ WTSINFOEXW
        try:
            wts_idle = read_wts_idle()
            if wts_idle is not None:
                return max(0.0, float(wts_idle))
        except Exception:
            pass

        # Tầng 3: Fallback theo trạng thái phiên tương tác đang mở khóa hay khóa
        try:
            if check_unlocked():
                return 0.0
        except Exception:
            pass
        return None

    return _provide_idle


def get_idle_duration_sec(
    *,
    ipc_server: Any = None,
    max_tray_age_sec: float = 15.0,
) -> float:
    """
    Tính số giây không thao tác phím/chuột kể từ lần nhập liệu cuối cùng:
    - Ở phiên người dùng thường (Session >= 1): dùng `user32.GetLastInputInfo` + `kernel32.GetTickCount64`.
    - Ở Session 0 (Windows Service): dùng cơ chế lai `Tray IPC -> WTS LastInputTime -> Unlocked Fallback`.
    """
    if not is_running_in_session_zero():
        return _get_local_last_input_idle_sec()

    provider = create_hybrid_idle_provider(
        ipc_server=ipc_server,
        max_tray_age_sec=max_tray_age_sec,
    )
    val = provider()
    return 0.0 if val is None else max(0.0, float(val))


def is_workstation_locked() -> bool:
    """
    Kiểm tra phiên làm việc Windows hiện tại có đang ở màn hình khóa hay không:
    - Khi chạy trong **Session 0** (Windows Service): dùng WTS API (`is_console_session_locked`).
    - Khi chạy trong phiên người dùng thường (Session >= 1): giữ nguyên `user32.OpenInputDesktop`
      + `GetUserObjectInformationW` và luôn gọi `CloseDesktop(hdesk)` trong khối `finally`.
    """
    if is_running_in_session_zero():
        return is_console_session_locked()

    hdesk = None
    try:
        hdesk = _user32.OpenInputDesktop(0, False, DESKTOP_READOBJECTS)
        if not hdesk:
            # Khi màn hình bị khóa, tiến trình người dùng không mở được desktop Winlogon
            return True

        buf = ctypes.create_unicode_buffer(256)
        needed = wintypes.DWORD(0)
        ok = _user32.GetUserObjectInformationW(
            hdesk,
            UOI_NAME,
            buf,
            ctypes.sizeof(buf),
            ctypes.byref(needed),
        )
        if not ok:
            return False

        desktop_name = (buf.value or "").strip().lower()
        if not desktop_name:
            return False
        # Khi chạy dưới quyền SYSTEM, OpenInputDesktop vẫn mở được desktop nhưng tên là "winlogon"
        return desktop_name == "winlogon" or desktop_name != "default"
    except Exception:
        return False
    finally:
        if hdesk:
            try:
                _user32.CloseDesktop(hdesk)
            except Exception:
                pass


def lock_workstation() -> bool:
    """
    Khóa màn hình Windows:
    - Khi chạy trong **Session 0** (Windows Service): gọi `lock_active_console_session()`
      (`WTSDisconnectSession`) để khóa thẳng phiên người dùng Session 1+.
    - Khi chạy trong phiên người dùng thường (Session >= 1): gọi `user32.LockWorkStation()`
      (kiểm tra mã lỗi `ctypes.get_last_error()`), fallback sang `rundll32.exe user32.dll,LockWorkStation`.
    """
    if is_running_in_session_zero():
        ok_wts = bool(lock_active_console_session())
        if not ok_wts:
            logger.error("[LOCK] lock_active_console_session() thất bại trong Session 0.")
        return ok_wts
    try:
        ctypes.set_last_error(0)
        ok = bool(_user32.LockWorkStation())
        if ok:
            return True
        err_code = ctypes.get_last_error()
        logger.warning(
            "[LOCK] user32.LockWorkStation() trả về False (win32_error=%s) -> thử fallback rundll32.exe.",
            err_code,
        )
    except Exception as exc:
        logger.warning(
            "[LOCK] user32.LockWorkStation() phát sinh ngoại lệ (%s) -> thử fallback rundll32.exe.",
            exc,
        )

    try:
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            ["rundll32.exe", "user32.dll,LockWorkStation"],
            capture_output=True,
            timeout=5.0,
            creationflags=creation_flags,
        )
        if proc.returncode == 0:
            return True
        logger.error(
            "[LOCK] Fallback rundll32.exe user32.dll,LockWorkStation thất bại (exit=%s).",
            proc.returncode,
        )
        return False
    except Exception as exc:
        logger.error("[LOCK] Fallback rundll32.exe phát sinh ngoại lệ: %s", exc)
        return False


def build_default_schedule_7x48(default_val: int = 1) -> list[list[int]]:
    """Tạo ma trận lịch tuần 7 ngày x 48 khung 30 phút (mặc định mở toàn bộ = 1)."""
    cell = 1 if int(default_val) != 0 else 0
    return [[cell for _ in range(48)] for _ in range(7)]


def validate_test_lock_min(lock_min: float | int | None) -> float | None:
    """
    Kiểm tra van an toàn bắt buộc cho tham số --lock-min:
    Chỉ chấp nhận 0 < lock_min <= 5.0 phút (tối đa 300 giây).
    Nếu vi phạm, raise ValueError để CLI in cảnh báo và thoát ngay với mã lỗi 2.
    """
    if lock_min is None:
        return None
    val = float(lock_min)
    if val <= 0.0 or val > MAX_TEST_LOCK_MIN:
        raise ValueError(
            f"[VAN AN TOÀN] Tham số --lock-min={lock_min!r} không hợp lệ! "
            f"Bắt buộc nằm trong khoảng 0 < --lock-min <= {MAX_TEST_LOCK_MIN:.1f} phút "
            f"(tối đa {int(MAX_TEST_LOCK_MIN * 60)} giây) để tránh tự khóa máy quá lâu."
        )
    return val


def _to_utc7_datetime(value: datetime | float | int) -> datetime:
    """Chuẩn hóa giá trị thời gian thực (datetime hoặc Unix timestamp) về múi giờ UTC+7."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=TZ_UTC7)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=TZ_UTC7)
        return value.astimezone(TZ_UTC7)
    raise TypeError(f"Giá trị wall_time không hợp lệ: {value!r}")


def get_schedule_slot(wall_dt: datetime) -> tuple[int, int]:
    """
    Tính chỉ số thứ trong tuần (0=Thứ 2 .. 6=Chủ nhật) và ô 30 phút (0..47)
    từ thời gian thực theo múi giờ UTC+7: slot = hour * 2 + (1 if minute >= 30 else 0).
    """
    dt_utc7 = _to_utc7_datetime(wall_dt)
    weekday = dt_utc7.weekday()
    slot = dt_utc7.hour * 2 + (1 if dt_utc7.minute >= 30 else 0)
    return weekday, slot


class ScreenTimeEnforcer:
    """
    Bộ điều phối đếm thời gian sử dụng máy tính thực tế, cưỡng chế khóa màn hình,
    điều khiển âm thanh hệ thống (SystemAudioController), Re-lock chống đăng nhập lại
    và chống lách luật bằng Reboot qua SQLite sync_state.
    """

    def __init__(
        self,
        storage: LocalStorage,
        policy_dict: dict[str, Any] | None = None,
        tick_interval: float = 1.0,
        max_delta_sec: float = 15.0,
        persist_interval_sec: float = 30.0,
        dry_run: bool = False,
        monotonic_fn: Callable[[], float] | None = None,
        wall_time_fn: Callable[[], datetime | float | int] | None = None,
        idle_sec_fn: Callable[[], float] | None = None,
        is_locked_fn: Callable[[], bool] | None = None,
        lock_workstation_fn: Callable[[], bool] | None = None,
        on_warning: Callable[[int, int], None] | None = None,
        on_lock: Callable[[str], None] | None = None,
        lock_duration_sec: float | None = None,
        relock_check_interval_sec: float = 0.5,
        relock_cooldown_sec: float = 1.5,
        lock_persist_interval_sec: float = 5.0,
        on_relock: Callable[[str, float], None] | None = None,
        on_unlock: Callable[[str], None] | None = None,
        audio_controller: SystemAudioController | None = None,
    ) -> None:
        self.storage: LocalStorage = storage
        self._fallback_policy: dict[str, Any] = (
            dict(policy_dict) if policy_dict is not None else {}
        )
        self.tick_interval: float = float(tick_interval)
        self.max_delta_sec: float = float(max_delta_sec)
        self.persist_interval_sec: float = float(persist_interval_sec)
        self.dry_run: bool = bool(dry_run)

        self.lock_duration_sec: float | None = (
            max(0.0, float(lock_duration_sec))
            if lock_duration_sec is not None and float(lock_duration_sec) > 0.0
            else None
        )
        self.relock_check_interval_sec: float = max(
            0.05, float(relock_check_interval_sec)
        )
        self.relock_cooldown_sec: float = max(0.0, float(relock_cooldown_sec))
        self.lock_persist_interval_sec: float = max(
            0.5, float(lock_persist_interval_sec)
        )

        # Các hàm lấy đồng hồ và trạng thái hệ thống (cho phép tiêm phụ thuộc khi Unit Test)
        self.monotonic_fn: Callable[[], float] = monotonic_fn or time.monotonic
        self.wall_time_fn: Callable[[], datetime | float | int] = (
            wall_time_fn or (lambda: datetime.now(TZ_UTC7))
        )
        self.idle_sec_fn: Callable[[], float] = idle_sec_fn or get_idle_duration_sec
        self.is_locked_fn: Callable[[], bool] = is_locked_fn or is_workstation_locked
        self.lock_workstation_fn: Callable[[], bool] = (
            lock_workstation_fn or lock_workstation
        )
        self.on_warning: Callable[[int, int], None] | None = on_warning
        self.on_lock: Callable[[str], None] | None = on_lock
        self.on_relock: Callable[[str, float], None] | None = on_relock
        self.on_unlock: Callable[[str], None] | None = on_unlock

        # Nếu không truyền audio_controller riêng, chỉ bật điều khiển loa phần cứng thật khi
        # không ở chế độ dry_run và không dùng hàm lock_workstation_fn giả lập của Unit Test.
        if audio_controller is not None:
            self.audio_controller: SystemAudioController = audio_controller
        else:
            use_real_audio = (not self.dry_run) and (
                lock_workstation_fn is None or lock_workstation_fn is lock_workstation
            )
            self.audio_controller = SystemAudioController(enabled=use_real_audio)

        # Trạng thái khóa, âm thanh, Re-lock và ân hạn (khởi tạo trước reload_policy)
        self._grace_start_mono: float | None = None
        self._grace_reason: str | None = None
        self._is_locked_by_enforcer: bool = False
        self._manual_lock_active: bool = False
        self.lock_active: bool = False
        self.lock_remaining_sec: float = 0.0
        self.lock_reason: str = ""
        self.was_muted_before_lock: bool = False
        self._last_relock_mono: float | None = None
        self.relock_count: int = 0
        self._running: bool = False
        self._warned_thresholds: set[int] = set()
        self._quota_used_float: float = 0.0
        self.bonus_quota_sec: int = 0
        self.pause_until: int = 0

        # Nạp cấu hình chính sách từ policy_cache hoặc dict mặc định
        self.policy_id: int = 1
        self._raw_daily_quota_min: float | int | dict[str, float | int] = 120
        self.grace_period_sec: int = 60
        self.schedule_grace_sec: int = 3
        self.idle_timeout_sec: int = 300
        self.offline_fail_open_days: int = 4
        self.clock_tamper_detected: bool = False
        self._prev_wall_ts: float | None = None
        self._prev_wall_mono: float | None = None
        self._tamper_wall_offset_sec: float = 0.0
        self.schedule_7x48: list[list[int]] = build_default_schedule_7x48(1)
        self.reload_policy()

        # Khởi tạo mốc đồng hồ monotonic
        now_mono = float(self.monotonic_fn())
        self.prev_mono: float = now_mono
        self._last_persist_mono: float = now_mono
        self._last_lock_persist_mono: float = now_mono

        # Khôi phục trạng thái hạn mức, trạng thái khóa và âm thanh từ SQLite sync_state (chống Reboot)
        now_wall_dt = _to_utc7_datetime(self.wall_time_fn())
        today_str = now_wall_dt.strftime("%Y-%m-%d")
        now_utc_ts = int(now_wall_dt.timestamp())

        sync_state = self.storage.get_sync_state()
        saved_date = str(sync_state.get("quota_date") or "")
        saved_used = int(sync_state.get("quota_used_sec") or 0)
        saved_bonus = int(sync_state.get("bonus_quota_sec") or 0)
        last_contact_ts = int(sync_state.get("last_server_contact_ts") or 0)
        saved_lock_active = bool(sync_state.get("lock_active", False))
        saved_lock_remaining = max(
            0.0, float(sync_state.get("lock_remaining_sec") or 0.0)
        )
        saved_lock_reason = str(sync_state.get("lock_reason") or "")
        saved_was_muted = bool(sync_state.get("was_muted_before_lock", False))
        saved_pause_until = max(0, int(sync_state.get("pause_until") or 0))
        self.pause_until = saved_pause_until if saved_pause_until > now_utc_ts else 0

        self.quota_date: str = today_str
        # Chống chỉnh lùi ngày đồng hồ Windows ngoại tuyến (M6): nếu DB đã ghi nhận sử dụng/khóa
        # ở ngày lớn hơn `today_str`, giữ nguyên ngày & thời lượng đã dùng thay vì reset về 0.
        clock_rolled_back = (
            bool(saved_date)
            and saved_date > today_str
            and (saved_used > 0 or saved_bonus > 0 or saved_lock_active)
        )
        if saved_date == today_str or clock_rolled_back:
            self.quota_date = saved_date
            self._quota_used_float = float(max(0, saved_used))
            self.bonus_quota_sec = max(0, saved_bonus)
        else:
            self._quota_used_float = 0.0
            self.bonus_quota_sec = 0

        self.fail_open_active: bool = self._evaluate_fail_open(
            now_utc_ts=now_utc_ts,
            last_server_contact_ts=last_contact_ts,
        )

        state_needs_persist = False
        reset_groups_on_init = False

        if self.fail_open_active:
            if saved_lock_active:
                self.audio_controller.on_lock_exit(saved_was_muted)
                state_needs_persist = True
        elif self.lock_duration_sec is not None:
            # Chế độ Test có thời hạn khóa: khôi phục ngay nếu đang khóa dở (lock_active=1 & lock_remaining_sec > 0)
            if saved_lock_active and saved_lock_remaining > 0.0:
                self.lock_active = True
                self.lock_remaining_sec = float(saved_lock_remaining)
                self.lock_reason = saved_lock_reason or "quota_exceeded"
                self.was_muted_before_lock = saved_was_muted
                self.audio_controller.was_muted_before_lock = saved_was_muted
                self._is_locked_by_enforcer = True
                self.quota_date = saved_date or today_str
                self._quota_used_float = float(max(0, saved_used))
            elif saved_date != today_str:
                state_needs_persist = True
                reset_groups_on_init = True
        else:
            # Chế độ Chuẩn Đồ án (lock_duration_sec is None)
            if (saved_date == today_str or clock_rolled_back) and saved_lock_active:
                weekday, slot = get_schedule_slot(now_wall_dt)
                allowed_by_schedule = bool(self.schedule_7x48[weekday][slot] == 1)
                quota_exceeded = (
                    self.quota_used_sec >= self._resolve_daily_quota_sec(now_wall_dt)
                )
                is_manual_lock = bool(
                    saved_lock_reason
                    and saved_lock_reason not in ("quota_exceeded", "outside_schedule", "schedule_restricted")
                )
                if quota_exceeded or not allowed_by_schedule or is_manual_lock:
                    self.lock_active = True
                    self.lock_remaining_sec = 0.0
                    self.lock_reason = saved_lock_reason or (
                        "quota_exceeded"
                        if quota_exceeded
                        else "schedule_restricted"
                    )
                    self._manual_lock_active = is_manual_lock
                    self.was_muted_before_lock = saved_was_muted
                    self.audio_controller.was_muted_before_lock = saved_was_muted
                    self._is_locked_by_enforcer = True
                else:
                    self.audio_controller.on_lock_exit(saved_was_muted)
                    state_needs_persist = True
            elif saved_date != today_str and not clock_rolled_back:
                if saved_lock_active:
                    self.audio_controller.on_lock_exit(saved_was_muted)
                state_needs_persist = True
                reset_groups_on_init = True

        # Theo dõi các mốc cảnh báo đã phát trong ngày để không ghi trùng lặp
        initial_remaining = self.get_remaining_sec(now_wall_dt)
        for threshold in WARNING_THRESHOLDS_SEC:
            if self.quota_used_sec > 0 and initial_remaining < threshold:
                self._warned_thresholds.add(threshold)

        # Đồng bộ lại sync_state nếu vừa bước sang ngày mới hoặc thay đổi trạng thái fail_open/lock
        if (
            state_needs_persist
            or bool(sync_state.get("fail_open_active")) != self.fail_open_active
            or bool(sync_state.get("lock_active", False)) != self.lock_active
        ):
            self.persist_state(reset_group_used=reset_groups_on_init)

    @property
    def quota_used_sec(self) -> int:
        """Tổng số giây trẻ đã thực sự sử dụng máy trong ngày hiện tại."""
        return int(round(self._quota_used_float))

    @quota_used_sec.setter
    def quota_used_sec(self, value: int | float) -> None:
        self._quota_used_float = max(0.0, float(value))

    @property
    def daily_quota_min(self) -> int | float:
        """Hạn mức phút sử dụng tối đa của ngày hiện tại (hỗ trợ cả int, float và dict weekday/weekend)."""
        now_dt = _to_utc7_datetime(self.wall_time_fn())
        return self._resolve_daily_quota_min(now_dt)

    @property
    def daily_quota_sec(self) -> int:
        """Hạn mức giây sử dụng tối đa của ngày hiện tại."""
        now_dt = _to_utc7_datetime(self.wall_time_fn())
        return self._resolve_daily_quota_sec(now_dt)

    @property
    def remaining_sec(self) -> int:
        """Số giây hạn mức còn lại trong ngày hiện tại."""
        return max(0, self.daily_quota_sec - self.quota_used_sec)

    @property
    def in_grace_period(self) -> bool:
        """Trả về True nếu đang trong thời gian đếm ngược ân hạn trước khi khóa máy."""
        return (
            self._grace_start_mono is not None
            and not self._is_locked_by_enforcer
            and not self.lock_active
        )

    @property
    def grace_remaining_sec(self) -> float:
        """Số giây ân hạn còn lại (đo bằng Monotonic Clock)."""
        if self.lock_active or self._is_locked_by_enforcer:
            return 0.0
        if self._grace_start_mono is None:
            return float(self.grace_period_sec)
        now_mono = float(self.monotonic_fn())
        elapsed = max(0.0, now_mono - self._grace_start_mono)
        return max(0.0, float(self.grace_period_sec) - elapsed)

    def _resolve_base_daily_quota_min(self, wall_dt: datetime) -> float:
        """Xác định hạn mức phút gốc từ policy (chưa cộng thời gian thưởng ADD_TIME)."""
        raw = self._raw_daily_quota_min
        if isinstance(raw, dict):
            is_weekend = wall_dt.weekday() >= 5
            key = "weekend" if is_weekend else "weekday"
            val = float(raw.get(key, raw.get("weekday", 120)))
        else:
            val = float(raw)
        return max(0.0, val)

    def _resolve_daily_quota_min(self, wall_dt: datetime) -> int | float:
        """Xác định hạn mức phút trong ngày từ cấu hình policy + thời gian thưởng ADD_TIME."""
        base_min = self._resolve_base_daily_quota_min(wall_dt)
        bonus_min = float(max(0, getattr(self, "bonus_quota_sec", 0))) / 60.0
        val = max(0.0, base_min + bonus_min)
        if val.is_integer():
            return int(val)
        return val

    def _resolve_daily_quota_sec(self, wall_dt: datetime) -> int:
        """Quy đổi hạn mức ngày ra số giây nguyên (bao gồm cả thời gian thưởng ADD_TIME)."""
        base_min = self._resolve_base_daily_quota_min(wall_dt)
        base_sec = max(0, int(round(base_min * 60.0)))
        bonus_sec = max(0, int(getattr(self, "bonus_quota_sec", 0)))
        return base_sec + bonus_sec

    def reload_policy(self, policy_dict: dict[str, Any] | None = None) -> bool:
        """
        Nạp nóng cấu hình chính sách từ policy_dict được truyền vào hoặc từ policy_cache trong LocalStorage
        mà không làm mất quota_used_sec hiện tại trong ngày.
        - Nếu máy đang bị khóa (lock_active == True) và chính sách mới gỡ bỏ điều kiện chặn
          (ví dụ tăng daily_quota_min lớn hơn quota_used_sec và khung giờ 7x48 hiện tại là 1):
          lập tức mở khóa, khôi phục trạng thái âm thanh trước khi khóa, ghi sự kiện 'unlocked'
          (reason='policy_updated') vào event_queue và cập nhật ngay sync_state.
        Trả về True nếu vừa gỡ khóa tự động nhờ cập nhật chính sách.
        """
        if policy_dict is not None:
            self._fallback_policy = dict(policy_dict)
            active_policy = dict(policy_dict)
        else:
            cached = self.storage.get_policy()
            if cached is not None and isinstance(cached.get("policy"), dict):
                active_policy = dict(cached["policy"])
                if "policy_id" not in active_policy and "policy_id" in cached:
                    active_policy["policy_id"] = cached["policy_id"]
            else:
                active_policy = dict(self._fallback_policy)

        self.policy_id = int(active_policy.get("policy_id", 1))
        raw_quota = active_policy.get("daily_quota_min", 120)
        if isinstance(raw_quota, dict):
            w_day = float(raw_quota.get("weekday", 120))
            w_end = float(raw_quota.get("weekend", 120))
            self._raw_daily_quota_min = {
                "weekday": int(w_day) if w_day.is_integer() else w_day,
                "weekend": int(w_end) if w_end.is_integer() else w_end,
            }
        else:
            f_quota = float(raw_quota)
            self._raw_daily_quota_min = (
                int(f_quota) if f_quota.is_integer() else f_quota
            )

        self.grace_period_sec = max(0, int(active_policy.get("grace_period_sec", 60)))
        if "schedule_grace_sec" in active_policy and active_policy["schedule_grace_sec"] is not None:
            self.schedule_grace_sec = max(0, int(active_policy["schedule_grace_sec"]))
        else:
            # Ngoài khung giờ cho phép phải khóa trong vòng <= 5 giây theo đặc tả F1
            self.schedule_grace_sec = min(self.grace_period_sec, 3)
        self.idle_timeout_sec = max(1, int(active_policy.get("idle_timeout_sec", 300)))
        if (
            "offline_fail_open_days" in active_policy
            and active_policy["offline_fail_open_days"] is not None
        ):
            try:
                self.offline_fail_open_days = max(
                    1, min(30, int(active_policy["offline_fail_open_days"]))
                )
            except (TypeError, ValueError):
                pass

        if (
            "lock_duration_sec" in active_policy
            and active_policy["lock_duration_sec"] is not None
        ):
            ld_val = float(active_policy["lock_duration_sec"])
            self.lock_duration_sec = ld_val if ld_val > 0.0 else None

        raw_schedule = active_policy.get("schedule_7x48")
        if raw_schedule is None:
            raw_schedule = active_policy.get("weekly_schedule")

        if (
            isinstance(raw_schedule, list)
            and len(raw_schedule) == 7
            and all(isinstance(row, list) and len(row) == 48 for row in raw_schedule)
        ):
            self.schedule_7x48 = [
                [1 if int(cell) != 0 else 0 for cell in row] for row in raw_schedule
            ]
        else:
            self.schedule_7x48 = build_default_schedule_7x48(1)

        if "pause_until" in active_policy and active_policy["pause_until"] is not None:
            try:
                self.pause_until = max(0, int(active_policy["pause_until"]))
            except (TypeError, ValueError):
                pass

        # Kiểm tra gỡ khóa tức thì nếu máy đang khóa và chính sách mới đã cấp thêm quyền
        if getattr(self, "lock_active", False):
            wall_dt = _to_utc7_datetime(self.wall_time_fn())
            now_utc_ts = int(wall_dt.timestamp())
            weekday, slot = get_schedule_slot(wall_dt)
            daily_quota_sec = self._resolve_daily_quota_sec(wall_dt)
            allowed_by_schedule = bool(self.schedule_7x48[weekday][slot] == 1)
            quota_exceeded = self.quota_used_sec >= daily_quota_sec

            if not getattr(self, "_manual_lock_active", False) and not quota_exceeded and allowed_by_schedule:
                self._exit_lock_and_restore_audio(
                    now_utc_ts=now_utc_ts,
                    unlock_reason="policy_updated",
                    reset_cycle_quota=False,
                    reset_group_used=False,
                )
                # Cập nhật lại tập mốc cảnh báo theo thời lượng còn lại mới
                new_remaining = max(0, daily_quota_sec - self.quota_used_sec)
                self._warned_thresholds = {
                    t for t in self._warned_thresholds if new_remaining <= t
                }
                return True

        return False

    def get_remaining_sec(self, wall_dt: datetime | None = None) -> int:
        """Tính số giây sử dụng còn lại trong ngày theo hạn mức hiện tại."""
        dt = (
            _to_utc7_datetime(self.wall_time_fn())
            if wall_dt is None
            else _to_utc7_datetime(wall_dt)
        )
        quota_sec = self._resolve_daily_quota_sec(dt)
        return max(0, quota_sec - self.quota_used_sec)

    def _evaluate_fail_open(self, now_utc_ts: int, last_server_contact_ts: int) -> bool:
        """
        Kiểm tra điều kiện Fail-Open:
        Nếu last_server_contact_ts > 0 và mất kết nối quá `offline_fail_open_days` ngày
        (mặc định 4 ngày = 345,600 giây) -> True.
        """
        if last_server_contact_ts <= 0:
            return False
        threshold_sec = max(1, int(getattr(self, "offline_fail_open_days", 4))) * 86400
        return (now_utc_ts - last_server_contact_ts) > threshold_sec

    def sync_trusted_wall_clock(self, server_time_ts: int) -> None:
        """
        Đặt lại độ lệch chống chỉnh đồng hồ tiến sau khi đồng bộ thành công giờ chuẩn từ Server.
        """
        self._tamper_wall_offset_sec = 0.0
        self._prev_wall_ts = float(int(server_time_ts))
        self._prev_wall_mono = float(self.monotonic_fn())

    def _get_device_identity(self) -> tuple[str, int]:
        """Lấy (device_id, child_id) từ device_config (không giải mã DPAPI) hoặc dùng định danh mặc định."""
        try:
            if hasattr(self.storage, "get_device_identity"):
                ident = self.storage.get_device_identity()
                if ident is not None:
                    return str(ident[0]), int(ident[1])
            else:
                cfg = self.storage.get_device_config()
                if cfg is not None:
                    return str(cfg["device_id"]), int(cfg["child_id"])
        except Exception:
            pass

        fallback_device_id = str(
            self._fallback_policy.get(
                "device_id", "0-00000000-0000-0000-0000-000000000000"
            )
        )
        fallback_child_id = int(self._fallback_policy.get("child_id", 1))
        return fallback_device_id, max(1, fallback_child_id)

    def _enqueue_enforcer_event(
        self,
        now_utc_ts: int,
        event_type: str,
        subject: str,
        duration_sec: int = 0,
    ) -> int:
        """Ghi sự kiện (quota_warning, locked, unlock_attempt_blocked, unlocked) vào bảng event_queue."""
        device_id, child_id = self._get_device_identity()
        return self.storage.enqueue_event(
            ts=max(0, int(now_utc_ts)),
            device_id=device_id,
            child_id=child_id,
            event_type=event_type,
            subject=subject,
            duration_sec=max(0, int(duration_sec)),
            policy_id=max(0, int(self.policy_id)),
        )

    def reset_cycle(self) -> None:
        """
        Đặt lại toàn bộ bộ đếm thời gian sử dụng, mốc cảnh báo 10/5/1 phút, bộ đếm ân hạn
        và trạng thái khóa để bắt đầu một chu kỳ sử dụng mới.
        """
        self._quota_used_float = 0.0
        self.bonus_quota_sec = 0
        self._warned_thresholds.clear()
        self._grace_start_mono = None
        self._grace_reason = None
        self._is_locked_by_enforcer = False
        self._manual_lock_active = False
        self.lock_active = False
        self.lock_remaining_sec = 0.0
        self.lock_reason = ""
        self._last_relock_mono = None

    def add_time(self, minutes: int | float) -> dict[str, Any]:
        """
        Cộng thêm thời gian sử dụng trong ngày (lệnh khẩn ADD_TIME từ phụ huynh):
        - Tăng `bonus_quota_sec` thêm `minutes * 60` giây (tự động phản ánh vào `daily_quota_min`,
          `daily_quota_sec` và `remaining_sec`).
        - Ghi nhận ngay xuống SQLite `sync_state`.
        - Nếu máy đang bị khóa hoặc đang đếm ngược ân hạn do hết hạn mức ngày và sau khi cộng giờ
          đã còn hạn mức (trong khung giờ cho phép), lập tức gỡ khóa / hủy ân hạn.
        """
        mins_f = float(minutes)
        if mins_f <= 0.0:
            raise ValueError("Số phút cộng thêm (minutes) phải lớn hơn 0.")

        added_sec = max(1, int(round(mins_f * 60.0)))
        self.bonus_quota_sec = max(0, int(self.bonus_quota_sec)) + added_sec

        wall_dt = _to_utc7_datetime(self.wall_time_fn())
        now_utc_ts = int(wall_dt.timestamp())
        weekday, slot = get_schedule_slot(wall_dt)
        daily_quota_sec = self._resolve_daily_quota_sec(wall_dt)
        allowed_by_schedule = bool(self.schedule_7x48[weekday][slot] == 1)
        quota_exceeded = self.quota_used_sec >= daily_quota_sec

        new_remaining = max(0, daily_quota_sec - self.quota_used_sec)
        self._warned_thresholds = {
            t for t in self._warned_thresholds if new_remaining <= t
        }

        unlocked_now = False
        if (
            self.lock_active
            and not getattr(self, "_manual_lock_active", False)
            and not quota_exceeded
            and allowed_by_schedule
        ):
            self._exit_lock_and_restore_audio(
                now_utc_ts=now_utc_ts,
                unlock_reason="add_time",
                reset_cycle_quota=False,
                reset_group_used=False,
            )
            unlocked_now = True
        else:
            if not quota_exceeded and allowed_by_schedule:
                self._grace_start_mono = None
                self._grace_reason = None
            self.persist_state()

        mins_out: int | float = int(mins_f) if mins_f.is_integer() else mins_f
        return {
            "added_minutes": mins_out,
            "added_sec": added_sec,
            "bonus_quota_sec": self.bonus_quota_sec,
            "daily_quota_min": self.daily_quota_min,
            "daily_quota_sec": daily_quota_sec,
            "quota_used_sec": self.quota_used_sec,
            "remaining_sec": new_remaining,
            "unlocked": unlocked_now,
        }

    add_bonus_minutes = add_time
    grant_extra_time = add_time

    def lock_now(
        self,
        reason: str = "Parent command",
        *,
        safe_mode: bool = False,
    ) -> dict[str, Any]:
        """
        Thực thi lệnh khẩn LOCK từ phụ huynh:
        - Đặt `lock_active = True`, `lock_reason = reason` và lưu xuống SQLite `sync_state`.
        - Nếu `safe_mode=True` hoặc `self.dry_run=True`, chỉ ghi nhận trạng thái giả lập
          mà KHÔNG gọi Win32 `LockWorkStation()` hay tắt loa thật.
        """
        clean_reason = str(reason or "Parent command").strip() or "Parent command"
        # Lệnh LOCK chủ động từ phụ huynh luôn ưu tiên hơn chế độ Tạm nghỉ (PAUSE)
        self.pause_until = 0
        self._grace_start_mono = None
        self._grace_reason = None
        self._is_locked_by_enforcer = True
        self._manual_lock_active = True
        self.lock_active = True
        self.lock_reason = clean_reason
        self.lock_remaining_sec = (
            float(self.lock_duration_sec)
            if self.lock_duration_sec is not None
            else 0.0
        )
        self._last_relock_mono = None

        is_safe = bool(safe_mode or self.dry_run)
        workstation_locked = True
        if not is_safe:
            self.was_muted_before_lock = bool(self.audio_controller.on_lock_enter())
            workstation_locked = bool(self.lock_workstation_fn())
            if not workstation_locked:
                logger.error(
                    "[LOCK] lock_workstation_fn() trả về False cho lệnh LOCK (reason=%s).",
                    clean_reason,
                )

        if is_safe or workstation_locked:
            now_utc_ts = int(_to_utc7_datetime(self.wall_time_fn()).timestamp())
            self._enqueue_enforcer_event(
                now_utc_ts=now_utc_ts,
                event_type="locked",
                subject="manual_lock",
                duration_sec=self.quota_used_sec,
            )

        self.persist_state()
        if self.on_lock is not None:
            self.on_lock(self.lock_reason)

        return {
            "lock_active": self.lock_active,
            "lock_reason": self.lock_reason,
            "safe_mode": is_safe,
            "workstation_locked": workstation_locked,
        }

    force_lock = lock_now
    lock = lock_now

    def unlock_now(
        self,
        reason: str = "Parent command",
        *,
        safe_mode: bool = False,
    ) -> dict[str, Any]:
        """
        Thực thi lệnh khẩn UNLOCK từ phụ huynh:
        - Gỡ trạng thái khóa (`lock_active = False`, `lock_reason = ""`) và lưu xuống SQLite `sync_state`.
        - Khôi phục loa hệ thống nếu không ở chế độ `safe_mode` / `dry_run`.
        """
        clean_reason = str(reason or "Parent command").strip() or "Parent command"
        is_safe = bool(safe_mode or self.dry_run)
        if not is_safe:
            self.audio_controller.on_lock_exit(self.was_muted_before_lock)

        self.was_muted_before_lock = False
        self.lock_active = False
        self.lock_remaining_sec = 0.0
        self.lock_reason = ""
        self._is_locked_by_enforcer = False
        self._manual_lock_active = False
        self._grace_start_mono = None
        self._grace_reason = None
        self._last_relock_mono = None

        now_utc_ts = int(_to_utc7_datetime(self.wall_time_fn()).timestamp())
        self._enqueue_enforcer_event(
            now_utc_ts=now_utc_ts,
            event_type="unlocked",
            subject=clean_reason,
            duration_sec=self.quota_used_sec,
        )

        self.persist_state()
        if self.on_unlock is not None:
            self.on_unlock(clean_reason)

        return {
            "lock_active": self.lock_active,
            "unlock_reason": clean_reason,
            "safe_mode": is_safe,
        }

    force_unlock = unlock_now
    unlock = unlock_now

    def is_paused(self, now_utc_ts: int | None = None) -> bool:
        """Trả về True nếu thiết bị đang trong khoảng thời gian tạm nghỉ (pause_until > now)."""
        if self.pause_until <= 0:
            return False
        ts_now = (
            int(_to_utc7_datetime(self.wall_time_fn()).timestamp())
            if now_utc_ts is None
            else int(now_utc_ts)
        )
        return self.pause_until > ts_now

    def get_pause_remaining_sec(self, now_utc_ts: int | None = None) -> int:
        """Số giây còn lại của chế độ tạm nghỉ (0 nếu không tạm nghỉ)."""
        if self.pause_until <= 0:
            return 0
        ts_now = (
            int(_to_utc7_datetime(self.wall_time_fn()).timestamp())
            if now_utc_ts is None
            else int(now_utc_ts)
        )
        return max(0, self.pause_until - ts_now)

    def set_pause_until(self, pause_until_ts: int) -> None:
        """Bật/tắt chế độ tạm nghỉ tới mốc Unix timestamp `pause_until_ts` (0 = kết thúc tạm nghỉ)."""
        wall_dt = _to_utc7_datetime(self.wall_time_fn())
        now_utc_ts = int(wall_dt.timestamp())
        clean_ts = max(0, int(pause_until_ts))
        effective_ts = clean_ts if clean_ts > now_utc_ts else 0
        if effective_ts == self.pause_until:
            return
        self.pause_until = effective_ts
        if self.pause_until > now_utc_ts:
            self._grace_start_mono = None
            self._grace_reason = None
            if self.lock_active:
                self._exit_lock_and_restore_audio(
                    now_utc_ts=now_utc_ts,
                    unlock_reason="pause_mode",
                    reset_cycle_quota=False,
                    reset_group_used=False,
                )
                return
        self.persist_state()

    def set_fail_open(self, active: bool) -> None:
        """
        Cập nhật cờ `fail_open_active` từ tầng đồng bộ mạng (`SyncClient`) và lưu xuống SQLite.
        Nếu bật Fail-Open trong lúc máy đang khóa, tự động gỡ khóa cưỡng chế.
        """
        new_state = bool(active)
        if new_state != self.fail_open_active:
            self.fail_open_active = new_state
            self._grace_start_mono = None
            self._grace_reason = None
            self._is_locked_by_enforcer = False
            if self.fail_open_active and self.lock_active:
                wall_dt = _to_utc7_datetime(self.wall_time_fn())
                now_utc_ts = int(wall_dt.timestamp())
                self._exit_lock_and_restore_audio(
                    now_utc_ts=now_utc_ts,
                    unlock_reason="fail_open",
                    reset_cycle_quota=False,
                    reset_group_used=False,
                )
                return
        self.persist_state()

    def _exit_lock_and_restore_audio(
        self,
        now_utc_ts: int,
        unlock_reason: str,
        reset_cycle_quota: bool = False,
        reset_group_used: bool = False,
        events_out: list[dict[str, Any]] | None = None,
    ) -> None:
        """
        Thực hiện quy trình mở khóa chuẩn:
        1. Khôi phục nguyên trạng âm thanh trước lúc khóa qua SystemAudioController.on_lock_exit.
        2. Đặt lại các cờ lock_active, lock_remaining_sec, lock_reason (và tùy chọn reset_cycle).
        3. Ghi sự kiện 'unlocked' vào event_queue và lưu ngay xuống sync_state.
        """
        used_before = self.quota_used_sec
        self.audio_controller.on_lock_exit(self.was_muted_before_lock)
        self.was_muted_before_lock = False

        if reset_cycle_quota:
            self.reset_cycle()
        else:
            self.lock_active = False
            self.lock_remaining_sec = 0.0
            self.lock_reason = ""
            self._is_locked_by_enforcer = False
            self._manual_lock_active = False
            self._grace_start_mono = None
            self._grace_reason = None
            self._last_relock_mono = None

        subject_str = (
            f"workstation|reason={unlock_reason}"
            if unlock_reason == "policy_updated"
            else "workstation"
        )
        self._enqueue_enforcer_event(
            now_utc_ts=now_utc_ts,
            event_type="unlocked",
            subject=subject_str,
            duration_sec=used_before,
        )
        if events_out is not None:
            events_out.append({
                "type": "unlocked",
                "subject": subject_str,
                "reason": unlock_reason,
                "metadata": {"reason": unlock_reason},
            })

        self.persist_state(reset_group_used=reset_group_used)
        if self.on_unlock is not None:
            self.on_unlock(unlock_reason)

    def persist_state(self, reset_group_used: bool = False) -> dict[str, Any]:
        """Lưu ngay quota_used_sec, quota_date, fail_open_active, trạng thái khóa, âm thanh và bonus_quota_sec vào sync_state."""
        now_m = float(self.monotonic_fn())
        self._last_persist_mono = now_m
        self._last_lock_persist_mono = now_m
        return self.storage.update_sync_state(
            quota_date=self.quota_date,
            quota_used_sec=self.quota_used_sec,
            group_used={} if reset_group_used else None,
            fail_open_active=self.fail_open_active,
            lock_active=self.lock_active,
            lock_remaining_sec=self.lock_remaining_sec,
            lock_reason=self.lock_reason,
            was_muted_before_lock=self.was_muted_before_lock,
            bonus_quota_sec=self.bonus_quota_sec,
            pause_until=self.pause_until,
        )

    def _trigger_relock_if_needed(
        self,
        now_mono: float,
        now_utc_ts: int,
        is_locked: bool,
        events_out: list[dict[str, Any]],
    ) -> bool:
        """
        Kiểm tra nếu máy đang trong trạng thái khóa (lock_active == True) nhưng người dùng
        vừa mở khóa/đăng nhập lại (is_locked == False) -> dừng media, giữ tắt tiếng, gọi lại
        LockWorkStation() với debounce relock_cooldown_sec = 1.5s và ghi sự kiện unlock_attempt_blocked.
        """
        if is_locked:
            return False

        can_relock = (self._last_relock_mono is None) or (
            (now_mono - self._last_relock_mono) >= (self.relock_cooldown_sec - 1e-9)
        )
        if not can_relock:
            return False

        self._last_relock_mono = now_mono
        self.relock_count += 1
        reason_str = self.lock_reason or "quota_exceeded"
        rem_sec = max(0.0, float(self.lock_remaining_sec))
        subject_meta = (
            f"workstation|reason={reason_str}|lock_remaining_sec={rem_sec:.1f}"
        )

        # Đảm bảo dừng media và giữ tắt tiếng mà không ghi đè was_muted_before_lock gốc
        self.audio_controller.enforce_locked_silence()

        self._enqueue_enforcer_event(
            now_utc_ts=now_utc_ts,
            event_type="unlock_attempt_blocked",
            subject=subject_meta,
            duration_sec=int(round(rem_sec)),
        )
        ev_dict: dict[str, Any] = {
            "type": "unlock_attempt_blocked",
            "subject": subject_meta,
            "reason": reason_str,
            "lock_remaining_sec": rem_sec,
            "metadata": {
                "reason": reason_str,
                "lock_remaining_sec": rem_sec,
            },
        }
        events_out.append(ev_dict)

        if self.on_relock is not None:
            self.on_relock(reason_str, rem_sec)
        if self.on_lock is not None:
            self.on_lock(reason_str)
        if not self.dry_run:
            self.lock_workstation_fn()

        return True

    def tick(self) -> dict[str, Any]:
        """
        Thực hiện một nhịp kiểm tra của bộ đếm thời gian sử dụng và cưỡng chế khóa máy:
        1. Tính delta bằng Monotonic Clock và chặn cú nhảy Sleep/Hibernate (delta > max_delta_sec).
        2. Kiểm tra sang ngày mới (UTC+7) và trạng thái Fail-Open 4 ngày từ sync_state.
        3. Nếu đang ở trạng thái khóa (lock_active == True):
           - Không cộng thêm quota_used_sec (is_counting = False).
           - Chế độ Test (lock_duration_sec > 0): đếm lùi lock_remaining_sec thuần bằng monotonic delta;
             khi <= 0 thì mở khóa, khôi phục loa, ghi sự kiện 'unlocked', gọi reset_cycle() và bật cycle_reset_required = True.
           - Chế độ Chuẩn Đồ án (lock_duration_sec is None): mở khóa & khôi phục loa khi sang ngày mới,
             vào lại khung giờ hợp lệ hoặc khi kích hoạt Fail-Open.
           - Nếu vẫn trong thời gian khóa và phát hiện is_workstation_locked() == False: gọi Re-lock ngay
             (có debounce 1.5s) và ghi sự kiện 'unlock_attempt_blocked'.
           - Lưu định kỳ trạng thái khóa xuống SQLite mỗi 5.0 giây.
        4. Nếu chưa khóa: cộng delta khi active, phát cảnh báo 10/5/1 phút, đếm ngược ân hạn rồi
           gọi on_lock_enter() (dừng media + tắt tiếng) và kích hoạt khóa màn hình.
        """
        now_mono = float(self.monotonic_fn())
        raw_delta = now_mono - self.prev_mono
        self.prev_mono = now_mono
        delta = max(0.0, raw_delta)

        raw_wall_dt = _to_utc7_datetime(self.wall_time_fn())
        raw_now_utc_ts = int(raw_wall_dt.timestamp())

        is_locked = bool(self.is_locked_fn())
        raw_idle = self.idle_sec_fn()
        idle_sec = 0.0 if raw_idle is None else max(0.0, float(raw_idle))
        is_sleep_jump = delta > self.max_delta_sec
        is_idle = (raw_idle is not None) and (idle_sec >= float(self.idle_timeout_sec))
        monotonic_step = 0.0 if is_sleep_jump else delta

        # Phát hiện chỉnh lùi hoặc chỉnh tiến đồng hồ cục bộ (> ±120 giây) ngay cả khi ngoại tuyến
        if self._prev_wall_ts is not None and self._prev_wall_mono is not None:
            wall_step = float(raw_now_utc_ts) - self._prev_wall_ts
            mono_step_raw = max(0.0, now_mono - self._prev_wall_mono)
            jump_diff = wall_step - mono_step_raw
            if jump_diff < -120.0:
                self.clock_tamper_detected = True
                if self._tamper_wall_offset_sec > 0.0:
                    # Nếu đồng hồ được chỉnh lùi lại gần giờ thực sau cú nhảy tiến trước đó -> giảm bù tương ứng
                    self._tamper_wall_offset_sec = max(
                        0.0, self._tamper_wall_offset_sec + jump_diff
                    )
                self._enqueue_enforcer_event(
                    now_utc_ts=max(int(self._prev_wall_ts), raw_now_utc_ts),
                    event_type="quota_warning",
                    subject="clock_tamper_rollback",
                    duration_sec=self.quota_used_sec,
                )
            elif not is_sleep_jump and jump_diff > 120.0:
                self.clock_tamper_detected = True
                self._tamper_wall_offset_sec += jump_diff
                effective_ts_now = max(
                    0, int(round(raw_now_utc_ts - self._tamper_wall_offset_sec))
                )
                logger.warning(
                    "[CHỐNG CHỈNH ĐỒNG HỒ] Phát hiện đồng hồ hệ thống nhảy tiến bất thường +%ds "
                    "(tổng độ lệch bỏ qua=%.0fs) -> giữ nguyên ngày hạn mức %s.",
                    int(round(jump_diff)),
                    self._tamper_wall_offset_sec,
                    self.quota_date,
                )
                self._enqueue_enforcer_event(
                    now_utc_ts=effective_ts_now,
                    event_type="quota_warning",
                    subject="clock_tamper_forward",
                    duration_sec=self.quota_used_sec,
                )
        self._prev_wall_ts = float(raw_now_utc_ts)
        self._prev_wall_mono = now_mono

        effective_now_utc_ts = (
            max(0, int(round(raw_now_utc_ts - self._tamper_wall_offset_sec)))
            if self._tamper_wall_offset_sec > 0.0
            else raw_now_utc_ts
        )
        wall_dt = (
            _to_utc7_datetime(effective_now_utc_ts)
            if self._tamper_wall_offset_sec > 0.0
            else raw_wall_dt
        )
        today_str = wall_dt.strftime("%Y-%m-%d")
        now_utc_ts = effective_now_utc_ts
        weekday, slot = get_schedule_slot(wall_dt)

        state_changed_should_persist = False
        day_rolled_over = False
        locked_this_tick = False
        relocked_this_tick = False
        unlocked_this_tick = False
        cycle_reset_required = False
        warnings_this_tick: list[int] = []
        events_this_tick: list[dict[str, Any]] = []

        # 1. Kiểm tra qua ngày mới theo giờ hệ thống UTC+7 đã khử nhảy tiến bất thường
        #    (M6: chỉ reset khi tiến sang ngày lớn hơn một cách tự nhiên)
        if today_str > self.quota_date:
            if self.lock_active and self.lock_duration_sec is not None:
                self.quota_date = today_str
            else:
                was_locked_before_new_day = self.lock_active
                self.quota_date = today_str
                if was_locked_before_new_day:
                    unlocked_this_tick = True
                    cycle_reset_required = True
                    self._exit_lock_and_restore_audio(
                        now_utc_ts=now_utc_ts,
                        unlock_reason="new_day_reset",
                        reset_cycle_quota=True,
                        reset_group_used=True,
                        events_out=events_this_tick,
                    )
                else:
                    self.reset_cycle()
                    state_changed_should_persist = True
                    day_rolled_over = True

        # 2. Kiểm tra trạng thái mất kết nối Server quá ngưỡng Fail-Open (theo offline_fail_open_days)
        sync_state = self.storage.get_sync_state()
        last_contact_ts = int(sync_state.get("last_server_contact_ts") or 0)
        new_fail_open = self._evaluate_fail_open(
            now_utc_ts=now_utc_ts,
            last_server_contact_ts=last_contact_ts,
        )
        if new_fail_open != self.fail_open_active:
            self.fail_open_active = new_fail_open
            self._grace_start_mono = None
            self._grace_reason = None
            self._is_locked_by_enforcer = False
            if self.fail_open_active and self.lock_active:
                unlocked_this_tick = True
                self._exit_lock_and_restore_audio(
                    now_utc_ts=now_utc_ts,
                    unlock_reason="fail_open",
                    reset_cycle_quota=False,
                    reset_group_used=False,
                    events_out=events_this_tick,
                )
            else:
                state_changed_should_persist = True

        daily_quota_sec = self._resolve_daily_quota_sec(wall_dt)
        allowed_by_schedule = bool(self.schedule_7x48[weekday][slot] == 1)

        # 2.5. Kiểm tra chế độ Tạm nghỉ (F4 Bonus: tạm dừng khóa máy & đếm quota tới pause_until, tự hết hạn)
        pause_active = False
        if self.pause_until > 0:
            if raw_now_utc_ts >= self.pause_until:
                self.pause_until = 0
                state_changed_should_persist = True
            else:
                pause_active = True

        # 3. Xử lý khi đang tạm nghỉ hoặc khóa cưỡng chế
        # Lệnh khóa chủ động từ phụ huynh (_manual_lock_active) luôn ưu tiên hơn PAUSE
        if pause_active and not getattr(self, "_manual_lock_active", False):
            if self.lock_active:
                unlocked_this_tick = True
                self._exit_lock_and_restore_audio(
                    now_utc_ts=now_utc_ts,
                    unlock_reason="pause_mode",
                    reset_cycle_quota=False,
                    reset_group_used=False,
                    events_out=events_this_tick,
                )
            self._grace_start_mono = None
            self._grace_reason = None
            self._is_locked_by_enforcer = False
            is_counting = False
            effective_delta = 0.0
            remaining_sec = max(0, daily_quota_sec - self.quota_used_sec)
            grace_remaining_sec = float(self.grace_period_sec)
            status_str = "PAUSED"
        elif self.lock_active and not self.fail_open_active:
            is_counting = False
            effective_delta = 0.0

            if self.lock_duration_sec is not None:
                # Chế độ Test có thời hạn khóa: đếm lùi thuần túy bằng Monotonic Clock
                self.lock_remaining_sec = max(
                    0.0, self.lock_remaining_sec - monotonic_step
                )
                if self.lock_remaining_sec <= 1e-9:
                    unlocked_this_tick = True
                    cycle_reset_required = True
                    self._exit_lock_and_restore_audio(
                        now_utc_ts=now_utc_ts,
                        unlock_reason="lock_duration_expired",
                        reset_cycle_quota=True,
                        reset_group_used=True,
                        events_out=events_this_tick,
                    )
                    state_changed_should_persist = False
                    day_rolled_over = False
                    status_str = "UNLOCKED"
                else:
                    status_str = "LOCKED"
                    relocked_this_tick = self._trigger_relock_if_needed(
                        now_mono=now_mono,
                        now_utc_ts=now_utc_ts,
                        is_locked=is_locked,
                        events_out=events_this_tick,
                    )
                    if relocked_this_tick or (
                        (now_mono - self._last_lock_persist_mono)
                        >= (self.lock_persist_interval_sec - 1e-9)
                    ):
                        self.persist_state()
                        state_changed_should_persist = False
            else:
                # Chế độ Chuẩn Đồ án (lock_duration_sec is None): duy trì khóa tới khi hết điều kiện chặn
                # (Khóa khẩn cấp từ phụ huynh `_manual_lock_active` chỉ mở khi nhận lệnh UNLOCK / Fail-Open / qua ngày mới)
                quota_exceeded_now = self.quota_used_sec >= daily_quota_sec
                still_violated = (
                    getattr(self, "_manual_lock_active", False)
                    or quota_exceeded_now
                    or (not allowed_by_schedule)
                )
                if not still_violated:
                    unlocked_this_tick = True
                    self._exit_lock_and_restore_audio(
                        now_utc_ts=now_utc_ts,
                        unlock_reason="condition_cleared",
                        reset_cycle_quota=False,
                        reset_group_used=False,
                        events_out=events_this_tick,
                    )
                    state_changed_should_persist = False
                    status_str = "UNLOCKED"
                else:
                    status_str = "LOCKED"
                    relocked_this_tick = self._trigger_relock_if_needed(
                        now_mono=now_mono,
                        now_utc_ts=now_utc_ts,
                        is_locked=is_locked,
                        events_out=events_this_tick,
                    )
                    if relocked_this_tick or (
                        (now_mono - self._last_lock_persist_mono)
                        >= (self.lock_persist_interval_sec - 1e-9)
                    ):
                        self.persist_state()
                        state_changed_should_persist = False

            remaining_sec = max(0, daily_quota_sec - self.quota_used_sec)
            grace_remaining_sec = 0.0
        elif unlocked_this_tick and cycle_reset_required:
            # Vừa mở khóa và reset chu kỳ ngay trong nhịp này (ví dụ sang ngày mới)
            is_counting = False
            effective_delta = 0.0
            remaining_sec = max(0, daily_quota_sec - self.quota_used_sec)
            grace_remaining_sec = float(self.grace_period_sec)
            status_str = "UNLOCKED"
        else:
            # 4. Trạng thái hoạt động / đếm giờ / đếm ngược ân hạn bình thường
            is_counting = not is_sleep_jump and not is_locked and not is_idle
            effective_delta = 0.0
            if is_counting:
                effective_delta = delta
                self._quota_used_float += effective_delta

            remaining_sec = max(0, daily_quota_sec - self.quota_used_sec)

            # Kiểm tra và ghi sự kiện cảnh báo mốc 10 phút (600s), 5 phút (300s), 1 phút (60s)
            for threshold in WARNING_THRESHOLDS_SEC:
                if (
                    self.quota_used_sec > 0
                    and daily_quota_sec >= threshold
                    and 0 < remaining_sec <= threshold
                    and threshold not in self._warned_thresholds
                ):
                    self._warned_thresholds.add(threshold)
                    warnings_this_tick.append(threshold)
                    self._enqueue_enforcer_event(
                        now_utc_ts=now_utc_ts,
                        event_type="quota_warning",
                        subject=f"quota_remaining_{threshold}s",
                        duration_sec=self.quota_used_sec,
                    )
                    events_this_tick.append({
                        "type": "quota_warning",
                        "subject": f"quota_remaining_{threshold}s",
                        "threshold_sec": threshold,
                        "remaining_sec": remaining_sec,
                    })
                    if self.on_warning is not None:
                        self.on_warning(threshold, remaining_sec)

            # 5. Kiểm tra vi phạm hạn mức ngày hoặc khung giờ cấm trong lịch tuần 7x48
            quota_exceeded = self.quota_used_sec >= daily_quota_sec
            has_violation = quota_exceeded or (not allowed_by_schedule)
            grace_remaining_sec = float(self.grace_period_sec)

            if self.fail_open_active:
                self._grace_start_mono = None
                self._grace_reason = None
                self._is_locked_by_enforcer = False
                self.lock_active = False
                self.lock_remaining_sec = 0.0
                self.lock_reason = ""
                status_str = "FAIL_OPEN"
            elif not has_violation:
                self._grace_start_mono = None
                self._grace_reason = None
                self._is_locked_by_enforcer = False
                if is_locked:
                    status_str = "LOCKED"
                elif is_idle:
                    status_str = "IDLE"
                elif is_sleep_jump:
                    status_str = "SLEEP_SKIPPED"
                else:
                    status_str = "ACTIVE"
            else:
                violation_reason = (
                    "quota_exceeded" if quota_exceeded else "schedule_restricted"
                )
                effective_grace_sec = (
                    float(self.grace_period_sec)
                    if quota_exceeded
                    else float(self.schedule_grace_sec)
                )
                if self._grace_start_mono is None:
                    self._grace_start_mono = now_mono
                    self._grace_reason = violation_reason

                grace_elapsed = max(0.0, now_mono - self._grace_start_mono)
                grace_remaining_sec = max(0.0, effective_grace_sec - grace_elapsed)

                if grace_elapsed >= effective_grace_sec - 1e-9:
                    status_str = "LOCKED"
                    if not self._is_locked_by_enforcer:
                        self._is_locked_by_enforcer = True
                        self.lock_active = True
                        self.lock_reason = self._grace_reason or violation_reason
                        self.lock_remaining_sec = (
                            float(self.lock_duration_sec)
                            if self.lock_duration_sec is not None
                            else 0.0
                        )
                        self._last_relock_mono = None
                        locked_this_tick = True

                        # Dừng phát media (VK_MEDIA_STOP) và tắt tiếng loa hệ thống (lưu trạng thái gốc)
                        self.was_muted_before_lock = bool(
                            self.audio_controller.on_lock_enter()
                        )

                        self._enqueue_enforcer_event(
                            now_utc_ts=now_utc_ts,
                            event_type="locked",
                            subject="workstation",
                            duration_sec=self.quota_used_sec,
                        )
                        events_this_tick.append({
                            "type": "locked",
                            "subject": "workstation",
                            "reason": self.lock_reason,
                            "lock_remaining_sec": self.lock_remaining_sec,
                            "was_muted_before_lock": self.was_muted_before_lock,
                        })
                        self.persist_state(reset_group_used=day_rolled_over)
                        state_changed_should_persist = False
                        day_rolled_over = False
                        if self.on_lock is not None:
                            self.on_lock(self.lock_reason)
                        if not self.dry_run:
                            self.lock_workstation_fn()
                else:
                    status_str = "GRACE_PERIOD"

        # 6. Lưu định kỳ vào SQLite mỗi persist_interval_sec hoặc khi có thay đổi trạng thái quan trọng
        if state_changed_should_persist or (
            (now_mono - self._last_persist_mono) >= self.persist_interval_sec
        ):
            self.persist_state(reset_group_used=day_rolled_over)

        return {
            "now_mono": now_mono,
            "wall_time": wall_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "quota_date": self.quota_date,
            "today_str": today_str,
            "weekday": weekday,
            "slot": slot,
            "delta": delta,
            "effective_delta": effective_delta,
            "is_counting": is_counting,
            "is_idle": is_idle,
            "is_locked": is_locked,
            "is_sleep_jump": is_sleep_jump,
            "quota_used_sec": self.quota_used_sec,
            "daily_quota_sec": daily_quota_sec,
            "remaining_sec": remaining_sec,
            "idle_sec": idle_sec,
            "is_workstation_locked": is_locked,
            "fail_open_active": self.fail_open_active,
            "pause_active": pause_active,
            "pause_until": self.pause_until,
            "pause_remaining_sec": max(0, self.pause_until - raw_now_utc_ts) if pause_active else 0,
            "in_grace_period": self.in_grace_period,
            "grace_remaining_sec": grace_remaining_sec,
            "lock_active": self.lock_active,
            "lock_remaining_sec": self.lock_remaining_sec,
            "lock_reason": self.lock_reason,
            "was_muted_before_lock": self.was_muted_before_lock,
            "locked_triggered": locked_this_tick,
            "relock_triggered": relocked_this_tick,
            "relock_count": self.relock_count,
            "unlocked_triggered": unlocked_this_tick,
            "cycle_reset_required": cycle_reset_required,
            "warnings_triggered": warnings_this_tick,
            "events": events_this_tick,
            "status": status_str,
        }

    def stop(self) -> None:
        """Dừng vòng lặp theo dõi và lưu ngay trạng thái hiện tại xuống SQLite."""
        self._running = False
        self.persist_state()

    def run(
        self,
        max_ticks: int | None = None,
        stop_on_lock: bool = False,
        on_tick: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        """
        Chạy vòng lặp kiểm tra theo chu kỳ linh hoạt:
        - Khi lock_active == True: kiểm tra mỗi relock_check_interval_sec (0.5s) để Re-lock tức thì.
        - Khi hoạt động bình thường: kiểm tra mỗi tick_interval (1.0s).
        """
        self._running = True
        ticks_count = 0
        try:
            while self._running:
                snapshot = self.tick()
                ticks_count += 1
                if on_tick is not None:
                    on_tick(snapshot)
                if stop_on_lock and snapshot["locked_triggered"]:
                    break
                if max_ticks is not None and ticks_count >= max_ticks:
                    break
                sleep_sec = (
                    self.relock_check_interval_sec
                    if snapshot.get("lock_active", False)
                    else self.tick_interval
                )
                time.sleep(sleep_sec)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


def _run_cli(argv: list[str] | None = None) -> int:
    """Chế độ chạy thử trực tiếp qua CLI trên cơ sở dữ liệu SQLite tạm trong .tmp_test/."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(
        description="Familio ScreenTimeEnforcer — Chế độ chạy thử độc lập (CLI)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Chỉ in thông báo khóa màn hình ra console, không gọi LockWorkStation() thật.",
    )
    parser.add_argument(
        "--quota-min",
        type=float,
        default=1.0,
        help="Hạn mức thời gian sử dụng trong ngày (tính bằng phút, mặc định: 1).",
    )
    parser.add_argument(
        "--use-min",
        type=float,
        default=None,
        help="Bí danh của --quota-min (hỗ trợ số lẻ, ví dụ 0.5 = 30 giây).",
    )
    parser.add_argument(
        "--lock-min",
        type=float,
        default=None,
        help="Thời gian khóa máy trong chế độ Test (phút, giới hạn an toàn: 0 < lock-min <= 5.0).",
    )
    parser.add_argument(
        "--grace-sec",
        type=int,
        default=10,
        help="Thời gian ân hạn trước khi khóa máy (tính bằng giây, mặc định: 10).",
    )
    parser.add_argument(
        "--idle-sec",
        type=int,
        default=300,
        help="Ngưỡng không thao tác tối đa để tạm dừng cộng giờ (giây, mặc định: 300).",
    )
    parser.add_argument(
        "--tick-sec",
        type=float,
        default=1.0,
        help="Chu kỳ mỗi nhịp kiểm tra (giây, mặc định: 1.0).",
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=None,
        help="Đường dẫn tệp SQLite cố định để kiểm thử kịch bản Reboot.",
    )
    parser.add_argument(
        "--no-audio-control",
        action="store_true",
        help="Bỏ qua điều khiển dừng media và tắt tiếng loa khi khóa máy.",
    )
    parser.add_argument(
        "--max-ticks",
        type=int,
        default=None,
        help="Số nhịp chạy tối đa trước khi tự thoát (tùy chọn).",
    )
    args = parser.parse_args(argv)

    try:
        validated_lock_min = validate_test_lock_min(args.lock_min)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    effective_quota_min = (
        float(args.use_min) if args.use_min is not None else float(args.quota_min)
    )
    lock_duration_sec = (
        validated_lock_min * 60.0 if validated_lock_min is not None else None
    )

    DEFAULT_TMP_TEST_DIR.mkdir(parents=True, exist_ok=True)
    temp_dir_ctx = (
        None
        if args.db_path
        else tempfile.TemporaryDirectory(
            prefix="familio_screentime_", dir=str(DEFAULT_TMP_TEST_DIR)
        )
    )
    storage: LocalStorage | None = None
    try:
        db_path = (
            Path(args.db_path).resolve()
            if args.db_path
            else (Path(temp_dir_ctx.name) / "temp_ogk_agent.db")  # type: ignore[union-attr]
        )
        storage = LocalStorage(db_path=db_path)

        sample_policy: dict[str, Any] = {
            "policy_id": 101,
            "child_id": 1,
            "policy_version": 1,
            "daily_quota_min": effective_quota_min,
            "grace_period_sec": args.grace_sec,
            "idle_timeout_sec": args.idle_sec,
            "schedule_7x48": build_default_schedule_7x48(1),
        }

        print("=" * 88)
        print("FAMILIO SCREENTIME ENFORCER — CHẾ ĐỘ CHẠY THỬ (CLI)")
        print(f"- DB SQLite: {db_path}")
        print(
            f"- Cấu hình: daily_quota={effective_quota_min} phút ({int(round(effective_quota_min * 60))}s) | "
            f"grace_period={args.grace_sec}s | lock_duration={lock_duration_sec or 'Chuẩn đồ án'}s | "
            f"dry_run={args.dry_run}"
        )
        print("- Nhấn Ctrl+C để dừng bất kỳ lúc nào.")
        print("=" * 88)

        def _handle_warning(threshold_sec: int, remaining_sec: int) -> None:
            print(
                f"  >>> [CẢNH BÁO QUOTA] Chạm mốc cảnh báo {threshold_sec}s "
                f"(thời gian còn lại: {remaining_sec}s) -> Đã ghi sự kiện 'quota_warning' vào event_queue."
            )

        def _handle_lock(reason: str) -> None:
            mode_tag = "[DRY-RUN]" if args.dry_run else "[ENFORCED]"
            print(
                f"  >>> {mode_tag} KHÓA MÀN HÌNH (lý do: {reason}) -> "
                f"Đã lưu sync_state và kích hoạt LockWorkStation!"
            )

        def _handle_unlock(reason: str) -> None:
            print(
                f"  >>> [UNLOCKED - RESET QUOTA] Đã hết thời gian khóa ({reason}) -> "
                f"Mở khóa, khôi phục âm thanh và khởi tạo lại chu kỳ sử dụng mới!"
            )

        audio_ctrl = SystemAudioController(
            enabled=(not args.dry_run) and (not args.no_audio_control)
        )

        enforcer = ScreenTimeEnforcer(
            storage=storage,
            policy_dict=sample_policy,
            tick_interval=args.tick_sec,
            dry_run=args.dry_run,
            lock_duration_sec=lock_duration_sec,
            audio_controller=audio_ctrl,
            on_warning=_handle_warning,
            on_lock=_handle_lock,
            on_unlock=_handle_unlock,
        )

        def _print_tick(snap: dict[str, Any]) -> None:
            if snap["lock_active"]:
                status_detail = (
                    f"[LOCKED - RE-LOCK ACTIVE | còn {snap['lock_remaining_sec']:.1f}s | "
                    f"đã chặn mở khóa: {snap['relock_count']} lần]"
                )
            elif snap["in_grace_period"]:
                status_detail = (
                    f"[LOCK_GRACE | còn {snap['grace_remaining_sec']:.1f}s ân hạn]"
                )
            elif snap["unlocked_triggered"]:
                status_detail = "[UNLOCKED - RESET QUOTA]"
            else:
                status_detail = f"[{snap['status']}]"

            print(
                f"[{snap['wall_time']}] "
                f"delta={snap['delta']:.2f}s | "
                f"quota_used_sec={snap['quota_used_sec']}/{snap['daily_quota_sec']}s | "
                f"idle_sec={snap['idle_sec']:.1f}s | "
                f"trạng thái={status_detail}"
            )

        enforcer.run(
            max_ticks=args.max_ticks,
            stop_on_lock=(args.dry_run and lock_duration_sec is None),
            on_tick=_print_tick,
        )

        final_state = storage.get_sync_state()
        batch = storage.get_unsynced_batch()
        events = batch[1] if batch is not None else []
        print("-" * 88)
        print(
            f"Trạng thái sync_state cuối cùng: quota_date={final_state['quota_date']}, "
            f"quota_used_sec={final_state['quota_used_sec']}, "
            f"lock_active={final_state['lock_active']}, "
            f"lock_remaining_sec={final_state['lock_remaining_sec']:.1f}s, "
            f"was_muted_before_lock={final_state['was_muted_before_lock']}, "
            f"fail_open_active={final_state['fail_open_active']}"
        )
        print(f"Tổng số sự kiện ghi nhận trong event_queue: {len(events)}")
        for ev in events:
            print(
                f"  - type={ev['type']!r}, subject={ev['subject']!r}, duration_sec={ev['duration_sec']}"
            )
        print("=" * 88)
        return 0
    finally:
        if storage is not None:
            storage.close()
        if temp_dir_ctx is not None:
            temp_dir_ctx.cleanup()


if __name__ == "__main__":
    sys.exit(_run_cli())
