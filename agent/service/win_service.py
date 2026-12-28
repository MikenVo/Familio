"""
Module Windows Service (`LocalSystem`) & SCM Recovery chuẩn sản phẩm thực tế cho Familio Agent (Bước 7).

Triển khai:
- Lớp `FamilioWindowsService(win32serviceutil.ServiceFramework)`:
  + `_svc_name_ = "FamilioAgent"`
  + `_svc_display_name_ = "Familio Agent Service"`
  + `_svc_description_ = "Dich vu bao ve va quan ly thoi gian su dung may tinh Familio (chay nen LocalSystem)."`
  + Hỗ trợ đầy đủ `SERVICE_ACCEPT_STOP` (`SvcStop`) và `SERVICE_ACCEPT_SHUTDOWN` (`SvcShutdown`).
  + Vòng đời `SvcDoRun`: nạp `project_root` vào `sys.path`, đọc `service_config.json`, khởi tạo
    logging nền (`RotatingFileHandler` + Windows Event Log), báo `SERVICE_START_PENDING` kèm `WaitHint`,
    khởi động `FamilioAgentDaemon`, báo `SERVICE_RUNNING`, chờ `stop_event` qua `win32event.WaitForSingleObject`.
  + Khi nhận `SvcStop` / `SvcShutdown`: báo `SERVICE_STOP_PENDING`, gọi `daemon.stop()` trong `try...finally`
    để lưu SQLite WAL và **bắt buộc khôi phục DNS Windows**, ghi mốc vào Windows Event Log, rồi báo `SERVICE_STOPPED`.
  + Khi gặp ngoại lệ không bắt được: ghi chi tiết traceback (đã che bí mật) vào Rotating Log + Event Log,
    dọn dẹp `daemon.stop()` an toàn và kết thúc với mã lỗi khác 0 để kích hoạt **SCM Recovery**.
- Bộ hàm quản trị SCM:
  + `check_service_environment()`: kiểm tra quyền Administrator, `pythonservice.exe` và DLL `pywin32`.
  + `configure_scm_recovery()`: cấu hình hồi sinh tự động `ResetPeriod = 86400`,
    `Actions = 5s -> 15s -> 60s (SC_ACTION_RESTART)` và bật `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG = True`.
  + `install_service()`, `start_service()`, `stop_service()`, `restart_service()`, `uninstall_service()`,
    `get_service_status()`.
"""

from __future__ import annotations

from collections.abc import Callable
import ctypes
import logging
import os
from pathlib import Path
import shutil
import sys
import time
import traceback
from typing import Any

# Nạp trước thư mục gốc dự án vào sys.path để pythonservice.exe (LocalSystem) luôn import được `agent.*`
_BOOTSTRAP_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_BOOTSTRAP_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_BOOTSTRAP_PROJECT_ROOT))

import pywintypes
import win32event
import win32file
import win32service
import win32serviceutil
import winerror

from agent.config import DATA_DIR, DB_PATH, LOG_DIR
from agent.ipc.pipe_server import DEFAULT_PIPE_NAME
from agent.main import (
    DEFAULT_SYNC_INTERVAL_SEC,
    DEFAULT_TICK_INTERVAL_SEC,
    DEFAULT_TRAY_GRACE_SEC,
    STOP_REASON_ANTI_HIDDEN,
    FamilioAgentDaemon,
)
from agent.network.auth_manager import (
    DEFAULT_DPAPI_CREDENTIALS_PATH,
    read_dpapi_scope_metadata,
)
from agent.network.tls_client import (
    DEFAULT_ROOT_CA_CERT_PATH,
    DEFAULT_ROOT_CA_PIN_PATH,
)
from agent.security.fs_acl import harden_directory_acl, inspect_acl
from agent.service.config import (
    DEFAULT_SERVICE_CONFIG_PATH,
    DEFAULT_SERVICE_DPAPI_SCOPE,
    ServiceConfig,
    ServiceConfigError,
    load_service_config,
    save_service_config,
)
from agent.service.logging_setup import (
    log_event_error,
    log_event_info,
    log_event_warning,
    redact_secrets,
    setup_service_logging,
    teardown_service_logging,
)

logger = logging.getLogger(__name__)

# Định danh chuẩn Windows Service
SERVICE_NAME: str = "FamilioAgent"
SERVICE_DISPLAY_NAME: str = "Familio Agent Service"
SERVICE_DESCRIPTION: str = (
    "Dich vu bao ve va quan ly thoi gian su dung may tinh Familio (chay nen LocalSystem)."
)

# Cấu hình SCM Recovery chuẩn sản phẩm thực tế
DEFAULT_RECOVERY_RESET_PERIOD_SEC: int = 86400  # 1 ngày
DEFAULT_RECOVERY_ACTIONS: tuple[tuple[int, int], ...] = (
    (win32service.SC_ACTION_RESTART, 5000),   # Lần 1: khởi động lại sau 5 giây
    (win32service.SC_ACTION_RESTART, 15000),  # Lần 2: khởi động lại sau 15 giây
    (win32service.SC_ACTION_RESTART, 60000),  # Lần 3+: khởi động lại sau 60 giây
)
SERVICE_CONFIG_FAILURE_ACTIONS_FLAG: int = getattr(
    win32service, "SERVICE_CONFIG_FAILURE_ACTIONS_FLAG", 4
)

# Thời gian WaitHint chuẩn cho SCM khi khởi động / dừng dịch vụ (ms)
DEFAULT_START_WAIT_HINT_MS: int = 15000
DEFAULT_STOP_WAIT_HINT_MS: int = 10000

_SERVICE_STATE_LABELS: dict[int, str] = {
    win32service.SERVICE_STOPPED: "STOPPED",
    win32service.SERVICE_START_PENDING: "START_PENDING",
    win32service.SERVICE_STOP_PENDING: "STOP_PENDING",
    win32service.SERVICE_RUNNING: "RUNNING",
    win32service.SERVICE_CONTINUE_PENDING: "CONTINUE_PENDING",
    win32service.SERVICE_PAUSE_PENDING: "PAUSE_PENDING",
    win32service.SERVICE_PAUSED: "PAUSED",
}

_STARTUP_TYPE_MAP: dict[str, int] = {
    "auto": win32service.SERVICE_AUTO_START,
    "manual": win32service.SERVICE_DEMAND_START,
}

_STARTUP_TYPE_LABELS: dict[int, str] = {
    win32service.SERVICE_BOOT_START: "boot",
    win32service.SERVICE_SYSTEM_START: "system",
    win32service.SERVICE_AUTO_START: "auto",
    win32service.SERVICE_DEMAND_START: "manual",
    win32service.SERVICE_DISABLED: "disabled",
}

_SC_ACTION_LABELS: dict[int, str] = {
    win32service.SC_ACTION_NONE: "NONE",
    win32service.SC_ACTION_RESTART: "RESTART",
    win32service.SC_ACTION_REBOOT: "REBOOT",
    win32service.SC_ACTION_RUN_COMMAND: "RUN_COMMAND",
}


def is_admin_or_system() -> bool:
    """Kiểm tra tiến trình hiện tại có quyền Administrator hoặc LocalSystem không."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_service_python_class_string() -> str:
    """
    Trả về chuỗi `PythonClass` tuyệt đối cho `win32serviceutil.InstallService`
    để `pythonservice.exe` dưới tài khoản `LocalSystem` luôn định vị chính xác module dịch vụ.
    """
    module_base = str(Path(__file__).resolve().with_suffix(""))
    return f"{module_base}.{FamilioWindowsService.__name__}"


def ensure_venv_service_binaries(
    target_dir: Path | str | None = None,
) -> dict[str, Any]:
    """
    Sao chép `pythonservice.exe` cùng 3 DLL lõi (`pythonXY.dll`, `pywintypesXY.dll`, `pythoncomXY.dll`)
    vào `.venv\\Scripts\\` (thư mục chứa `sys.executable`) để tránh lỗi **1053** khi Windows SCM
    chạy dịch vụ `LocalSystem` trên máy cài Python 3.11 theo user (`%LOCALAPPDATA%\\Programs\\Python\\Python311`).
    """
    py_ver = f"{sys.version_info.major}{sys.version_info.minor}"
    py_exe_dir = Path(sys.executable).resolve().parent
    dst_dir = Path(target_dir).resolve() if target_dir is not None else py_exe_dir
    dst_dir.mkdir(parents=True, exist_ok=True)

    exec_prefix_dir = Path(sys.exec_prefix).resolve()
    base_prefix_dir = Path(getattr(sys, "base_prefix", sys.prefix)).resolve()
    base_exec_dir = Path(getattr(sys, "base_exec_prefix", sys.exec_prefix)).resolve()
    win32_pkg_dir = Path(win32service.__file__).resolve().parent
    site_packages_dir = win32_pkg_dir.parent
    pywin32_sys32_dir = site_packages_dir / "pywin32_system32"
    system32_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"

    file_sources: dict[str, list[Path]] = {
        "pythonservice.exe": [
            dst_dir,
            win32_pkg_dir,
            exec_prefix_dir,
            base_exec_dir,
            base_prefix_dir,
        ],
        f"python{py_ver}.dll": [
            dst_dir,
            base_exec_dir,
            base_prefix_dir,
            exec_prefix_dir,
            system32_dir,
        ],
        f"pywintypes{py_ver}.dll": [
            dst_dir,
            pywin32_sys32_dir,
            base_exec_dir,
            base_prefix_dir,
            exec_prefix_dir,
            system32_dir,
        ],
        f"pythoncom{py_ver}.dll": [
            dst_dir,
            pywin32_sys32_dir,
            base_exec_dir,
            base_prefix_dir,
            exec_prefix_dir,
            system32_dir,
        ],
    }

    copied: list[str] = []
    existing: list[str] = []
    missing: list[str] = []
    errors: list[str] = []
    resolved_paths: dict[str, str | None] = {}

    for filename, search_dirs in file_sources.items():
        dst_path = dst_dir / filename
        if dst_path.is_file():
            existing.append(filename)
            resolved_paths[filename] = str(dst_path)
            continue

        src_path = next(
            (d / filename for d in search_dirs if (d / filename).is_file()),
            None,
        )
        if src_path is None:
            missing.append(filename)
            resolved_paths[filename] = None
            continue

        try:
            shutil.copy2(src_path, dst_path)
            copied.append(filename)
            resolved_paths[filename] = str(dst_path)
        except OSError as exc:
            errors.append(f"Không thể sao chép {filename} từ {src_path} sang {dst_path}: {exc}")
            resolved_paths[filename] = str(src_path)

    return {
        "target_dir": str(dst_dir),
        "copied": copied,
        "existing": existing,
        "missing": missing,
        "errors": errors,
        "pythonservice_exe": resolved_paths.get("pythonservice.exe"),
        "python_dll": resolved_paths.get(f"python{py_ver}.dll"),
        "pywintypes_dll": resolved_paths.get(f"pywintypes{py_ver}.dll"),
        "pythoncom_dll": resolved_paths.get(f"pythoncom{py_ver}.dll"),
        "ready": len(missing) == 0 and len(errors) == 0,
    }


def check_service_environment(*, require_admin: bool = False) -> dict[str, Any]:
    """
    Kiểm tra trước điều kiện môi trường cài đặt Windows Service:
    - Quyền Administrator / LocalSystem.
    - Sự tồn tại của `pythonservice.exe` và 3 DLL (`pythonXY.dll`, `pywintypesXY.dll`, `pythoncomXY.dll`)
      cạnh `sys.executable` (`.venv\\Scripts\\`) để tránh lỗi 1053 khi chạy dưới `LocalSystem`.
    """
    issues: list[str] = []
    warnings: list[str] = []

    admin_ok = is_admin_or_system()
    if require_admin and not admin_ok:
        issues.append(
            "Thiếu quyền Administrator. Vui lòng mở PowerShell bằng 'Run as Administrator' rồi thử lại."
        )

    py_ver = f"{sys.version_info.major}{sys.version_info.minor}"
    exec_prefix_dir = Path(sys.exec_prefix)
    base_prefix_dir = Path(getattr(sys, "base_prefix", sys.prefix))
    py_exe_dir = Path(sys.executable).resolve().parent
    win32_pkg_dir = Path(win32service.__file__).resolve().parent
    site_packages_dir = win32_pkg_dir.parent
    pywin32_sys32_dir = site_packages_dir / "pywin32_system32"
    system32_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"

    candidate_service_exes = [
        py_exe_dir / "pythonservice.exe",
        exec_prefix_dir / "pythonservice.exe",
        win32_pkg_dir / "pythonservice.exe",
    ]
    found_service_exe = next((p for p in candidate_service_exes if p.is_file()), None)
    if found_service_exe is None:
        issues.append(
            "Không tìm thấy 'pythonservice.exe' của pywin32. "
            "Vui lòng cài lại pywin32 (`pip install --force-reinstall pywin32`) hoặc chạy lại `.\\setup.ps1`."
        )
    elif found_service_exe.parent != py_exe_dir:
        warnings.append(
            f"'pythonservice.exe' đang nằm tại {found_service_exe} (chưa nằm tại {py_exe_dir}); "
            "nên sao chép cùng python311.dll/pywintypes311.dll/pythoncom311.dll vào .venv\\Scripts\\ để tránh lỗi 1053."
        )

    python_dll_name = f"python{py_ver}.dll"
    pywintypes_name = f"pywintypes{py_ver}.dll"
    pythoncom_name = f"pythoncom{py_ver}.dll"
    dll_search_dirs = [py_exe_dir, exec_prefix_dir, base_prefix_dir, system32_dir, pywin32_sys32_dir]

    found_python_dll = next(
        (d / python_dll_name for d in dll_search_dirs if (d / python_dll_name).is_file()),
        None,
    )
    found_pywintypes = next(
        (d / pywintypes_name for d in dll_search_dirs if (d / pywintypes_name).is_file()),
        None,
    )
    found_pythoncom = next(
        (d / pythoncom_name for d in dll_search_dirs if (d / pythoncom_name).is_file()),
        None,
    )

    if found_python_dll is None:
        issues.append(
            f"Không tìm thấy '{python_dll_name}'. Hãy sao chép từ thư mục Python {sys.version_info.major}.{sys.version_info.minor} vào {py_exe_dir}."
        )
    elif found_python_dll.parent != py_exe_dir:
        warnings.append(
            f"'{python_dll_name}' chưa nằm trong {py_exe_dir}; sao chép vào .venv\\Scripts\\ để tránh lỗi 1053 với Python cài theo user (AppData)."
        )
    if found_pywintypes is None:
        issues.append(
            f"Không tìm thấy DLL '{pywintypes_name}' của pywin32. "
            "Hãy chạy `.\\setup.ps1` hoặc `python -m pywin32_postinstall -install` dưới quyền Administrator."
        )
    if found_pythoncom is None:
        warnings.append(
            f"Không tìm thấy '{pythoncom_name}' trong đường dẫn chuẩn; "
            "khuyến nghị sao chép vào .venv\\Scripts\\ hoặc chạy `python -m pywin32_postinstall -install`."
        )

    return {
        "is_admin": admin_ok,
        "python_executable": str(Path(sys.executable).resolve()),
        "pythonservice_exe": str(found_service_exe) if found_service_exe else None,
        "python_dll": str(found_python_dll) if found_python_dll else None,
        "pywintypes_dll": str(found_pywintypes) if found_pywintypes else None,
        "pythoncom_dll": str(found_pythoncom) if found_pythoncom else None,
        "issues": issues,
        "warnings": warnings,
        "ready": len(issues) == 0,
    }


def _ensure_sys_path(project_root: str | Path) -> None:
    resolved = str(Path(project_root).resolve())
    if resolved not in sys.path:
        sys.path.insert(0, resolved)


class FamilioWindowsService(win32serviceutil.ServiceFramework):
    """
    Windows Service chuẩn sản phẩm chạy dưới tài khoản `LocalSystem`.
    Điều phối `FamilioAgentDaemon` trong Session 0 với vòng đời SCM đầy đủ:
    `SERVICE_START_PENDING` -> `SERVICE_RUNNING` -> `SERVICE_STOP_PENDING` -> `SERVICE_STOPPED`.
    """

    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    # Các thuộc tính lớp hỗ trợ kiểm thử tự động an toàn (không đụng C:\ProgramData)
    _default_config_path: Path = DEFAULT_SERVICE_CONFIG_PATH
    _daemon_cls: type[FamilioAgentDaemon] = FamilioAgentDaemon
    _interactive_user_check_fn: Callable[[], bool] | None = None

    def __init__(self, args: Any) -> None:
        super().__init__(args)
        self.hWaitStop: Any = win32event.CreateEvent(None, True, False, None)
        self._stop_reason: str = "stop"
        self._daemon: FamilioAgentDaemon | None = None
        self._service_logger: logging.Logger | None = None
        self._log_handler: logging.Handler | None = None
        self._config_path: Path = self._default_config_path
        self._last_error: BaseException | None = None

    def GetAcceptedControls(self) -> int:
        """Khai báo tường minh với SCM rằng dịch vụ hỗ trợ cả `STOP` và `SHUTDOWN`."""
        return (
            win32service.SERVICE_ACCEPT_STOP
            | win32service.SERVICE_ACCEPT_SHUTDOWN
        )

    def _signal_stop(self, *, reason: str) -> None:
        self._stop_reason = reason
        self.ReportServiceStatus(
            win32service.SERVICE_STOP_PENDING,
            waitHint=DEFAULT_STOP_WAIT_HINT_MS,
        )
        if reason == "shutdown":
            logger.info(
                "[SERVICE] Nhận tín hiệu tắt/khởi động lại Windows (SvcShutdown) -> đang dừng khẩn..."
            )
            log_event_info(
                f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}): nhận tín hiệu SvcShutdown từ Windows."
            )
        else:
            logger.info(
                "[SERVICE] Nhận yêu cầu dừng dịch vụ (SvcStop) từ Windows SCM."
            )
            log_event_info(
                f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}): nhận yêu cầu SvcStop từ SCM."
            )

        if self.hWaitStop is not None:
            try:
                win32event.SetEvent(self.hWaitStop)
            except Exception:
                pass

    def SvcStop(self) -> None:
        """Xử lý tín hiệu dừng dịch vụ từ Windows SCM (`SERVICE_CONTROL_STOP`)."""
        self._signal_stop(reason="stop")

    def SvcShutdown(self) -> None:
        """Xử lý tín hiệu tắt/khởi động lại hệ điều hành (`SERVICE_CONTROL_SHUTDOWN`)."""
        self._signal_stop(reason="shutdown")

    def SvcRun(self) -> None:
        """
        Ghi đè `ServiceFramework.SvcRun` để `SvcDoRun` toàn quyền kiểm soát trình tự trạng thái SCM:
        `START_PENDING -> RUNNING -> STOP_PENDING -> STOPPED` (hoặc mã lỗi != 0 khi crash).
        """
        self.SvcDoRun()

    def _handle_daemon_internal_stop(self, reason: str) -> None:
        """
        Cầu nối dừng sạch nội bộ từ `FamilioAgentDaemon` (ví dụ Watchdog chống chạy ẩn F5):
        - Ghi cảnh báo vào Rotating Log & Windows Event Log.
        - Báo `SERVICE_STOP_PENDING` và đánh thức `self.hWaitStop` với `failed = False`
          để `SvcDoRun` kết thúc bằng `SERVICE_STOPPED (win32ExitCode=0, svcExitCode=0)`,
          tuyệt đối KHÔNG kích hoạt SCM Recovery tự khởi động lại.
        """
        clean_reason = str(reason or STOP_REASON_ANTI_HIDDEN).strip() or STOP_REASON_ANTI_HIDDEN
        self._stop_reason = clean_reason
        logger.warning(
            "[SERVICE] Nhận tín hiệu tự dừng nội bộ từ Daemon (reason=%s) -> dừng sạch với exit_code=0.",
            clean_reason,
        )
        log_event_warning(
            f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}): dừng sạch theo cơ chế bảo vệ nội bộ "
            f"(reason={clean_reason}, không kích hoạt SCM Recovery)."
        )
        self.ReportServiceStatus(
            win32service.SERVICE_STOP_PENDING,
            waitHint=DEFAULT_STOP_WAIT_HINT_MS,
        )
        if self.hWaitStop is not None:
            try:
                win32event.SetEvent(self.hWaitStop)
            except Exception:
                pass

    def _create_daemon(self, config: ServiceConfig) -> FamilioAgentDaemon:
        kwargs = config.to_daemon_kwargs()
        kwargs["on_internal_stop"] = self._handle_daemon_internal_stop
        if self._interactive_user_check_fn is not None:
            kwargs["interactive_user_check_fn"] = self._interactive_user_check_fn
        return self._daemon_cls(**kwargs)

    def SvcDoRun(self) -> None:
        """
        Vòng đời chính của Windows Service:
        1. Báo `SERVICE_START_PENDING` (kèm `WaitHint`).
        2. Đọc `service_config.json`, nạp `project_root` vào `sys.path`, khởi tạo Rotating File Log.
        3. Khởi động `FamilioAgentDaemon` -> báo `SERVICE_RUNNING` -> ghi Event Log.
        4. Chờ `self.hWaitStop` qua `win32event.WaitForSingleObject`.
        5. Trong khối `try...finally`: luôn gọi `daemon.stop()` (lưu SQLite WAL + khôi phục DNS Windows),
           ghi Event Log, đóng file log và báo `SERVICE_STOPPED`.
        6. Nếu phát sinh ngoại lệ không bắt được: ghi traceback vào Rotating Log + Event Log,
           báo `SERVICE_STOPPED` với mã lỗi != 0 và ném lại ngoại lệ để kích hoạt SCM Recovery.
        """
        failed = False
        self._last_error = None
        dns_restored_confirmed = False

        self.ReportServiceStatus(
            win32service.SERVICE_START_PENDING,
            waitHint=DEFAULT_START_WAIT_HINT_MS,
        )

        try:
            config = load_service_config(
                self._config_path,
                fallback_to_default=True,
            )
            _ensure_sys_path(config.project_root)

            svc_logger, handler = setup_service_logging(
                log_dir=config.log_dir,
                verbose=config.verbose,
            )
            self._service_logger = svc_logger
            self._log_handler = handler

            logger.info(
                "[SERVICE] Đang khởi động %s (%s) | config=%s | safe_mode=%s | offline=%s | dpapi_scope=%s",
                SERVICE_DISPLAY_NAME,
                SERVICE_NAME,
                self._config_path,
                config.safe_mode,
                config.offline,
                config.dpapi_scope,
            )
            log_event_info(
                f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}) đang khởi động "
                f"(safe_mode={config.safe_mode}, offline={config.offline})."
            )

            self._daemon = self._create_daemon(config)
            self._daemon.start()

            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            logger.info(
                "[SERVICE] %s đã sẵn sàng (SERVICE_RUNNING | pipe=%s | dns=%s:%s).",
                SERVICE_NAME,
                self._daemon.pipe_name,
                self._daemon.dns_bound_host,
                self._daemon.dns_bound_port,
            )
            log_event_info(
                f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}) đã khởi động thành công (SERVICE_RUNNING)."
            )

            # Chờ tín hiệu dừng từ SvcStop hoặc SvcShutdown
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)
        except Exception as exc:
            failed = True
            self._last_error = exc
            tb_clean = redact_secrets(traceback.format_exc())
            logger.error(
                "[SERVICE] Ngoại lệ không bắt được trong %s (sẽ kích hoạt SCM Recovery):\n%s",
                SERVICE_NAME,
                tb_clean,
            )
            log_event_error(
                f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}) gặp lỗi nghiêm trọng "
                f"(kích hoạt SCM Recovery): {type(exc).__name__}: {redact_secrets(str(exc))}\n{tb_clean}"
            )
        finally:
            if self._daemon is not None:
                had_dns_applied = bool(getattr(self._daemon, "_dns_applied", False))
                try:
                    self._daemon.stop()
                except Exception as stop_exc:
                    logger.error(
                        "[SERVICE] Lỗi khi dừng FamilioAgentDaemon: %s",
                        redact_secrets(str(stop_exc)),
                    )
                    log_event_warning(
                        f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}): lỗi trong lúc dừng daemon: "
                        f"{redact_secrets(str(stop_exc))}"
                    )
                finally:
                    stop_order = list(getattr(self._daemon, "stop_order", []))
                    if had_dns_applied or "dns_restore" in stop_order:
                        dns_restored_confirmed = True
                        logger.info(
                            "[SERVICE] Đã hoàn tất khôi phục cấu hình DNS Windows (stop_order=%s).",
                            stop_order,
                        )
                        log_event_info(
                            f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}): đã khôi phục nguyên trạng DNS Windows."
                        )

            if failed:
                logger.error(
                    "[SERVICE] %s kết thúc bất thường (exit_code=1, dns_restored=%s).",
                    SERVICE_NAME,
                    dns_restored_confirmed,
                )
            elif self._stop_reason == STOP_REASON_ANTI_HIDDEN:
                logger.warning(
                    "[SERVICE] %s đã dừng sạch theo cơ chế chống chạy ẩn F5 (reason=%s, exit_code=0, dns_restored=%s).",
                    SERVICE_NAME,
                    self._stop_reason,
                    dns_restored_confirmed,
                )
                log_event_warning(
                    f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}) đã dừng sạch (SERVICE_STOPPED, exit_code=0) "
                    f"do thiếu Tray UI ({self._stop_reason})."
                )
            elif self._stop_reason == "shutdown":
                logger.info(
                    "[SERVICE] %s đã dừng sạch theo sự kiện SvcShutdown (dns_restored=%s).",
                    SERVICE_NAME,
                    dns_restored_confirmed,
                )
                log_event_info(
                    f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}) đã dừng sạch theo sự kiện tắt máy Windows."
                )
            else:
                logger.info(
                    "[SERVICE] %s đã dừng sạch theo yêu cầu SvcStop (dns_restored=%s).",
                    SERVICE_NAME,
                    dns_restored_confirmed,
                )
                log_event_info(
                    f"{SERVICE_DISPLAY_NAME} ({SERVICE_NAME}) đã dừng sạch (SERVICE_STOPPED)."
                )

            if self._service_logger is not None and self._log_handler is not None:
                teardown_service_logging(self._service_logger, self._log_handler)
                self._log_handler = None

            if self.hWaitStop is not None:
                try:
                    win32file.CloseHandle(self.hWaitStop)
                except Exception:
                    pass
                self.hWaitStop = None

            if failed:
                self.ReportServiceStatus(
                    win32service.SERVICE_STOPPED,
                    waitHint=0,
                    win32ExitCode=winerror.ERROR_SERVICE_SPECIFIC_ERROR,
                    svcExitCode=1,
                )
            else:
                self.ReportServiceStatus(
                    win32service.SERVICE_STOPPED,
                    waitHint=0,
                    win32ExitCode=0,
                    svcExitCode=0,
                )

        if failed and self._last_error is not None:
            raise self._last_error


# =============================================================================
# CẤU HÌNH SCM RECOVERY & QUẢN TRỊ DỊCH VỤ WINDOWS
# =============================================================================


def configure_scm_recovery(
    service_name: str = SERVICE_NAME,
    *,
    reset_period_sec: int = DEFAULT_RECOVERY_RESET_PERIOD_SEC,
    actions: tuple[tuple[int, int], ...] = DEFAULT_RECOVERY_ACTIONS,
    failure_actions_on_non_crash: bool = True,
    scm_module: Any = None,
) -> dict[str, Any]:
    """
    Thiết lập chính sách hồi sinh tự động (SCM Recovery Options) chuẩn thực tế bằng
    `win32service.ChangeServiceConfig2`:
    - `ResetPeriod = 86400` (1 ngày).
    - `Actions`: Lần 1 `SC_ACTION_RESTART` sau `5000 ms` -> Lần 2 `15000 ms` -> Lần 3+ `60000 ms`.
    - Bật `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG` (`FailureActionsOnNonCrashFailures = True`)
      để SCM tự hồi sinh cả khi dịch vụ thoát với mã lỗi phi-crash (ví dụ ngoại lệ Python).
    """
    scm = scm_module if scm_module is not None else win32service
    normalized_actions = tuple((int(act), int(delay)) for act, delay in actions)
    failure_actions_payload: dict[str, Any] = {
        "ResetPeriod": int(reset_period_sec),
        "RebootMsg": "",
        "Command": "",
        "Actions": normalized_actions,
    }
    flag_info_level = getattr(
        scm, "SERVICE_CONFIG_FAILURE_ACTIONS_FLAG", SERVICE_CONFIG_FAILURE_ACTIONS_FLAG
    )

    hscm = scm.OpenSCManager(None, None, scm.SC_MANAGER_ALL_ACCESS)
    try:
        # SC_ACTION_RESTART yêu cầu cả SERVICE_CHANGE_CONFIG và SERVICE_START trên handle dịch vụ
        hs = scm.OpenService(
            hscm,
            service_name,
            scm.SERVICE_CHANGE_CONFIG | scm.SERVICE_START,
        )
        try:
            scm.ChangeServiceConfig2(
                hs,
                scm.SERVICE_CONFIG_FAILURE_ACTIONS,
                failure_actions_payload,
            )
            scm.ChangeServiceConfig2(
                hs,
                flag_info_level,
                bool(failure_actions_on_non_crash),
            )
        finally:
            scm.CloseServiceHandle(hs)
    finally:
        scm.CloseServiceHandle(hscm)

    return {
        "service_name": service_name,
        "reset_period_sec": int(reset_period_sec),
        "actions": normalized_actions,
        "failure_actions_on_non_crash": bool(failure_actions_on_non_crash),
    }


def _service_exists(service_name: str, *, scm_module: Any = None) -> bool:
    scm = scm_module if scm_module is not None else win32service
    hscm = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
    try:
        try:
            hs = scm.OpenService(hscm, service_name, scm.SERVICE_QUERY_STATUS)
        except pywintypes.error as exc:
            if exc.winerror == winerror.ERROR_SERVICE_DOES_NOT_EXIST:
                return False
            raise
        scm.CloseServiceHandle(hs)
        return True
    finally:
        scm.CloseServiceHandle(hscm)


def _wait_for_service_state(
    service_name: str,
    target_state: int,
    *,
    timeout_sec: float = 15.0,
    scm_module: Any = None,
) -> int:
    scm = scm_module if scm_module is not None else win32service
    deadline = time.monotonic() + max(0.5, float(timeout_sec))
    last_state = win32service.SERVICE_STOPPED

    hscm = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
    try:
        hs = scm.OpenService(hscm, service_name, scm.SERVICE_QUERY_STATUS)
        try:
            while True:
                status = scm.QueryServiceStatus(hs)
                last_state = int(status[1])
                if last_state == target_state:
                    return last_state
                if time.monotonic() >= deadline:
                    return last_state
                time.sleep(0.2)
        finally:
            scm.CloseServiceHandle(hs)
    finally:
        scm.CloseServiceHandle(hscm)


def install_service(
    *,
    startup: str = "auto",
    server_url: str | None = None,
    offline: bool = False,
    safe_mode: bool = False,
    interval: float = DEFAULT_SYNC_INTERVAL_SEC,
    tick_interval: float = DEFAULT_TICK_INTERVAL_SEC,
    pipe_name: str = DEFAULT_PIPE_NAME,
    db_path: Path | str = DB_PATH,
    dpapi_path: Path | str = DEFAULT_DPAPI_CREDENTIALS_PATH,
    dpapi_scope: str = DEFAULT_SERVICE_DPAPI_SCOPE,
    cert_path: Path | str = DEFAULT_ROOT_CA_CERT_PATH,
    pin_path: Path | str | None = DEFAULT_ROOT_CA_PIN_PATH,
    dns_port: int | None = None,
    log_dir: Path | str = LOG_DIR,
    allow_headless: bool = False,
    tray_grace_sec: float = DEFAULT_TRAY_GRACE_SEC,
    verbose: bool = False,
    config_path: Path | str = DEFAULT_SERVICE_CONFIG_PATH,
    data_dir: Path | str = DATA_DIR,
    service_name: str = SERVICE_NAME,
    scm_module: Any = None,
    serviceutil_module: Any = None,
    skip_env_check: bool = False,
    harden_acl: bool = True,
) -> dict[str, Any]:
    """
    Cài đặt hoặc cập nhật `FamilioAgent` Windows Service chạy dưới `LocalSystem`:
    1. Kiểm tra điều kiện môi trường (quyền Administrator, `pythonservice.exe`, DLL `pywin32`).
    2. Tạo và khóa cứng NTFS Protected DACL cho `C:\\ProgramData\\Familio` và `logs\\`.
    3. Ghi `service_config.json` với toàn bộ đường dẫn tuyệt đối (không chứa bí mật).
    4. Đăng ký dịch vụ `LocalSystem` trong SCM (mặc định `--startup auto`).
    5. Áp dụng chính sách **SCM Recovery** (5s -> 15s -> 60s, `ResetPeriod=86400`,
       `FailureActionsOnNonCrashFailures=True`).
    """
    startup_key = (startup or "auto").strip().lower()
    if startup_key not in _STARTUP_TYPE_MAP:
        raise ValueError(
            f"Giá trị startup không hợp lệ: {startup!r}. Chỉ chấp nhận 'auto' hoặc 'manual'."
        )
    start_type = _STARTUP_TYPE_MAP[startup_key]

    staged_bins: dict[str, Any] | None = None
    if not skip_env_check:
        staged_bins = ensure_venv_service_binaries()
        env_info = check_service_environment(require_admin=True)
        if not env_info["ready"]:
            if not env_info["is_admin"]:
                raise PermissionError(env_info["issues"][0])
            raise RuntimeError(" | ".join(env_info["issues"]))

    target_data_dir = Path(data_dir).resolve()
    target_config_path = Path(config_path).resolve()

    if harden_acl:
        harden_directory_acl(target_data_dir)

    svc_config = ServiceConfig(
        project_root=str(_BOOTSTRAP_PROJECT_ROOT.resolve()),
        server_url=server_url,
        offline=bool(offline),
        safe_mode=bool(safe_mode),
        interval=float(interval),
        tick_interval=float(tick_interval),
        pipe_name=pipe_name,
        db_path=str(Path(db_path).resolve()),
        dpapi_path=str(Path(dpapi_path).resolve()),
        dpapi_scope=dpapi_scope,
        cert_path=str(Path(cert_path).resolve()),
        pin_path=str(Path(pin_path).resolve()) if pin_path is not None else None,
        dns_port=dns_port,
        log_dir=str(Path(log_dir).resolve()),
        allow_headless=bool(allow_headless),
        tray_grace_sec=float(tray_grace_sec),
        verbose=bool(verbose),
    )
    saved_config_path = save_service_config(
        svc_config,
        path=target_config_path,
        harden_acl=harden_acl,
    )

    svcutil = serviceutil_module if serviceutil_module is not None else win32serviceutil
    scm = scm_module if scm_module is not None else win32service
    py_class_str = get_service_python_class_string()
    venv_service_exe = Path(sys.executable).resolve().parent / "pythonservice.exe"
    exe_name_kwargs: dict[str, Any] = (
        {"exeName": str(venv_service_exe)}
        if serviceutil_module is None and venv_service_exe.is_file()
        else {}
    )

    already_installed = False
    if scm_module is None:
        already_installed = _service_exists(service_name, scm_module=scm)

    if already_installed:
        svcutil.ChangeServiceConfig(
            py_class_str,
            service_name,
            startType=start_type,
            displayName=SERVICE_DISPLAY_NAME,
            userName=None,  # LocalSystem
            password=None,
            description=SERVICE_DESCRIPTION,
            **exe_name_kwargs,
        )
        action_taken = "updated"
    else:
        svcutil.InstallService(
            py_class_str,
            service_name,
            SERVICE_DISPLAY_NAME,
            startType=start_type,
            userName=None,  # LocalSystem
            password=None,
            description=SERVICE_DESCRIPTION,
            **exe_name_kwargs,
        )
        action_taken = "installed"

    recovery_summary = configure_scm_recovery(
        service_name=service_name,
        reset_period_sec=DEFAULT_RECOVERY_RESET_PERIOD_SEC,
        actions=DEFAULT_RECOVERY_ACTIONS,
        failure_actions_on_non_crash=True,
        scm_module=scm,
    )

    if harden_acl:
        harden_directory_acl(target_data_dir)

    log_event_info(
        f"{SERVICE_DISPLAY_NAME} ({service_name}): {action_taken} thành công "
        f"(startup={startup_key}, account=LocalSystem, recovery=5s/15s/60s)."
    )

    return {
        "action": action_taken,
        "service_name": service_name,
        "display_name": SERVICE_DISPLAY_NAME,
        "account": "LocalSystem",
        "startup": startup_key,
        "config_path": str(saved_config_path),
        "data_dir": str(target_data_dir),
        "service_binaries": staged_bins,
        "recovery": recovery_summary,
        "config": svc_config.to_dict(),
    }


def start_service(
    service_name: str = SERVICE_NAME,
    *,
    wait_sec: float = 15.0,
    scm_module: Any = None,
    serviceutil_module: Any = None,
) -> dict[str, Any]:
    """Khởi động Windows Service và chờ tới trạng thái `SERVICE_RUNNING`."""
    svcutil = serviceutil_module if serviceutil_module is not None else win32serviceutil
    scm = scm_module if scm_module is not None else win32service

    svcutil.StartService(service_name)
    state = _wait_for_service_state(
        service_name,
        scm.SERVICE_RUNNING,
        timeout_sec=wait_sec,
        scm_module=scm,
    )
    return {
        "service_name": service_name,
        "state_code": state,
        "state": _SERVICE_STATE_LABELS.get(state, str(state)),
    }


def stop_service(
    service_name: str = SERVICE_NAME,
    *,
    wait_sec: float = 15.0,
    scm_module: Any = None,
    serviceutil_module: Any = None,
) -> dict[str, Any]:
    """Dừng an toàn Windows Service và chờ tới trạng thái `SERVICE_STOPPED`."""
    svcutil = serviceutil_module if serviceutil_module is not None else win32serviceutil
    scm = scm_module if scm_module is not None else win32service

    try:
        svcutil.StopService(service_name)
    except pywintypes.error as exc:
        if exc.winerror != winerror.ERROR_SERVICE_NOT_ACTIVE:
            raise

    state = _wait_for_service_state(
        service_name,
        scm.SERVICE_STOPPED,
        timeout_sec=wait_sec,
        scm_module=scm,
    )
    return {
        "service_name": service_name,
        "state_code": state,
        "state": _SERVICE_STATE_LABELS.get(state, str(state)),
    }


def restart_service(
    service_name: str = SERVICE_NAME,
    *,
    wait_sec: float = 15.0,
    scm_module: Any = None,
    serviceutil_module: Any = None,
) -> dict[str, Any]:
    """Khởi động lại Windows Service (dừng sạch rồi bật lại)."""
    stop_service(
        service_name=service_name,
        wait_sec=wait_sec,
        scm_module=scm_module,
        serviceutil_module=serviceutil_module,
    )
    return start_service(
        service_name=service_name,
        wait_sec=wait_sec,
        scm_module=scm_module,
        serviceutil_module=serviceutil_module,
    )


def uninstall_service(
    service_name: str = SERVICE_NAME,
    *,
    purge_config: bool = False,
    config_path: Path | str = DEFAULT_SERVICE_CONFIG_PATH,
    wait_sec: float = 15.0,
    scm_module: Any = None,
    serviceutil_module: Any = None,
) -> dict[str, Any]:
    """
    Dừng an toàn Windows Service (nếu đang chạy) rồi gỡ bỏ hoàn toàn khỏi SCM.
    Tùy chọn `--purge-config` để xóa luôn tệp `service_config.json`.
    """
    svcutil = serviceutil_module if serviceutil_module is not None else win32serviceutil
    scm = scm_module if scm_module is not None else win32service

    stopped_before_remove = False
    try:
        stop_service(
            service_name=service_name,
            wait_sec=wait_sec,
            scm_module=scm,
            serviceutil_module=svcutil,
        )
        stopped_before_remove = True
    except pywintypes.error as exc:
        if exc.winerror not in (
            winerror.ERROR_SERVICE_NOT_ACTIVE,
            winerror.ERROR_SERVICE_DOES_NOT_EXIST,
        ):
            raise

    svcutil.RemoveService(service_name)

    config_purged = False
    target_cfg = Path(config_path)
    if purge_config and target_cfg.is_file():
        target_cfg.unlink()
        config_purged = True

    log_event_info(
        f"{SERVICE_DISPLAY_NAME} ({service_name}) đã được gỡ bỏ khỏi Windows SCM "
        f"(purge_config={config_purged})."
    )

    return {
        "service_name": service_name,
        "stopped_before_remove": stopped_before_remove,
        "removed": True,
        "config_purged": config_purged,
        "config_path": str(target_cfg),
    }


def _format_recovery_info(
    raw_failure_actions: dict[str, Any] | None,
    raw_flag: Any,
) -> dict[str, Any] | None:
    if not isinstance(raw_failure_actions, dict):
        return None
    actions_list: list[dict[str, Any]] = []
    for item in raw_failure_actions.get("Actions") or ():
        try:
            act_code, delay_ms = item
            actions_list.append({
                "action_code": int(act_code),
                "action": _SC_ACTION_LABELS.get(int(act_code), str(act_code)),
                "delay_ms": int(delay_ms),
            })
        except Exception:
            continue
    return {
        "reset_period_sec": int(raw_failure_actions.get("ResetPeriod", 0)),
        "actions": actions_list,
        "failure_actions_on_non_crash": (
            bool(raw_flag) if raw_flag is not None else None
        ),
    }


def get_service_status(
    service_name: str = SERVICE_NAME,
    *,
    config_path: Path | str = DEFAULT_SERVICE_CONFIG_PATH,
    data_dir: Path | str = DATA_DIR,
    scm_module: Any = None,
) -> dict[str, Any]:
    """
    Tổng hợp đầy đủ trạng thái vận hành của Windows Service:
    - Trạng thái dịch vụ trong SCM (`RUNNING`, `STOPPED`, `NOT_INSTALLED`, ...), kiểu startup,
      tài khoản chạy và cấu hình SCM Recovery hiện tại.
    - Trạng thái NTFS Protected DACL của `C:\\ProgramData\\Familio`.
    - Trạng thái đọc & kiểm tra schema `service_config.json` (tuyệt đối không lộ bí mật).
    """
    scm = scm_module if scm_module is not None else win32service

    scm_info: dict[str, Any] = {
        "installed": False,
        "state": "NOT_INSTALLED",
        "startup": None,
        "account": None,
        "binary_path": None,
        "recovery": None,
        "error": None,
    }

    try:
        hscm = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
        try:
            try:
                hs = scm.OpenService(
                    hscm,
                    service_name,
                    scm.SERVICE_QUERY_STATUS | scm.SERVICE_QUERY_CONFIG,
                )
            except pywintypes.error as exc:
                if exc.winerror == winerror.ERROR_SERVICE_DOES_NOT_EXIST:
                    scm_info["installed"] = False
                    scm_info["state"] = "NOT_INSTALLED"
                elif exc.winerror == winerror.ERROR_ACCESS_DENIED:
                    scm_info["state"] = "ACCESS_DENIED"
                    scm_info["error"] = "Cần quyền Administrator để đọc cấu hình chi tiết dịch vụ."
                else:
                    scm_info["state"] = "ERROR"
                    scm_info["error"] = str(exc)
            else:
                try:
                    scm_info["installed"] = True
                    svc_status = scm.QueryServiceStatus(hs)
                    state_code = int(svc_status[1])
                    scm_info["state"] = _SERVICE_STATE_LABELS.get(
                        state_code, str(state_code)
                    )

                    cfg = scm.QueryServiceConfig(hs)
                    scm_info["startup"] = _STARTUP_TYPE_LABELS.get(
                        int(cfg[1]), str(cfg[1])
                    )
                    scm_info["binary_path"] = cfg[3]
                    scm_info["account"] = cfg[7] or "LocalSystem"

                    raw_recovery = None
                    raw_flag = None
                    try:
                        raw_recovery = scm.QueryServiceConfig2(
                            hs, scm.SERVICE_CONFIG_FAILURE_ACTIONS
                        )
                    except Exception:
                        pass
                    try:
                        flag_level = getattr(
                            scm,
                            "SERVICE_CONFIG_FAILURE_ACTIONS_FLAG",
                            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                        )
                        raw_flag = scm.QueryServiceConfig2(hs, flag_level)
                    except Exception:
                        pass
                    scm_info["recovery"] = _format_recovery_info(raw_recovery, raw_flag)
                finally:
                    scm.CloseServiceHandle(hs)
        finally:
            scm.CloseServiceHandle(hscm)
    except Exception as exc:
        scm_info["state"] = "UNAVAILABLE"
        scm_info["error"] = str(exc)

    # Kiểm tra NTFS ACL của thư mục dữ liệu
    try:
        acl_info = inspect_acl(data_dir, expect_directory=True)
    except Exception as exc:
        acl_info = {
            "path": str(data_dir),
            "exists": Path(data_dir).exists(),
            "is_valid": False,
            "error": str(exc),
        }

    # Kiểm tra đọc & validate service_config.json
    target_cfg = Path(config_path)
    config_info: dict[str, Any] = {
        "path": str(target_cfg),
        "exists": target_cfg.is_file(),
        "valid": False,
        "error": None,
        "values": None,
        "dpapi_credentials_exists": False,
        "dpapi_detected_scope": None,
    }
    if target_cfg.is_file():
        try:
            parsed = load_service_config(target_cfg)
            config_info["valid"] = True
            config_info["values"] = parsed.to_dict()
            config_info["anti_hidden"] = {
                "require_tray": not parsed.allow_headless,
                "allow_headless": parsed.allow_headless,
                "tray_grace_sec": parsed.tray_grace_sec,
            }
            dpapi_file = Path(parsed.dpapi_path)
            config_info["dpapi_credentials_exists"] = dpapi_file.is_file()
            config_info["dpapi_detected_scope"] = (
                read_dpapi_scope_metadata(dpapi_file) or parsed.dpapi_scope
            )
        except (ServiceConfigError, OSError) as exc:
            config_info["valid"] = False
            config_info["error"] = str(exc)

    return {
        "service_name": service_name,
        "display_name": SERVICE_DISPLAY_NAME,
        "scm": scm_info,
        "acl": acl_info,
        "config": config_info,
    }


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(FamilioWindowsService)
