import argparse
import logging
import os
from pathlib import Path
import sys

from PySide6.QtCore import QLockFile, QStandardPaths
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import QApplication, QMessageBox, QSystemTrayIcon

from .components.dashboard import brand_icon, load_fonts
from .dashboard_window import MainWindow as DashboardWindow
from .ipc.client import AgentClient
from .ipc_dashboard import LiveDashboardClient
from .mock_dashboard import DashboardSample
from .resources import ROOT, apply_app_theme
from .services.prefs import get_tray_theme
from .tray_icon import DashboardTray


def _is_pid_running_windows(pid: int) -> bool:
    """Kiểm tra xem PID có đang tồn tại trên Windows không (không cần phụ thuộc psutil)."""
    if pid <= 0:
        return False
    try:
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            # ERROR_ACCESS_DENIED (5) nghĩa là tiến trình vẫn đang chạy nhưng khác mức quyền
            return ctypes.get_last_error() == 5
        try:
            exit_code = ctypes.c_ulong(0)
            if k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return int(exit_code.value) == STILL_ACTIVE
            return True
        finally:
            k32.CloseHandle(handle)
    except Exception:
        return True


def _cleanup_stale_tray_lock(lock_path: Path) -> None:
    """Xóa tệp tray.lock cũ nếu PID ghi bên trong không còn chạy (ví dụ sau khi taskkill /F)."""
    if not lock_path.exists():
        return
    try:
        first_line = lock_path.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
        pid = int(first_line)
    except Exception:
        return
    if not _is_pid_running_windows(pid):
        try:
            lock_path.unlink()
            logging.getLogger(__name__).info(
                "Đã tự động xóa tệp khóa cũ %s (PID %d không còn tồn tại).",
                lock_path,
                pid,
            )
        except OSError:
            pass


def _acquire_windows_lock(background: bool):
    """Ensure a single Tray UI instance per Windows user session (lock stored in .runtime/tray)."""
    if sys.platform != "win32":
        return None, True
    if getattr(sys, "frozen", False):
        directory = Path(
            QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppLocalDataLocation)
        )
    else:
        runtime_env = os.environ.get("FAMILIO_RUNTIME_DIR", "").strip()
        base = Path(runtime_env) if runtime_env else (Path(__file__).resolve().parents[2] / ".runtime")
        directory = base / "tray"
    directory.mkdir(parents=True, exist_ok=True)
    lock_path = directory / "tray.lock"
    _cleanup_stale_tray_lock(lock_path)
    lock = QLockFile(str(lock_path))
    if not lock.tryLock(0):
        _cleanup_stale_tray_lock(lock_path)
        lock.removeStaleLockFile()
        if not lock.tryLock(0):
            if not background:
                QMessageBox.information(
                    None,
                    "Familio",
                    "Familio đang chạy. Mở ứng dụng từ khay hệ thống.",
                )
            return None, False
    return lock, True


def main(argv=None):
    parser = argparse.ArgumentParser(description="Khay hệ thống Familio (Child Dashboard)")
    parser.add_argument("--background", action="store_true", help="Chỉ hiện biểu tượng khay khi đăng nhập")
    parser.add_argument("--preview-schedule", action="store_true", help="Tương thích cờ cũ khi chạy với Mock Agent")
    parser.add_argument("--check-startup", action="store_true", help="Kiểm tra khởi tạo giao diện và thoát")
    parser.add_argument("--agent", action="store_true", help="Kết nối trực tiếp Agent qua IPC V2 (Named Pipe/TCP)")
    parser.add_argument("--enroll", action="store_true", help="Mở ngay hộp thoại ghép đôi thiết bị khi khởi chạy")
    parser.add_argument("--demo", action="store_true", help="Dashboard mô phỏng cục bộ, không kết nối Agent")
    parser.add_argument("--demo-remaining", type=int, metavar="SECONDS", help="Số giây còn lại trong bản mô phỏng")
    parser.add_argument("--demo-result", choices=("pending", "approved", "rejected", "error"),
                        help="Phản hồi mẫu khi xin thêm 15 phút")
    parser.add_argument("--demo-restriction", choices=("outside", "emergency", "break"),
                        help="Mô phỏng thông báo hạn chế, không tác động thiết bị")
    args = parser.parse_args(argv)
    if args.demo and getattr(sys, "frozen", False):
        parser.error("Chế độ mô phỏng chỉ dùng khi chạy mã nguồn thử nghiệm.")
    if not args.demo and (args.demo_remaining is not None or args.demo_result or args.demo_restriction):
        parser.error("Các kịch bản thử nhanh phải đi cùng --demo")
    if args.demo and (args.agent or args.background or args.preview_schedule):
        parser.error("--demo không dùng cùng --agent, --background hoặc --preview-schedule")

    mode = os.getenv("FAMILIO_IPC_MODE", "pipe" if sys.platform == "win32" else "tcp")
    preview = args.demo or not (
        args.agent
        or args.preview_schedule
        or args.background
        or getattr(sys, "frozen", False)
        or os.getenv("FAMILIO_IPC_MODE")
    )

    ipc_client = None
    if not preview:
        if mode == "pipe" and sys.platform == "win32":
            from .audio.win_audio import WinAudio
            from .ipc.pipe_client import PipeClient

            ipc_client = AgentClient(PipeClient, WinAudio())
        elif mode == "tcp":
            from .audio.mock_audio import MockAudio
            from .ipc.tcp_client import TcpClient

            ipc_client = AgentClient(TcpClient, MockAudio())
        else:
            parser.error("FAMILIO_IPC_MODE phải là tcp hoặc pipe trên Windows.")

    logging.basicConfig(level=logging.INFO)
    app = QApplication([sys.argv[0]])
    app.setApplicationName("Familio")
    load_fonts()
    font = QFont(app.font())
    font.setPointSize(11)
    app.setFont(font)
    icon = brand_icon()
    if icon.pixmap(32, 32).isNull():
        icon = QIcon(str(ROOT / "assets" / "familio.png"))
    if icon.pixmap(32, 32).isNull():
        raise RuntimeError("Không thể nạp biểu tượng Familio")
    app.setWindowIcon(icon)
    apply_app_theme(get_tray_theme(), app)

    if preview:
        window = DashboardWindow(DashboardSample())
        window.client.demo_result = args.demo_result or "pending"
        if args.demo_remaining is not None and not 0 <= args.demo_remaining <= window.client.quota:
            parser.error("Số giây còn lại phải từ 0 đến hạn mức hôm nay")
        if args.check_startup:
            window.show()
            app.processEvents()
            window.close()
            return 0
        if QSystemTrayIcon.isSystemTrayAvailable():
            window.tray = DashboardTray(window, icon)
            window.tray.show()
            app.setQuitOnLastWindowClosed(False)
        window.show()
        if args.demo_remaining is not None:
            window.client.simulate_remaining(args.demo_remaining)
        if args.demo_restriction:
            window.client.simulate_restriction(args.demo_restriction)
        if args.enroll:
            window.open_enrollment()
        return app.exec()

    # Live Agent mode — official Figma Child Dashboard wired to IPC V2
    title = "Familio"
    live_client = LiveDashboardClient(ipc_client)
    if args.check_startup:
        window = DashboardWindow(live_client)
        window.setWindowTitle(title)
        window.show()
        app.processEvents()
        window.close()
        live_client.close()
        return 0

    lock, acquired = _acquire_windows_lock(args.background)
    if not acquired:
        live_client.close()
        return 0

    try:
        window = DashboardWindow(live_client)
        window.setWindowTitle(title)
        if QSystemTrayIcon.isSystemTrayAvailable():
            tray = DashboardTray(window, icon)
            window.tray = tray
            tray.show()
            app.setQuitOnLastWindowClosed(False)
        if not args.background or window.tray is None:
            window.show()
        if args.enroll:
            window.open_enrollment()
        live_client.start()
        try:
            return app.exec()
        finally:
            live_client.close()
    finally:
        if lock is not None:
            lock.unlock()


if __name__ == "__main__":
    sys.exit(main())
