import argparse
import logging
import os
import sys
from pathlib import Path

from PySide6.QtCore import QLockFile, QStandardPaths
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import QApplication, QMessageBox, QSystemTrayIcon

from .ipc.client import AgentClient
from .main_window import MainWindow
from .resources import ROOT, stylesheet
from .tray_icon import TrayIcon


def main(argv=None):
    parser = argparse.ArgumentParser(description="Khay hệ thống Familio")
    parser.add_argument("--background", action="store_true", help="Chỉ hiện biểu tượng khay khi đăng nhập")
    parser.add_argument("--preview-schedule", action="store_true", help="Hiện lịch mẫu khi chạy với Mock Agent")
    parser.add_argument("--check-startup", action="store_true", help="Kiểm tra khởi tạo giao diện và thoát")
    parser.add_argument("--agent", action="store_true", help="Dùng giao diện tích hợp Agent hiện có")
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
    preview = args.demo or not (args.agent or args.preview_schedule or args.background
                   or getattr(sys, "frozen", False) or os.getenv("FAMILIO_IPC_MODE"))
    if preview:
        client = None
    elif mode == "pipe" and sys.platform == "win32":
        from .audio.win_audio import WinAudio
        from .ipc.pipe_client import PipeClient

        client = AgentClient(PipeClient, WinAudio())
    elif mode == "tcp":
        from .audio.mock_audio import MockAudio
        from .ipc.tcp_client import TcpClient

        client = AgentClient(TcpClient, MockAudio())
    else:
        parser.error("FAMILIO_IPC_MODE phải là tcp hoặc pipe trên Windows.")

    logging.basicConfig(level=logging.INFO)
    app = QApplication([sys.argv[0]])
    app.setApplicationName("Familio")
    font = QFont(app.font())
    font.setPointSize(11)
    app.setFont(font)
    icon = QIcon(str(ROOT / "assets" / "familio.png"))
    if icon.pixmap(32, 32).isNull():
        raise RuntimeError("Không thể nạp biểu tượng Familio")
    app.setWindowIcon(icon)
    app.setStyleSheet(stylesheet("theme.qss"))

    if preview:
        from .components.dashboard import brand_icon, load_fonts
        from .dashboard_window import MainWindow as DashboardWindow
        from .mock_dashboard import DashboardSample
        from .tray_icon import DashboardTray

        load_fonts()
        icon = brand_icon()
        app.setWindowIcon(icon)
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
        return app.exec()

    title = "Familio · Mock Agent (TCP)" if mode == "tcp" else "Familio · Agent Windows (Named Pipe)"
    if args.check_startup:
        window = MainWindow(client, args.preview_schedule and mode == "tcp")
        window.setWindowTitle(title)
        window.close()
        window.countdown.close()
        return 0

    if sys.platform == "win32":
        directory = Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppLocalDataLocation))
        directory.mkdir(parents=True, exist_ok=True)
        lock = QLockFile(str(directory / "tray.lock"))
        if not lock.tryLock(0):
            if not args.background:
                QMessageBox.information(None, "Familio", "Familio đang chạy. Mở ứng dụng từ khay hệ thống.")
            return 0
    else:
        lock = None

    try:
        window = MainWindow(client, args.preview_schedule and mode == "tcp")
        window.setWindowTitle(title)
        if QSystemTrayIcon.isSystemTrayAvailable():
            tray = TrayIcon(window, icon)
            window.tray = tray
            tray.show()
            app.setQuitOnLastWindowClosed(False)
        if not args.background or window.tray is None:
            window.show()
        client.start()
        try:
            return app.exec()
        finally:
            client.close()
            window.countdown.close()
    finally:
        if lock is not None:
            lock.unlock()


if __name__ == "__main__":
    sys.exit(main())
