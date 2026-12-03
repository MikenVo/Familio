import argparse
import logging
import os
from pathlib import Path
import sys

from PySide6.QtCore import QLockFile, QStandardPaths
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import QApplication, QMessageBox, QSystemTrayIcon

from .ipc.client import AgentClient
from .main_window import MainWindow
from .tray_icon import TrayIcon

ROOT = Path(__file__).resolve().parent


def main(argv=None):
    parser = argparse.ArgumentParser(description="Khay hệ thống Familio")
    parser.add_argument("--background", action="store_true", help="Chỉ hiện biểu tượng khay khi đăng nhập")
    parser.add_argument("--preview-schedule", action="store_true", help="Hiện lịch mẫu khi chạy với Mock Agent")
    parser.add_argument("--check-startup", action="store_true", help="Kiểm tra khởi tạo giao diện và thoát")
    args = parser.parse_args(argv)
    mode = os.getenv("FAMILIO_IPC_MODE", "pipe" if sys.platform == "win32" else "tcp")
    if mode == "pipe" and sys.platform == "win32":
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
    app.setStyleSheet((ROOT / "styles" / "theme.qss").read_text(encoding="utf-8"))

    if args.check_startup:
        window = MainWindow(client, args.preview_schedule and mode == "tcp")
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
