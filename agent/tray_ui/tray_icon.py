import os

from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon


class WindowTray(QSystemTrayIcon):
    def __init__(self, window, icon):
        super().__init__(icon, window)
        self.window = window
        self.menu = QMenu(window)
        self.setContextMenu(self.menu)
        self.activated.connect(self.on_activated)

    def open_window(self):
        self.window.showNormal()
        self.window.raise_()
        self.window.activateWindow()

    def on_activated(self, reason):
        if reason in (self.ActivationReason.Trigger, self.ActivationReason.DoubleClick):
            self.open_window()


class DashboardTray(WindowTray):
    """System tray menu for the official Figma Child Dashboard (both live IPC and demo)."""

    def __init__(self, window, logo, *, on_quit_requested=None):
        from .components.dashboard import icon

        super().__init__(window, logo)
        self._on_quit_requested = on_quit_requested
        self.menu.setObjectName("dashboardMenu")
        self.menu.setFixedWidth(248)
        header = self.menu.addAction(logo, "Familio")
        header.setEnabled(False)
        self.menu.addSeparator()
        for asset, name, callback in (
            ("open", "Mở Familio", self.open_window),
            ("time", "Xem thời gian còn lại", lambda: self.open_page("home")),
            ("bell", "Thông báo", lambda: self.open_page("bell")),
            ("settings", "Cài đặt", lambda: self.open_page("settings")),
        ):
            action = self.menu.addAction(icon(asset), name)
            action.triggered.connect(callback)
        self.sync_action = self.menu.addAction(icon("history"), "Cập nhật ngay")
        self.sync_action.triggered.connect(self.trigger_sync)
        self.menu.addSeparator()
        self.quit_action = self.menu.addAction(icon("exit"), "Thoát")
        self.quit_action.triggered.connect(self.request_quit)
        clock = window.client
        clock.changed.connect(self.update_time)
        clock.state_changed.connect(self.update_connection)
        self.update_connection()
        self.update_time(clock.remaining)

    def requires_parent_auth_for_quit(self) -> bool:
        """Ở chế độ bảo vệ thật (không phải demo và không bật SafeMode), thoát cần xác thực phụ huynh."""
        is_live = bool(getattr(self.window.client, "is_live", False))
        safe_mode = os.getenv("FAMILIO_SAFE_MODE", "0") == "1"
        return is_live and not safe_mode

    def update_connection(self):
        connected = bool(self.window.client.connected)
        self.sync_action.setEnabled(connected)
        if getattr(self.window.client, "is_live", False) and not connected:
            self.setToolTip("Familio · Đang kết nối dịch vụ bảo vệ...")

    def update_time(self, seconds):
        secs = max(0, int(seconds or 0))
        if getattr(self.window.client, "is_live", False):
            if not self.window.client.connected:
                self.setToolTip("Familio · Đang kết nối dịch vụ bảo vệ...")
            else:
                self.setToolTip(f"Familio · Còn lại {secs // 3600}:{secs // 60 % 60:02}:{secs % 60:02}")
        else:
            self.setToolTip(f"Familio · Mô phỏng · Còn lại {secs // 3600}:{secs // 60 % 60:02}:{secs % 60:02}")

    def trigger_sync(self):
        if hasattr(self.window, "force_sync"):
            self.window.force_sync()

    def notify(self, title, message):
        if self.supportsMessages():
            self.showMessage(title, message, QSystemTrayIcon.MessageIcon.Information, 8000)

    def open_page(self, page):
        self.window.navigate(page)
        self.open_window()

    def request_quit(self):
        """Chặn thoát trực tiếp ở chế độ thật; yêu cầu xác thực phụ huynh trừ khi là demo hoặc SafeMode."""
        if self._on_quit_requested is not None:
            self._on_quit_requested()
            return
        if self.requires_parent_auth_for_quit():
            if hasattr(self.window, "request_parent_quit"):
                self.window.request_parent_quit()
            elif hasattr(self.window, "settings_page") and hasattr(self.window.settings_page, "dialog"):
                self.open_page("settings")
                self.window.settings_page.dialog.start("quit")
            return
        self.quit_preview()

    def quit_preview(self):
        self.hide()
        self.window.close()
        QApplication.quit()
