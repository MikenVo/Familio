from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMenu, QMessageBox, QSystemTrayIcon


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


class TrayIcon(WindowTray):
    def __init__(self, window, icon):
        super().__init__(window, icon)
        open_action = self.menu.addAction("Mở Familio")
        open_action.triggered.connect(self.open_window)
        self.status_action = self.menu.addAction(window.connection.text())
        self.status_action.setEnabled(False)
        self.menu.addSeparator()
        self.sync_action = self.menu.addAction("Đồng bộ ngay")
        self.sync_action.setEnabled(False)
        self.sync_action.triggered.connect(window.force_sync)
        self.update_status(window.connection.text())

    def update_status(self, text):
        self.status_action.setText(text)
        self.setToolTip(f"Familio · {text}")

    def notify(self, title, message):
        if self.supportsMessages():
            self.showMessage(title, message, QSystemTrayIcon.MessageIcon.Information, 8000)
        else:
            notice = QMessageBox(parent=self.window)
            notice.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
            notice.setTextFormat(Qt.TextFormat.PlainText)
            notice.setWindowTitle(title)
            notice.setText(message)
            notice.show()


class DashboardTray(WindowTray):
    """Menu for the standalone mock dashboard only."""

    def __init__(self, window, logo):
        from .components.dashboard import icon

        super().__init__(window, logo)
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
            ("exit", "Thoát", self.quit_preview),
        ):
            action = self.menu.addAction(icon(asset), name)
            action.triggered.connect(callback)
        clock = window.client
        clock.changed.connect(self.update_time)
        self.update_time(clock.remaining)

    def update_time(self, seconds):
        self.setToolTip(f"Familio · Mô phỏng · Còn lại {seconds // 3600}:{seconds // 60 % 60:02}:{seconds % 60:02}")

    def open_page(self, page):
        self.window.navigate(page)
        self.open_window()

    def quit_preview(self):
        self.hide()
        self.window.close()
        QApplication.quit()
