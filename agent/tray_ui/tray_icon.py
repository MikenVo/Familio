from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMenu, QMessageBox, QSystemTrayIcon


class TrayIcon(QSystemTrayIcon):
    def __init__(self, window, icon):
        super().__init__(icon, window)
        self.window = window
        self.menu = QMenu(window)
        open_action = self.menu.addAction("Mở Familio")
        open_action.triggered.connect(self.open_window)
        self.status_action = self.menu.addAction(window.connection.text())
        self.status_action.setEnabled(False)
        self.menu.addSeparator()
        self.sync_action = self.menu.addAction("Đồng bộ ngay")
        self.sync_action.setEnabled(False)
        self.sync_action.triggered.connect(window.force_sync)
        self.setContextMenu(self.menu)
        self.activated.connect(self.on_activated)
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

    def open_window(self):
        self.window.showNormal()
        self.window.raise_()
        self.window.activateWindow()

    def on_activated(self, reason):
        if reason in (self.ActivationReason.Trigger, self.ActivationReason.DoubleClick):
            self.open_window()
