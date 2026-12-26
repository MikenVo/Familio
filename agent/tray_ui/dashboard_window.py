from datetime import datetime
import logging

from PySide6.QtCore import QEvent, Qt, QTimer
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QMainWindow,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QWidget,
)

from .components.dashboard import Picture, label
from .components.sidebar import Sidebar
from .dialogs.child_alert import ChildAlert
from .dialogs.eye_care_toast import EyeCareToast
from .dialogs.reward_tasks_dialog import RewardTasksDialog
from .dialogs.time_warning import TimeWarning
from .mock_dashboard import DashboardSample, MockAgentClient
from .pages.activity import ActivityPage
from .pages.history import HistoryPage
from .pages.home_page import HomePage
from .pages.limits import BudgetPage, QuotaPage
from .pages.notifications import NotificationsPage
from .pages.settings import SettingsPage
from .pages.week import WeekPage
from .resources import apply_app_theme
from .services.prefs import set_tray_theme

LOG = logging.getLogger(__name__)


class MainWindow(QMainWindow):
    """Responsive Child Dashboard — works seamlessly with LiveDashboardClient (IPC V2) or MockAgentClient (--demo)."""

    def __init__(self, data_or_client, now=datetime.now, *, on_uninstall=None):
        super().__init__()
        self.tray = None
        self._on_uninstall = on_uninstall
        if isinstance(data_or_client, DashboardSample):
            self.client = MockAgentClient(data_or_client, self, now)
        else:
            self.client = data_or_client
            if self.client.parent() is None:
                self.client.setParent(self)
        is_live = bool(getattr(self.client, "is_live", False))
        self.setWindowTitle("Familio" if is_live else "Familio · Demo")
        self.setMinimumSize(880, 620)
        self.resize(1040, 720)

        self.viewport = QScrollArea()
        self.viewport.setFrameShape(QFrame.NoFrame)
        self.viewport.setWidgetResizable(True)
        self.viewport.viewport().setObjectName("dashboardBackground")
        self.setCentralWidget(self.viewport)

        self.root = QWidget()
        self.root.setObjectName("dashboard")
        self.root.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.viewport.setWidget(self.root)

        layout = QHBoxLayout(self.root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.sidebar = Sidebar(self.client)
        layout.addWidget(self.sidebar)

        self.stack = QStackedWidget()
        self.stack.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        layout.addWidget(self.stack, 1)

        self.home = HomePage(self.client)
        self.alert = ChildAlert(self)
        self.tasks_dialog = RewardTasksDialog(self.client, self)
        self.home.tasks_btn.clicked.connect(self.tasks_dialog.open_and_refresh)
        self.eye_care_toast = EyeCareToast()
        self.destroyed.connect(self.eye_care_toast.deleteLater)
        self.warning_popup = TimeWarning(self.client)
        self.warning_popup.request_extra.connect(self.alert.open_form)
        self.destroyed.connect(self.warning_popup.deleteLater)

        self.settings_page = SettingsPage(self.client)
        self.settings_page.theme_changed.connect(self.apply_theme)

        self.pages = {
            "home": self.home,
            "calendar": WeekPage(self.client),
            "quota": QuotaPage(self.client),
            "budget": BudgetPage(self.client),
            "activity": ActivityPage(self.client),
            "bell": NotificationsPage(self.client),
            "history": HistoryPage(self.client),
            "settings": self.settings_page,
        }
        for name, page in self.pages.items():
            self.stack.addWidget(page)
            if name in ("quota", "calendar", "budget", "history"):
                page.denied.connect(self.show_denied)
        self.sidebar.navigate.connect(self.navigate)
        self.home.budget.setCursor(Qt.PointingHandCursor)
        self.home.budget.setToolTip("Xem hạn mức hằng ngày")
        self.home.budget.pressed.connect(lambda: self.navigate("quota"))

        self.toast = label(self.root, "Em không có quyền chỉnh sửa", "toast", 398, 605, 388, 46, True)
        Picture(self.toast, "lock_light", 18, 14, 18)
        self.toast.hide()
        self.toast_timer = QTimer(self)
        self.toast_timer.setSingleShot(True)
        self.toast_timer.timeout.connect(self.toast.hide)

        if hasattr(self.client, "sync_status_changed"):
            self.client.sync_status_changed.connect(self._on_sync_status)
        if hasattr(self.client, "notify_tray"):
            self.client.notify_tray.connect(self._on_tray_notification)
        if hasattr(self.client, "eye_care_reminder"):
            self.client.eye_care_reminder.connect(self._on_eye_care_reminder)
        if hasattr(self.client, "eye_care_dismiss"):
            self.client.eye_care_dismiss.connect(self.eye_care_toast.dismiss)
        parent_access = getattr(self.client, "parent_access", None)
        if parent_access is not None:
            if hasattr(parent_access, "uninstall_event"):
                parent_access.uninstall_event.connect(self._on_uninstall_event)
            if hasattr(parent_access, "quit_authorized"):
                parent_access.quit_authorized.connect(self._on_quit_authorized)

    def apply_theme(self, mode: str):
        clean = set_tray_theme(mode)
        apply_app_theme(clean)
        self.alert.apply_theme(clean)
        self.tasks_dialog.apply_theme(clean)
        self.eye_care_toast.apply_theme(clean)
        self.warning_popup.apply_theme(clean)
        self.settings_page.apply_theme(clean)
        for key in ("activity", "bell", "history"):
            pg = self.pages.get(key)
            if pg is not None and hasattr(pg, "apply_theme"):
                pg.apply_theme(clean)
        # Repaint custom-painted widgets
        self.home.refresh_connection()
        self.home.clock.update()
        self.home.avatar.update()
        self.pages["calendar"].grid.update()
        self.pages["activity"].chart.update()

    def _reposition_toast(self):
        tw, th = 388, 46
        x = max(232, (self.root.width() + 224 - tw) // 2)
        y = max(20, self.root.height() - th - 24)
        self.toast.setGeometry(x, y, tw, th)

    def _on_eye_care_reminder(self):
        cname = str(getattr(self.client, "child_name", "") or "")
        self.eye_care_toast.show_reminder(child_name=cname)

    def _on_sync_status(self, message: str):
        if self.tray and not self.isVisible():
            self.tray.notify("Cập nhật cài đặt", message)

    def _on_tray_notification(self, title: str, message: str):
        QApplication.beep()
        if self.tray:
            self.tray.notify(title, message)

    def force_sync(self):
        if hasattr(self.client, "force_sync"):
            self.client.force_sync()

    def open_enrollment(self):
        self.navigate("settings")
        self.pages["settings"].open_enrollment()

    def request_parent_quit(self):
        """Mở hộp thoại xác thực phụ huynh trước khi cho phép thoát Tray UI."""
        self.navigate("settings")
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self.settings_page.dialog.start("quit")

    def _on_quit_authorized(self):
        LOG.info("Phụ huynh đã xác thực thành công để thoát giao diện khay hệ thống Familio.")
        if self.settings_page.dialog.isVisible():
            self.settings_page.dialog.accept()
        self.exit_application()

    def _on_uninstall_event(self, outcome: str):
        LOG.info("Sự kiện gỡ cài đặt Familio đã xác thực: %s", outcome)
        if outcome == "success":
            notice_text = "Đã xác thực gỡ cài đặt Familio và khôi phục cài đặt mạng."
            self.settings_page.footer.setText(notice_text)
            if self.tray is not None:
                self.tray.notify("Gỡ cài đặt Familio", notice_text)
            if self._on_uninstall is not None:
                self._on_uninstall(outcome)
                return
            if getattr(self.client, "is_live", False):
                if self.settings_page.dialog.isVisible():
                    self.settings_page.dialog.accept()
                self.exit_application()
        elif outcome == "cancelled":
            self.settings_page.footer.setText("Đã hủy thao tác gỡ cài đặt. Familio vẫn đang bảo vệ thiết bị.")
        elif outcome == "failure":
            self.settings_page.footer.setText("Chưa thể hoàn tất gỡ cài đặt lúc này. Vui lòng thử lại sau.")

    def exit_application(self):
        """Ẩn biểu tượng khay, đóng sạch cửa sổ và thoát vòng lặp QApplication."""
        LOG.info("Đang thoát giao diện khay hệ thống Familio.")
        if self.tray is not None:
            self.tray.hide()
            self.tray = None
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def navigate(self, page):
        self.toast_timer.stop()
        self.toast.hide()
        self.stack.setCurrentWidget(self.pages[page])
        self.sidebar.select(page)
        for bar in (self.viewport.horizontalScrollBar(), self.viewport.verticalScrollBar()):
            bar.setValue(0)
        if hasattr(self.client, "refresh_realtime_now"):
            self.client.refresh_realtime_now()

    def show_denied(self):
        self._reposition_toast()
        self.toast.show()
        self.toast.raise_()
        self.toast_timer.start(2500)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._reposition_toast()

    def showEvent(self, event):
        if not self.client.timer.isActive():
            self.client.tick()
            self.client.timer.start()
        if hasattr(self.client, "set_window_visible"):
            self.client.set_window_visible(True)
        super().showEvent(event)

    def hideEvent(self, event):
        if hasattr(self.client, "set_window_visible"):
            self.client.set_window_visible(False)
        super().hideEvent(event)

    def changeEvent(self, event):
        if event.type() == QEvent.WindowStateChange and hasattr(self.client, "set_window_visible"):
            minimized = bool(self.windowState() & Qt.WindowMinimized)
            self.client.set_window_visible(not minimized and self.isVisible())
        super().changeEvent(event)

    def closeEvent(self, event):
        self.toast_timer.stop()
        self.toast.hide()
        if self.tray and self.tray.isVisible():
            if hasattr(self.client, "set_window_visible"):
                self.client.set_window_visible(False)
            event.ignore()
            self.hide()
        else:
            if hasattr(self.client, "set_window_visible"):
                self.client.set_window_visible(False)
            self.client.timer.stop()
            self.warning_popup.close()
            self.alert.close()
            self.tasks_dialog.close()
            self.eye_care_toast.close()
            super().closeEvent(event)
