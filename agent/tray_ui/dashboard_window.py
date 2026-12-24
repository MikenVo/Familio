from datetime import datetime

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QApplication, QFrame, QHBoxLayout, QMainWindow, QScrollArea, QStackedWidget, QWidget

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


class MainWindow(QMainWindow):
    """Official Figma Child Dashboard — works seamlessly with LiveDashboardClient (IPC V2) or MockAgentClient (--demo)."""

    def __init__(self, data_or_client, now=datetime.now):
        super().__init__()
        self.tray = None
        if isinstance(data_or_client, DashboardSample):
            self.client = MockAgentClient(data_or_client, self, now)
        else:
            self.client = data_or_client
            if self.client.parent() is None:
                self.client.setParent(self)
        is_live = bool(getattr(self.client, "is_live", False))
        self.setWindowTitle(
            "Familio" if is_live else "Familio · Dữ liệu mô phỏng (không kết nối Agent)"
        )
        self.resize(960, 680)
        # Keep the Figma canvas centered, with scrolling on smaller screens.
        self.viewport = QScrollArea()
        self.viewport.setFrameShape(QFrame.NoFrame)
        self.viewport.setAlignment(Qt.AlignCenter)
        self.viewport.viewport().setObjectName("dashboardBackground")
        self.setCentralWidget(self.viewport)
        root = QWidget()
        root.setObjectName("dashboard")
        root.setFixedSize(960, 680)
        self.viewport.setWidget(root)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.sidebar = Sidebar(self.client)
        layout.addWidget(self.sidebar)
        self.stack = QStackedWidget()
        layout.addWidget(self.stack)
        self.home = HomePage(self.client)
        self.alert = ChildAlert(self)
        self.tasks_dialog = RewardTasksDialog(self.client, self)
        self.home.tasks_btn.clicked.connect(self.tasks_dialog.open_and_refresh)
        self.eye_care_toast = EyeCareToast()
        self.destroyed.connect(self.eye_care_toast.deleteLater)
        self.warning_popup = TimeWarning(self.client)
        self.warning_popup.request_extra.connect(self.alert.open_form)
        self.destroyed.connect(self.warning_popup.deleteLater)
        self.pages = {
            "home": self.home,
            "calendar": WeekPage(self.client),
            "quota": QuotaPage(self.client),
            "budget": BudgetPage(self.client),
            "activity": ActivityPage(self.client),
            "bell": NotificationsPage(self.client),
            "history": HistoryPage(self.client),
            "settings": SettingsPage(self.client),
        }
        for name, page in self.pages.items():
            self.stack.addWidget(page)
            if name in ("quota", "calendar", "budget", "history"):
                page.denied.connect(self.show_denied)
        self.sidebar.navigate.connect(self.navigate)
        self.home.budget.setCursor(Qt.PointingHandCursor)
        self.home.budget.setToolTip("Xem hạn mức hằng ngày")
        self.home.budget.pressed.connect(lambda: self.navigate("quota"))
        self.toast = label(root, "Em không có quyền chỉnh sửa", "toast", 398, 605, 388, 46, True)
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

    def _on_eye_care_reminder(self):
        cname = str(getattr(self.client, "child_name", "") or "")
        self.eye_care_toast.show_reminder(child_name=cname)

    def _on_sync_status(self, message: str):
        if self.tray and not self.isVisible():
            self.tray.notify("Đồng bộ chính sách", message)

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

    def navigate(self, page):
        self.toast_timer.stop()
        self.toast.hide()
        self.stack.setCurrentWidget(self.pages[page])
        self.sidebar.select(page)
        for bar in (self.viewport.horizontalScrollBar(), self.viewport.verticalScrollBar()):
            bar.setValue(0)

    def show_denied(self):
        self.toast.show()
        self.toast.raise_()
        self.viewport.ensureWidgetVisible(self.toast, 0, 0)
        self.toast_timer.start(2500)

    def showEvent(self, event):
        if not self.client.timer.isActive():
            self.client.tick()
            self.client.timer.start()
        super().showEvent(event)

    def closeEvent(self, event):
        self.toast_timer.stop()
        self.toast.hide()
        if self.tray and self.tray.isVisible():
            event.ignore()
            self.hide()
        else:
            self.client.timer.stop()
            self.warning_popup.close()
            self.alert.close()
            self.eye_care_toast.close()
            super().closeEvent(event)
