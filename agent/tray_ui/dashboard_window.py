from datetime import datetime

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QFrame, QHBoxLayout, QMainWindow, QScrollArea, QStackedWidget, QWidget

from .components.dashboard import Picture, label
from .dialogs.child_alert import ChildAlert
from .dialogs.time_warning import TimeWarning
from .mock_dashboard import MockAgentClient
from .pages.limits import BudgetPage, QuotaPage
from .pages.week import WeekPage
from .components.sidebar import Sidebar
from .pages.home_page import HomePage
from .pages.activity import ActivityPage
from .pages.notifications import NotificationsPage
from .pages.history import HistoryPage
from .pages.settings import SettingsPage


class MainWindow(QMainWindow):
    """Standalone Child Dashboard preview, using only local mock data."""

    def __init__(self, data, now=datetime.now):
        super().__init__()
        self.tray = None
        self.setWindowTitle("Familio · Dữ liệu mô phỏng (không kết nối Agent)")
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
        self.client = MockAgentClient(data, self, now)
        self.sidebar = Sidebar(self.client)
        layout.addWidget(self.sidebar)
        self.stack = QStackedWidget()
        layout.addWidget(self.stack)
        self.home = HomePage(self.client)
        self.alert = ChildAlert(self)
        self.warning_popup = TimeWarning(self.client)
        self.warning_popup.request_extra.connect(self.alert.open_form)
        self.destroyed.connect(self.warning_popup.deleteLater)
        self.pages = {"home": self.home, "calendar": WeekPage(self.client),
                      "quota": QuotaPage(self.client), "budget": BudgetPage(self.client),
                      "activity": ActivityPage(self.client), "bell": NotificationsPage(self.client),
                      "history": HistoryPage(self.client), "settings": SettingsPage(self.client)}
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
            super().closeEvent(event)
