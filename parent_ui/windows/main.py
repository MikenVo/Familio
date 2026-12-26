from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QMainWindow, QMenu, QScrollArea, QStackedWidget, QSystemTrayIcon

from parent_ui.api.mock_client import MockClient, Scenario
from parent_ui.models import ApiError
from parent_ui.pages.auth import AuthPage
from parent_ui.pages.dashboard import Dashboard
from parent_ui.resources import icon as app_icon
from parent_ui.services.auth import AuthService
from parent_ui.state.family import FamilyState


class ParentWindow(QMainWindow):
    """Official Parentio desktop window supporting both live OGK-Server (HttpClient) and Demo (MockClient)."""

    def __init__(self, demo_family="multiple", *, client=None):
        super().__init__()
        self.client = client if client is not None else MockClient(demo_family)
        self.is_live = bool(getattr(self.client, "is_live", False))
        self.setWindowTitle("Parentio" if self.is_live else "Parentio  ·  Demo")
        self.resize(1200, 820)
        self.auth = AuthService(self.client)
        self.pages = QStackedWidget()
        self.setCentralWidget(self.pages)
        self.login = AuthPage(
            [] if self.is_live else [s.value for s in Scenario],
            live=self.is_live,
            server_url=getattr(self.client, "base_url", ""),
        )
        self.add_page(self.login)
        if not self.is_live:
            self.login.demo.selected.connect(self.scenario)
        else:
            # Kiểm tra trạng thái thiết lập lần đầu (0 tài khoản -> hiện màn Thiết lập phụ huynh)
            try:
                if hasattr(self.client, "setup_status") and not self.client.setup_status():
                    self.login.set_setup(True)
            except ApiError:
                pass
        self.login.submitted.connect(lambda: QTimer.singleShot(50 if self.is_live else 350, self.submit))
        self.clock = QTimer(self, interval=500)
        self.clock.timeout.connect(self.check_session)
        self.dashboard = None
        self.tray = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(app_icon("parentio"), self)
            self.tray.setToolTip("Parentio · Quản lý gia đình")
            menu = QMenu(self)
            open_act = menu.addAction("Mở Parentio")
            open_act.triggered.connect(self._restore_window)
            self.tray.setContextMenu(menu)
            self.tray.activated.connect(lambda _: self._restore_window())
            self.tray.show()

    def _restore_window(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _notify_tray(self, title: str, message: str):
        if self.tray is not None and self.tray.supportsMessages():
            if self.isMinimized() or not self.isActiveWindow():
                self.tray.showMessage(title, message, QSystemTrayIcon.MessageIcon.Information, 6000)

    def add_page(self, widget):
        scroll = QScrollArea(widgetResizable=True)
        scroll.setWidget(widget)
        self.pages.addWidget(scroll)
        self.pages.setCurrentWidget(scroll)

    def scenario(self, index):
        if self.is_live:
            return
        self.client.scenario = list(Scenario)[index]
        self.login.until = 0
        self.login.tick()
        self.login.notice.hide()

    def submit(self):
        form = self.login
        fields = {key: field.edit.text() for key, (_, field) in form.fields.items()}
        form.busy(False)
        try:
            self.auth.submit(**fields, setup=form.setup)
        except ApiError as err:
            if self.is_live and form.setup and err.code == "ALREADY_INITIALIZED":
                form.set_setup(False)
            form.error(err)
            return
        if form.setup and not self.is_live:
            form.demo.choose(0)
            form.set_setup(False)
            form.message("Đã tạo tài khoản Demo. Hãy đăng nhập.", True)
            return
        if form.setup and self.is_live:
            form.set_setup(False)
        try:
            family = FamilyState(self.client)
        except ApiError as err:
            form.error(err)
            return
        form.clear_secrets()
        self.dashboard = Dashboard(self.auth.state.current, family)
        self.dashboard.logout.connect(self.logout)
        self.dashboard.tray_notify.connect(self._notify_tray)
        self.dashboard.devices.expired.connect(self.expire)
        self.add_page(self.dashboard)
        scroll = self.pages.currentWidget()
        self.dashboard.stack.currentChanged.connect(lambda _: scroll.verticalScrollBar().setValue(0))
        self.clock.start()

    def check_session(self):
        if self.auth.expired():
            self.expire()

    def expire(self):
        self.logout()
        self.login.error(ApiError("SESSION_EXPIRED"))

    def logout(self):
        self.clock.stop()
        for editor in self.dashboard.editors:
            editor.job.stop()
        self.dashboard.shutdown()
        self.dashboard.devices.shutdown()
        self.auth.logout()
        page = self.pages.currentWidget()
        self.pages.setCurrentIndex(0)
        self.pages.removeWidget(page)
        page.deleteLater()
        self.dashboard = None
        self.login.set_setup(False)

    def closeEvent(self, event):
        if self.dashboard is not None:
            self.logout()
        if self.tray is not None:
            self.tray.hide()
        if hasattr(self.client, "close"):
            self.client.close()
        super().closeEvent(event)


# Backwards-compatible alias for all P1-P5 test suites
DemoWindow = ParentWindow
