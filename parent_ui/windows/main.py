from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QMainWindow, QScrollArea, QStackedWidget

from parent_ui.api.mock_client import MockClient, Scenario
from parent_ui.models import ApiError
from parent_ui.pages.auth import AuthPage
from parent_ui.pages.dashboard import Dashboard
from parent_ui.services.auth import AuthService
from parent_ui.state.family import FamilyState


class DemoWindow(QMainWindow):
    def __init__(self, demo_family="multiple"):
        super().__init__()
        self.setWindowTitle("Parentio  ·  Demo")
        self.resize(1200, 820)
        self.client = MockClient(demo_family)
        self.auth = AuthService(self.client)
        self.pages = QStackedWidget()
        self.setCentralWidget(self.pages)
        self.login = AuthPage([s.value for s in Scenario])
        self.add_page(self.login)
        self.login.demo.selected.connect(self.scenario)
        self.login.submitted.connect(lambda: QTimer.singleShot(350, self.submit))
        self.clock = QTimer(self, interval=500)
        self.clock.timeout.connect(self.check_session)
        self.dashboard = None

    def add_page(self, widget):
        scroll = QScrollArea(widgetResizable=True)
        scroll.setWidget(widget)
        self.pages.addWidget(scroll)
        self.pages.setCurrentWidget(scroll)

    def scenario(self, index):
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
            form.error(err)
            return
        if form.setup:
            form.demo.choose(0)
            form.set_setup(False)
            form.message("Đã tạo tài khoản Demo. Hãy đăng nhập.", True)
            return
        form.clear_secrets()
        self.dashboard = Dashboard(self.auth.state.current, FamilyState(self.client))
        self.dashboard.logout.connect(self.logout)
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
        super().closeEvent(event)
