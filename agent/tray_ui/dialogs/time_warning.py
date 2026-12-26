"""A single non-activating desktop window for quota reminders."""
import sys

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QCursor
from PySide6.QtWidgets import QApplication, QFrame, QPushButton, QWidget

from ..resources import current_theme, stylesheet
from ..components.dashboard import Picture, label
from ..mock_records import Notice


WARNINGS = {
    600: ("Còn 10 phút nữa nhé", "Em hãy bắt đầu lưu lại việc đang làm và chuẩn bị nghỉ nhé.", 8000),
    300: ("Còn 5 phút thôi", "Sắp đến giờ nghỉ rồi. Em nhớ lưu bài và hoàn tất công việc nhé.", 12000),
    60: ("Chỉ còn 1 phút", "Em hãy lưu lại công việc ngay nhé. Thời gian sử dụng sắp hết.", 0),
    0: ("Đã hết thời gian hôm nay", "Mình đã dùng hết thời gian được phép. Hãy nghỉ ngơi một chút nhé!", 0),
}


class TimeWarning(QWidget):
    request_extra = Signal()

    def __init__(self, client):
        flags = Qt.Tool | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.WindowDoesNotAcceptFocus
        super().__init__(None, flags)
        self.setAttribute(Qt.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setAttribute(Qt.WA_QuitOnClose, False)
        if sys.platform == "darwin":
            self.setAttribute(Qt.WA_MacAlwaysShowToolWindow)
        self.setFocusPolicy(Qt.NoFocus)
        self.setFixedSize(360, 180)
        self.setWindowTitle("Familio")
        self._applied_theme = None
        self.apply_theme(current_theme())
        self.client = client
        self.threshold = None
        self.dismiss = QTimer(self)
        self.dismiss.setSingleShot(True)
        self.dismiss.setTimerType(Qt.PreciseTimer)
        self.dismiss.timeout.connect(self.hide)

        panel = QFrame(self)
        panel.setObjectName("timeWarning")
        panel.setGeometry(self.rect())
        Picture(panel, "brandIcon", 14, 10, 32)
        label(panel, "Familio", "warningBrand", 51, 13, 120, 26)
        self.title = label(panel, "", "warningTitle", 18, 43, 328, 28)
        self.body = label(panel, "", "warningBody", 18, 73, 324, 44)
        self.body.setWordWrap(True)
        self.body.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.close_button = QPushButton("×", panel)
        self.close_button.setAccessibleName("Đóng")
        self.close_button.setObjectName("warningClose")
        self.close_button.setGeometry(314, 10, 32, 32)
        self.ack = QPushButton("Em đã hiểu", panel)
        self.ack.setGeometry(18, 125, 134, 38)
        self.extra = QPushButton("Xin thêm 15 phút", panel)
        self.extra.setObjectName("warningExtra")
        self.extra.setGeometry(162, 125, 180, 38)
        for button in (self.close_button, self.ack, self.extra):
            button.setFocusPolicy(Qt.NoFocus)
            button.setCursor(Qt.PointingHandCursor)
        self.close_button.clicked.connect(self.hide)
        self.ack.clicked.connect(self.hide)
        self.extra.clicked.connect(self.open_request)
        client.warning.connect(self.present)
        client.changed.connect(self.update_remaining)
        client.request_changed.connect(self.update_request)
        client.restriction_changed.connect(self.update_restriction)
        for screen in QApplication.screens():
            self.watch_screen(screen)
        QApplication.instance().screenAdded.connect(self.watch_screen)

    def apply_theme(self, mode: str | None = None):
        active = "dark" if str(mode or current_theme()).strip().lower() == "dark" else "light"
        if active == self._applied_theme and self.styleSheet():
            return
        self._applied_theme = active
        self.setStyleSheet(stylesheet("time_warning.qss", active))

    def watch_screen(self, screen):
        screen.availableGeometryChanged.connect(self.reposition)

    def reposition(self):
        if self.isVisible():
            self.anchor(self.screen())

    def anchor(self, screen):
        area = screen.availableGeometry()
        self.move(max(area.left(), area.right() + 1 - self.width() - 16),
                  max(area.top(), area.bottom() + 1 - self.height() - 16))

    def present(self, threshold):
        if self.threshold == threshold:
            return
        self.dismiss.stop()
        self.apply_theme(current_theme())
        self.threshold = threshold
        title, body, timeout = WARNINGS[threshold]
        self.title.setText(title)
        self.body.setText(body)
        self.title.setProperty("urgency", "danger" if threshold <= 60 else
                               "warning" if threshold == 300 else "normal")
        self.title.style().unpolish(self.title)
        self.title.style().polish(self.title)
        self.update_request(self.client.request_state)
        screen = QApplication.screenAt(QCursor.pos()) or QApplication.primaryScreen()
        self.setScreen(screen)
        self.anchor(screen)
        self.show()
        if timeout:
            self.dismiss.start(timeout)
        self.client.add_notice(Notice(title, body, self.client.now, "time_active"))

    def update_remaining(self, seconds):
        # Rearm after a grant or rollover, never on a repeated tick or dismissal.
        if self.threshold is not None and seconds > self.threshold:
            self.threshold = None
            self.hide()

    def update_request(self, state):
        self.extra.setEnabled(state != "pending")
        self.extra.setToolTip("Yêu cầu đang chờ" if state == "pending" else "")

    def update_restriction(self, state):
        if state in ("break", "emergency"):
            self.hide()

    def open_request(self):
        self.hide()
        self.request_extra.emit()

    def showEvent(self, event):
        self.apply_theme(current_theme())
        super().showEvent(event)

    def hideEvent(self, event):
        self.dismiss.stop()
        super().hideEvent(event)
