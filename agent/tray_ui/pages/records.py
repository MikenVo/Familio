"""Common shell for the three read-only data views."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QPushButton, QScrollArea, QWidget

from ..resources import stylesheet
from ..components.dashboard import Card, label


def button(parent, title, rect, handler):
    item = QPushButton(title, parent)
    item.setGeometry(*rect)
    item.setCursor(Qt.PointingHandCursor)
    item.clicked.connect(handler)
    return item


def card(parent, title, x, y, width, height):
    panel = Card(title, width, height)
    panel.setParent(parent)
    panel.move(x, y)
    return panel


def scroll(parent, x, y, width, height):
    area = QScrollArea(parent)
    area.setGeometry(x, y, width, height)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
    body = QWidget()
    body.setObjectName("listBody")
    body.setFixedWidth(width - 8)
    area.setWidget(body)
    return body


class RecordPage(QWidget):
    denied = Signal()

    def __init__(self, client, title, subtitle, empty):
        super().__init__()
        self.setObjectName("recordPage")
        self.setFixedSize(736, 680)
        self.setStyleSheet(stylesheet("records.qss"))
        self.client = client
        self.empty = empty
        label(self, title, "welcome", 32, 27, 530, 34)
        label(self, subtitle, "subtitle", 32, 61, 620, 22)
        self.content = QWidget(self)
        self.content.setGeometry(self.rect())
        self.placeholder = card(self, "", 198, 218, 340, 200)
        self.message = label(self.placeholder, "", "heading", 8, 49, 324, 42, True)
        self.retry = button(self.placeholder, "Thử lại", (110, 110, 120, 36),
                            lambda: client.set_state("ready"))
        self.retry.setObjectName("readAll")
        client.state_changed.connect(self.refresh)

    def available(self, has_records):
        state = self.client.state
        if state == "ready" and not has_records:
            state = "empty"
        self.placeholder.setVisible(state != "ready")
        self.content.setVisible(state == "ready")
        self.message.setText({"loading": "Đang tải…", "empty": self.empty,
                              "offline": "Thiết bị đang ngoại tuyến",
                              "error": "Không thể tải dữ liệu"}.get(state, ""))
        self.retry.setVisible(state in ("offline", "error"))
        return state == "ready"
