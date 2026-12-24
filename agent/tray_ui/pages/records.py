"""Common responsive shell for the three read-only data views (Activity, Notifications, History)."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ..components.dashboard import Card
from ..resources import current_theme, stylesheet


def make_label(text: str, role: str, *, center: bool = False) -> QLabel:
    lbl = QLabel(text)
    lbl.setTextFormat(Qt.PlainText)
    lbl.setObjectName(role)
    if center:
        lbl.setAlignment(Qt.AlignCenter)
    return lbl


def make_scroll_body() -> tuple[QScrollArea, QWidget, QVBoxLayout]:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
    body = QWidget()
    body.setObjectName("listBody")
    lay = QVBoxLayout(body)
    lay.setContentsMargins(0, 0, 4, 0)
    lay.setSpacing(6)
    area.setWidget(body)
    return area, body, lay


class RecordPage(QWidget):
    denied = Signal()

    def __init__(self, client, title, subtitle, empty):
        super().__init__()
        self.setObjectName("recordPage")
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.apply_theme(current_theme())
        self.client = client
        self.empty = empty

        self.root_layout = QVBoxLayout(self)
        self.root_layout.setContentsMargins(32, 24, 32, 24)
        self.root_layout.setSpacing(14)

        self.header_row = QHBoxLayout()
        t_col = QVBoxLayout()
        t_col.setSpacing(4)
        t_col.addWidget(make_label(title, "welcome"))
        sub_lbl = make_label(subtitle, "subtitle")
        sub_lbl.setWordWrap(True)
        t_col.addWidget(sub_lbl)
        self.header_row.addLayout(t_col, 1)
        self.root_layout.addLayout(self.header_row)

        self.content = QWidget()
        self.content.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.content_layout = QVBoxLayout(self.content)
        self.content_layout.setContentsMargins(0, 0, 0, 0)
        self.content_layout.setSpacing(14)
        self.root_layout.addWidget(self.content, 1)

        self.placeholder_wrap = QWidget()
        pw_lay = QVBoxLayout(self.placeholder_wrap)
        pw_lay.addStretch(1)
        self.placeholder = Card("", 320, 180)
        self.placeholder.setMaximumWidth(400)
        p_lay = QVBoxLayout(self.placeholder)
        p_lay.setContentsMargins(24, 28, 24, 28)
        p_lay.setSpacing(14)
        self.message = make_label("", "heading", center=True)
        self.message.setWordWrap(True)
        p_lay.addWidget(self.message)
        self.retry = QPushButton("Thử lại")
        self.retry.setObjectName("readAll")
        self.retry.setFixedSize(120, 36)
        self.retry.setCursor(Qt.PointingHandCursor)
        self.retry.clicked.connect(lambda: client.set_state("ready"))
        p_lay.addWidget(self.retry, 0, Qt.AlignCenter)
        pw_lay.addWidget(self.placeholder, 0, Qt.AlignCenter)
        pw_lay.addStretch(1)
        self.root_layout.addWidget(self.placeholder_wrap, 1)

        client.state_changed.connect(self.refresh)

    def apply_theme(self, mode: str) -> None:
        self.setStyleSheet(stylesheet("records.qss", mode))

    def available(self, has_records):
        state = self.client.state
        if state == "ready" and not has_records:
            state = "empty"
        self.placeholder_wrap.setVisible(state != "ready")
        self.content.setVisible(state == "ready")
        self.message.setText({
            "loading": "Đang tải…",
            "empty": self.empty,
            "offline": "Thiết bị đang ngoại tuyến",
            "error": "Không thể tải dữ liệu",
        }.get(state, ""))
        self.retry.setVisible(state in ("offline", "error"))
        return state == "ready"
