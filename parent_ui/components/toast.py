"""Floating non-focus-stealing toast notification for Parentio real-time events."""

from __future__ import annotations

import sys

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QCursor
from PySide6.QtWidgets import QApplication, QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget


_ACCENT_BY_CATEGORY = {
    "security": ("#DC2626", "#FEF2F2", "CẢNH BÁO BẢO MẬT"),
    "request": ("#6366F1", "#EEF2FF", "YÊU CẦU TỪ TRẺ"),
    "activity": ("#0D9488", "#F0FDFA", "CẬP NHẬT THIẾT BỊ"),
}


class ParentToast(QWidget):
    """Non-focus-stealing bottom-right toast popup with click-to-open target tab."""

    activated = Signal(int)

    def __init__(self, parent=None):
        flags = (
            Qt.Tool
            | Qt.FramelessWindowHint
            | Qt.WindowStaysOnTopHint
            | Qt.WindowDoesNotAcceptFocus
        )
        super().__init__(None, flags)
        self.setAttribute(Qt.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setAttribute(Qt.WA_QuitOnClose, False)
        if sys.platform == "darwin":
            self.setAttribute(Qt.WA_MacAlwaysShowToolWindow)
        self.setFocusPolicy(Qt.NoFocus)
        self.setFixedWidth(368)
        self._target_index = 11

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(6, 6, 6, 6)
        self.card = QFrame(self)
        self.card.setObjectName("parentToastCard")
        outer.addWidget(self.card)

        body = QVBoxLayout(self.card)
        body.setContentsMargins(16, 12, 14, 12)
        body.setSpacing(6)

        header = QHBoxLayout()
        header.setSpacing(8)
        self.badge = QLabel("", self.card)
        self.badge.setTextFormat(Qt.PlainText)
        header.addWidget(self.badge)
        header.addStretch()
        close_btn = QPushButton("×", self.card)
        close_btn.setFocusPolicy(Qt.NoFocus)
        close_btn.setCursor(Qt.PointingHandCursor)
        close_btn.setFixedSize(24, 24)
        close_btn.setStyleSheet(
            "QPushButton { border: none; color: #64748B; font-size: 16px; font-weight: 700; padding: 0; }"
            "QPushButton:hover { color: #0F172A; background: #F1F5F9; border-radius: 6px; }"
        )
        close_btn.clicked.connect(self.hide)
        header.addWidget(close_btn)
        body.addLayout(header)

        self.title_lbl = QLabel("", self.card)
        self.title_lbl.setTextFormat(Qt.PlainText)
        self.title_lbl.setWordWrap(True)
        self.title_lbl.setStyleSheet("font-size: 14px; font-weight: 700; color: #0F172A;")
        body.addWidget(self.title_lbl)

        self.msg_lbl = QLabel("", self.card)
        self.msg_lbl.setTextFormat(Qt.PlainText)
        self.msg_lbl.setWordWrap(True)
        self.msg_lbl.setStyleSheet("font-size: 12px; color: #475569;")
        body.addWidget(self.msg_lbl)

        footer = QHBoxLayout()
        footer.addStretch()
        self.open_btn = QPushButton("Xem chi tiết →", self.card)
        self.open_btn.setFocusPolicy(Qt.NoFocus)
        self.open_btn.setCursor(Qt.PointingHandCursor)
        self.open_btn.setStyleSheet(
            "QPushButton { border: none; color: #4F46E5; font-size: 12px; font-weight: 600; padding: 4px 8px; }"
            "QPushButton:hover { background: #EEF2FF; border-radius: 6px; }"
        )
        self.open_btn.clicked.connect(self._open_target)
        footer.addWidget(self.open_btn)
        body.addLayout(footer)

    def _open_target(self):
        self.hide()
        self.activated.emit(self._target_index)

    def _anchor(self):
        screen = QApplication.screenAt(QCursor.pos()) or QApplication.primaryScreen()
        if screen is None:
            return
        self.setScreen(screen)
        area = screen.availableGeometry()
        self.adjustSize()
        x = max(area.left(), area.right() + 1 - self.width() - 18)
        y = max(area.top(), area.bottom() + 1 - self.height() - 18)
        self.move(x, y)

    def show_notification(
        self,
        title: str,
        message: str,
        *,
        category: str = "activity",
        target_index: int = 11,
        duration_ms: int = 6500,
    ) -> None:
        accent, bg, tag = _ACCENT_BY_CATEGORY.get(category, _ACCENT_BY_CATEGORY["activity"])
        self._target_index = target_index
        self.card.setStyleSheet(
            f"QFrame#parentToastCard {{ background: white; border: 1px solid #CBD5E1; "
            f"border-left: 5px solid {accent}; border-radius: 12px; }}"
        )
        self.badge.setText(tag)
        self.badge.setStyleSheet(
            f"background: {bg}; color: {accent}; border-radius: 6px; "
            "padding: 2px 8px; font-size: 10px; font-weight: 700;"
        )
        self.title_lbl.setText(title)
        self.msg_lbl.setText(message)
        self._anchor()
        self.show()
        self.raise_()
        self._timer.start(max(2000, int(duration_ms)))

    def hideEvent(self, event):
        self._timer.stop()
        super().hideEvent(event)
