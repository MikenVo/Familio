"""Gentle, non-focus-stealing 20-20-20 eye-break toast notification for Child Tray UI."""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QApplication, QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from ..resources import current_theme

_LIGHT_QSS = """
QFrame#eyeCareCard {
    background-color: #FFFFFF;
    border: 1px solid #99F6E4;
    border-left: 5px solid #0D9488;
    border-radius: 14px;
}
QLabel#eyeBadge {
    color: #0F766E;
    background-color: #F0FDFA;
    border-radius: 6px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#eyeTitle {
    color: #1E293B;
    font-size: 14px;
    font-weight: 700;
}
QLabel#eyeBody {
    color: #475569;
    font-size: 12.5px;
}
QLabel#eyeCountdown {
    color: #0D9488;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#eyeDismiss {
    background-color: #0D9488;
    color: #FFFFFF;
    border: none;
    border-radius: 8px;
    padding: 6px 14px;
    font-size: 12.5px;
    font-weight: 600;
}
QPushButton#eyeDismiss:hover {
    background-color: #0F766E;
}
"""

_DARK_QSS = """
QFrame#eyeCareCard {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-left: 5px solid #14B8A6;
    border-radius: 14px;
}
QLabel#eyeBadge {
    color: #5EEAD4;
    background-color: #134E4A;
    border-radius: 6px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#eyeTitle {
    color: #F8FAFC;
    font-size: 14px;
    font-weight: 700;
}
QLabel#eyeBody {
    color: #CBD5E1;
    font-size: 12.5px;
}
QLabel#eyeCountdown {
    color: #2DD4BF;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#eyeDismiss {
    background-color: #0D9488;
    color: #FFFFFF;
    border: none;
    border-radius: 8px;
    padding: 6px 14px;
    font-size: 12.5px;
    font-weight: 600;
}
QPushButton#eyeDismiss:hover {
    background-color: #14B8A6;
}
"""


class EyeCareToast(QWidget):
    """
    Thông báo nổi nhẹ nhàng nhắc bé nghỉ mắt theo quy tắc 20-20-20:
    - Không khóa máy, không cướp focus (`WindowDoesNotAcceptFocus` + `WA_ShowWithoutActivating`).
    - Có đếm ngược 20 giây nhẹ nhàng và nút "Đã hiểu" để đóng ngay.
    - Tự động ẩn khi máy chuyển sang khóa / idle / tạm nghỉ.
    """

    def __init__(self, parent: QWidget | None = None, break_sec: int = 20) -> None:
        super().__init__(
            parent,
            Qt.Tool
            | Qt.FramelessWindowHint
            | Qt.WindowStaysOnTopHint
            | Qt.WindowDoesNotAcceptFocus,
        )
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WA_ShowWithoutActivating, True)
        self.setAttribute(Qt.WA_QuitOnClose, False)
        self.setFixedWidth(360)

        self._break_sec = max(5, int(break_sec))
        self._remaining = self._break_sec

        self._countdown_timer = QTimer(self)
        self._countdown_timer.setInterval(1000)
        self._countdown_timer.timeout.connect(self._tick_break)

        self._auto_close_timer = QTimer(self)
        self._auto_close_timer.setSingleShot(True)
        self._auto_close_timer.timeout.connect(self.dismiss)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(6, 6, 6, 6)

        card = QFrame(self)
        card.setObjectName("eyeCareCard")
        self._card = card
        self._applied_theme: str | None = None
        outer.addWidget(card)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)

        top = QHBoxLayout()
        self.badge = QLabel("NGHỈ MẮT 20-20-20")
        self.badge.setObjectName("eyeBadge")
        top.addWidget(self.badge)
        top.addStretch()
        layout.addLayout(top)

        self.title_lbl = QLabel("Cho mắt nghỉ ngơi một chút nhé! 👀")
        self.title_lbl.setObjectName("eyeTitle")
        self.title_lbl.setWordWrap(True)
        layout.addWidget(self.title_lbl)

        self.body_lbl = QLabel(
            "Em đã dùng máy liên tục 20 phút rồi. Hãy nhìn ra xa khoảng 6 mét (20 feet) trong 20 giây để bảo vệ mắt nhé."
        )
        self.body_lbl.setObjectName("eyeBody")
        self.body_lbl.setWordWrap(True)
        layout.addWidget(self.body_lbl)

        bottom = QHBoxLayout()
        self.countdown_lbl = QLabel(f"Nhìn xa còn {self._break_sec} giây…")
        self.countdown_lbl.setObjectName("eyeCountdown")
        bottom.addWidget(self.countdown_lbl, 1)

        self.dismiss_btn = QPushButton("Đã hiểu")
        self.dismiss_btn.setObjectName("eyeDismiss")
        self.dismiss_btn.setCursor(Qt.PointingHandCursor)
        self.dismiss_btn.setFocusPolicy(Qt.NoFocus)
        self.dismiss_btn.clicked.connect(self.dismiss)
        bottom.addWidget(self.dismiss_btn)
        layout.addLayout(bottom)
        self.apply_theme(current_theme())

    def apply_theme(self, mode: str | None = None) -> None:
        active = "dark" if str(mode or current_theme()).strip().lower() == "dark" else "light"
        if active == self._applied_theme and self.styleSheet():
            return
        self._applied_theme = active
        self.setStyleSheet(_DARK_QSS if active == "dark" else _LIGHT_QSS)

    def showEvent(self, event) -> None:
        self.apply_theme(current_theme())
        super().showEvent(event)

    def show_reminder(self, child_name: str = "", break_sec: int | None = None) -> None:
        """Hiển thị thông báo nghỉ mắt 20-20-20 ở góc dưới phải màn hình mà không cướp focus."""
        self.apply_theme(current_theme())
        self._remaining = max(5, int(break_sec if break_sec is not None else self._break_sec))
        clean_name = (child_name or "").strip()
        prefix = f"{clean_name} ơi, cho" if clean_name and clean_name.lower() != "em" else "Cho"
        self.title_lbl.setText(f"{prefix} mắt nghỉ ngơi một chút nhé! 👀")
        self.countdown_lbl.setText(f"Nhìn xa khoảng 6 mét · còn {self._remaining} giây")

        self.adjustSize()
        screen = QApplication.primaryScreen()
        if screen is not None:
            area = screen.availableGeometry()
            x = area.right() - self.width() - 18
            y = area.bottom() - self.height() - 18
            self.move(max(area.left(), x), max(area.top(), y))

        self.show()
        self.raise_()
        self._countdown_timer.start()
        self._auto_close_timer.start((self._remaining + 10) * 1000)

    def _tick_break(self) -> None:
        if self._remaining > 1:
            self._remaining -= 1
            self.countdown_lbl.setText(f"Nhìn xa khoảng 6 mét · còn {self._remaining} giây")
        else:
            self._remaining = 0
            self._countdown_timer.stop()
            self.countdown_lbl.setText("Tuyệt vời! Em đã hoàn thành 20 giây nghỉ mắt ✨")

    def dismiss(self) -> None:
        """Đóng nhẹ nhàng thông báo nghỉ mắt."""
        self._countdown_timer.stop()
        self._auto_close_timer.stop()
        self.hide()
