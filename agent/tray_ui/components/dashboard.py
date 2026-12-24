import logging

from PySide6.QtCore import QByteArray, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QFontDatabase, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication, QFrame, QGraphicsDropShadowEffect, QLabel, QSizePolicy, QWidget

from ..resources import ASSETS, is_dark_theme


def load_fonts():
    app = QApplication.instance()
    if app.property("familioFontsLoaded"):
        return
    for weight in ("Regular", "Medium", "SemiBold", "Bold"):
        path = ASSETS / "fonts" / f"BeVietnamPro-{weight}.ttf"
        if QFontDatabase.addApplicationFont(str(path)) < 0:
            logging.warning("Không thể nạp %s, Qt sẽ dùng font dự phòng", path.name)
    app.setProperty("familioFontsLoaded", True)


def icon(name):
    return QIcon(str(ASSETS / "figma" / f"{name}.svg"))


BRAND = (("house", (2.7, 2.57, 26.6, 26.73)), ("heart", (10.5, 13.74, 11, 9.35)))


def brand_icon():
    result = QIcon()
    for size in (16, 20, 24, 32, 40, 48, 64, 128):
        pix = QPixmap(size, size)
        pix.fill(Qt.transparent)
        with QPainter(pix) as painter:
            painter.scale(size / 32, size / 32)
            for name, rect in BRAND:
                svg = QSvgRenderer(str(ASSETS / "figma" / f"{name}.svg"))
                svg.render(painter, QRectF(*rect))
        result.addPixmap(pix)
    return result


def label(parent, text, role, x, y, width, height, center=False):
    item = QLabel(parent)
    item.setTextFormat(Qt.PlainText)
    item.setText(text)
    item.setObjectName(role)
    item.setGeometry(x, y, width, height)
    if center:
        item.setAlignment(Qt.AlignCenter)
    return item


class Picture(QWidget):
    """Paint in logical coordinates. Qt applies the screen DPR exactly once."""

    clicked = Signal()

    def __init__(self, parent, name, x=0, y=0, size=24, *, selected=False):
        super().__init__(parent)
        self.setObjectName(name)
        if x or y:
            self.setGeometry(x, y, size, size)
        else:
            self.setFixedSize(size, size)
        self._clickable = False
        self.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.layers = []
        self.avatar = None
        self.custom_avatar: QPixmap | None = None
        self.neutral = False
        if name == "avatar":
            self.avatar = QPixmap(str(ASSETS / "figma/avatar.png"))
            return
        for asset, bounds in (BRAND if name == "brandIcon" else ((name, None),)):
            path = ASSETS / "figma" / f"{asset}.svg"
            if selected:
                # Preserve the original icon geometry for items without a separate active SVG.
                data = path.read_bytes().replace(b"#64748B", b"#6366F1")
                svg = QSvgRenderer(QByteArray(data), self)
            elif path.is_file():
                svg = QSvgRenderer(str(path), self)
            else:
                data = (ASSETS / "lucide" / f"{asset}.svg").read_bytes()
                color = {"check": "#15803d", "globe": "#6366f1"}.get(asset, "#64748b")
                svg = QSvgRenderer(QByteArray(data.replace(b"currentColor", color.encode())), self)
            box = svg.viewBoxF()
            if not svg.isValid() or box.isEmpty():
                raise ValueError(f"SVG không hợp lệ: {asset}")
            if bounds:
                target = QRectF(*bounds)
            else:
                # Figma exports tight, often fractional stroke bounds.
                scale = min(1.0, size / box.width(), size / box.height())
                target = QRectF(0, 0, box.width() * scale, box.height() * scale)
                target.moveCenter(QRectF(self.rect()).center())
            self.layers.append((svg, target))

    def set_clickable(self, enabled: bool) -> None:
        flag = bool(enabled)
        self._clickable = flag
        self.setAttribute(Qt.WA_TransparentForMouseEvents, not flag)
        self.setCursor(Qt.PointingHandCursor if flag else Qt.ArrowCursor)
        self.setToolTip("Bấm để đổi ảnh đại diện" if flag else "")

    def set_custom_avatar(self, pixmap: QPixmap | None) -> None:
        self.custom_avatar = pixmap if (pixmap is not None and not pixmap.isNull()) else None
        self.update()

    def set_neutral(self, neutral: bool) -> None:
        flag = bool(neutral)
        if self.neutral != flag:
            self.neutral = flag
            self.update()

    def mousePressEvent(self, event):
        if self._clickable and event.button() == Qt.LeftButton:
            self.clicked.emit()
            event.accept()
            return
        super().mousePressEvent(event)

    def paintEvent(self, event):
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.Antialiasing)
            if self.avatar is not None:
                dark = is_dark_theme()
                if self.neutral:
                    outer = QRectF(1, 1, self.width() - 2, self.height() - 2)
                    painter.setPen(QPen(QColor("#475569" if dark else "#CBD5E1"), 1.5))
                    painter.setBrush(QColor("#1E293B" if dark else "#F1F5F9"))
                    painter.drawEllipse(outer)
                    cx = self.width() / 2.0
                    painter.setPen(Qt.NoPen)
                    painter.setBrush(QColor("#64748B" if dark else "#94A3B8"))
                    painter.drawEllipse(QRectF(cx - 6, self.height() * 0.25, 12, 12))
                    painter.drawRoundedRect(QRectF(cx - 10, self.height() * 0.58, 20, 10), 5, 5)
                else:
                    src_pix = self.custom_avatar if self.custom_avatar is not None else self.avatar
                    painter.setRenderHint(QPainter.SmoothPixmapTransform)
                    clip = QPainterPath()
                    clip.addEllipse(QRectF(0.5, 0.5, self.width() - 1, self.height() - 1))
                    painter.setClipPath(clip)
                    painter.drawPixmap(self.rect(), src_pix)
            for svg, target in self.layers:
                svg.render(painter, target)


class Card(QFrame):
    pressed = Signal()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.pressed.emit()
        super().mousePressEvent(event)

    def __init__(self, title="", width=0, height=0, *, fixed=False):
        super().__init__()
        self.setObjectName("card")
        if fixed and width > 0 and height > 0:
            self.setFixedSize(width, height)
        else:
            if width > 0:
                self.setMinimumWidth(min(width, 240))
            if height > 0:
                self.setMinimumHeight(min(height, 140))
            self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        shadow = QGraphicsDropShadowEffect(self)
        shadow.setOffset(0, 4)
        shadow.setBlurRadius(16)
        shadow.setColor(QColor(31, 41, 59, 10))
        self.setGraphicsEffect(shadow)
        self.title_label = None
        if title:
            if fixed and width > 0:
                self.title_label = label(self, title, "heading", 20 if width < 400 else 24, 18, max(120, width - 44), 24)
            else:
                self.title_label = QLabel(title, self)
                self.title_label.setTextFormat(Qt.PlainText)
                self.title_label.setObjectName("heading")


class Countdown(QWidget):
    def __init__(self, parent, client):
        super().__init__(parent)
        self.client = client
        self.setFixedSize(148, 148)
        self.value = label(self, "", "clock", 0, 42, 148, 46, True)
        self.unit_label = label(self, "giờ : phút", "unit", 0, 88, 148, 21, True)
        client.changed.connect(self.refresh)
        if hasattr(client, "state_changed"):
            client.state_changed.connect(self.refresh)
        self.refresh()

    def _is_unconfigured(self) -> bool:
        if not getattr(self.client, "is_live", False):
            return False
        if not getattr(self.client, "paired", True):
            return True
        return self.client.quota <= 0 and not getattr(self.client, "has_policy", False)

    def refresh(self):
        if self._is_unconfigured():
            self.value.setText("--:--")
            self.unit_label.setText("chưa thiết lập")
        else:
            value = self.client.remaining_minutes
            self.value.setText(f"{value // 60}:{value % 60:02d}")
            self.unit_label.setText("giờ : phút")
        self.update()

    def paintEvent(self, event):
        dark = is_dark_theme()
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.Antialiasing)
            rect = QRectF(5, 5, 138, 138)
            painter.setPen(QPen(QColor("#334155" if dark else "#E7EAFE"), 10))
            painter.setBrush(QColor("#0F172A" if dark else "#F8F9FF"))
            painter.drawEllipse(rect)
            if not self._is_unconfigured() and self.client.remaining and self.client.quota > 0:
                painter.setPen(QPen(QColor("#818CF8" if dark else "#6366F1"), 10, Qt.SolidLine, Qt.RoundCap))
                painter.drawArc(rect, 90 * 16, -round(5760 * self.client.remaining / self.client.quota))
