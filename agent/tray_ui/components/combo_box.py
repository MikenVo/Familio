"""Non-editable filters with a platform-independent Qt popup."""
from PySide6.QtCore import QByteArray, QEvent, QPoint, QRect, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QGuiApplication, QPainter
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QComboBox, QFrame, QGraphicsDropShadowEffect, QListView, QStyle, QStyledItemDelegate,
)

from ..resources import ASSETS, stylesheet
from .dashboard import Picture

ROW = 40
PADDING = 12
CHECK_SPACE = 24
INSET = 5  # 1 px border + 4 px padding
SHADOW = 5
GAP = 5
TEXT_FLAGS = Qt.AlignLeft | Qt.AlignVCenter | Qt.TextWordWrap | Qt.TextWrapAnywhere


class _OptionDelegate(QStyledItemDelegate):
    def __init__(self, combo, view):
        super().__init__(view)
        self.combo = combo
        self.view = view
        data = (ASSETS / "lucide/check.svg").read_bytes().replace(b"currentColor", b"#6366F1")
        self.check = QSvgRenderer(QByteArray(data), self)
        self.width = 0

    def sizeHint(self, option, index):
        # Only wrap if the full label is wider than the available screen.
        text_width = max(1, self.width - 2 * PADDING - CHECK_SPACE)
        bounds = self.view.fontMetrics().boundingRect(QRect(0, 0, text_width, 0),
                                                      TEXT_FLAGS, index.data())
        return QSize(self.width, max(ROW, bounds.height() + 12))

    def paint(self, painter, option, index):
        selected = index.row() == self.combo.currentIndex()
        hovered = option.state & QStyle.State_MouseOver
        focused = option.state & QStyle.State_HasFocus
        rect = option.rect
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)
        if selected or hovered or focused:
            painter.setBrush(QColor("#EEF2FF" if selected else "#F8FAFC"))
            painter.drawRoundedRect(rect, 8, 8)
        painter.setFont(self.view.font())
        painter.setPen(QColor("#6366F1" if selected else "#1E293B"))
        painter.drawText(rect.adjusted(PADDING, 0, -PADDING - CHECK_SPACE, 0),
                         TEXT_FLAGS, index.data())
        if selected:
            self.check.render(painter, QRectF(rect.right() + 1 - PADDING - 16,
                                              rect.y() + (rect.height() - 16) / 2, 16, 16))
        painter.restore()


class _Popup(QFrame):
    def __init__(self, combo):
        super().__init__(combo, Qt.Popup | Qt.FramelessWindowHint | Qt.NoDropShadowWindowHint)
        self.combo = combo
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.panel = QFrame(self)
        self.panel.setObjectName("comboPanel")
        shadow = QGraphicsDropShadowEffect(self.panel)
        shadow.setBlurRadius(6)
        shadow.setOffset(0, 1)
        shadow.setColor(QColor(30, 41, 59, 28))
        self.panel.setGraphicsEffect(shadow)
        self.list = QListView(self.panel)
        self.list.setObjectName("comboOptions")
        self.list.setMouseTracking(True)
        self.list.setCursor(Qt.PointingHandCursor)
        self.list.setEditTriggers(QListView.NoEditTriggers)
        self.list.setVerticalScrollMode(QListView.ScrollPerPixel)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list.setTextElideMode(Qt.ElideNone)
        self.delegate = _OptionDelegate(combo, self.list)
        self.list.setItemDelegate(self.delegate)
        self.list.clicked.connect(self.choose)
        self.list.installEventFilter(self)
        self.setFocusProxy(self.list)

    def watch_anchor(self, enabled):
        # A centered or scrolled dashboard can move without resizing the window.
        widget = self.combo
        while widget:
            if enabled:
                widget.installEventFilter(self)
            else:
                widget.removeEventFilter(self)
            if widget.isWindow():
                break
            widget = widget.parentWidget()

    def position(self):
        combo = self.combo
        anchor = QRect(combo.mapToGlobal(QPoint()), combo.size())
        screen = (QGuiApplication.screenAt(anchor.center()) or combo.screen()).availableGeometry()
        if not combo.count():
            combo.hidePopup()
            return
        below = screen.bottom() - anchor.bottom() - GAP - SHADOW
        above = anchor.top() - screen.top() - GAP - SHADOW
        metrics = self.list.fontMetrics()
        longest = max(metrics.horizontalAdvance(combo.itemText(i)) for i in range(combo.count()))
        desired = longest + 2 * PADDING + CHECK_SPACE + 2 * INSET + 2
        limit = screen.width() - 2 * SHADOW
        width = min(limit, max(combo.width(), desired))
        self.delegate.width = width - 2 * INSET
        height = sum(self.list.sizeHintForRow(i) for i in range(combo.count())) + 2 * INSET
        down = height <= below or below >= above
        space = below if down else above
        scroll = height > space
        self.list.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOn if scroll else Qt.ScrollBarAlwaysOff)
        scrollbar = self.list.verticalScrollBar().sizeHint().width() if scroll else 0
        width = min(limit, max(width, desired + scrollbar))
        height = min(height, space)
        x = max(screen.left() + SHADOW, min(anchor.left(), screen.right() + 1 - SHADOW - width))
        y = anchor.bottom() + 1 + GAP if down else anchor.top() - GAP - height
        self.setGeometry(x - SHADOW, y - SHADOW, width + 2 * SHADOW, height + 2 * SHADOW)
        self.panel.setGeometry(SHADOW, SHADOW, width, height)
        self.list.setGeometry(self.panel.rect().adjusted(INSET, INSET, -INSET, -INSET))
        self.delegate.width = self.list.width() - scrollbar
        self.list.doItemsLayout()

    def choose(self, index):
        if not index.isValid() or not index.flags() & Qt.ItemIsEnabled:
            return
        self.combo.hidePopup()
        self.combo.setCurrentIndex(index.row())
        self.combo.activated.emit(index.row())
        self.combo.textActivated.emit(self.combo.currentText())

    def eventFilter(self, obj, event):
        if obj is self.list and event.type() == QEvent.KeyPress:
            if event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
                self.choose(self.list.currentIndex())
                return True
            if event.key() == Qt.Key_Escape:
                self.combo.hidePopup()
                return True
        if obj is not self.list and event.type() in (QEvent.Resize, QEvent.Move):
            self.position()
        return super().eventFilter(obj, event)

    def mousePressEvent(self, event):
        if not self.panel.geometry().contains(event.position().toPoint()):
            if self.combo.rect().contains(self.combo.mapFromGlobal(event.globalPosition().toPoint())):
                self.setAttribute(Qt.WA_NoMouseReplay)
            self.combo.hidePopup()

    def hideEvent(self, event):
        self.watch_anchor(False)
        super().hideEvent(event)


class FamilioComboBox(QComboBox):
    """Keep QComboBox data and signals, bypass the platform menu delegate."""

    def __init__(self, parent=None, *, leading_icon=None):
        super().__init__(parent)
        self.setProperty("hasIcon", bool(leading_icon))
        if leading_icon:
            Picture(self, leading_icon, 12, 12, 16)
        self.setStyleSheet(stylesheet("combo_box.qss"))
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.arrow = Picture(self, "chevron-down", 0, 0, 14)
        self.popup = _Popup(self)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.arrow.move(self.width() - 26, (self.height() - 14) // 2)

    def showPopup(self):
        if not self.count() or self.popup.isVisible():
            return
        view = self.popup.list
        if view.model() is not self.model():
            view.setModel(self.model())
        view.ensurePolished()
        view.setModelColumn(self.modelColumn())
        self.popup.position()
        self.popup.watch_anchor(True)
        self.popup.show()
        view.setFocus(Qt.PopupFocusReason)
        view.setCurrentIndex(self.model().index(self.currentIndex(), self.modelColumn()))
        view.scrollTo(view.currentIndex())

    def hidePopup(self):
        self.popup.hide()
        super().hidePopup()

    def hideEvent(self, event):
        self.hidePopup()
        super().hideEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.showPopup()
        else:
            super().mousePressEvent(event)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key_Space, Qt.Key_Return, Qt.Key_Enter, Qt.Key_F4) or (
                event.key() == Qt.Key_Down and event.modifiers() & Qt.AltModifier):
            self.showPopup()
        else:
            super().keyPressEvent(event)
