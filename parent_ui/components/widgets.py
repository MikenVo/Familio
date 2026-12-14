from PySide6.QtCore import QEvent, QPoint, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QPainterPath, QRegion
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QLineEdit, QMenu, QPushButton, QVBoxLayout, QWidget,
)

from parent_ui.resources import icon


def label(text, style="muted"):
    widget = QLabel(text, objectName=style)
    widget.setTextFormat(Qt.PlainText)
    widget.setWordWrap(True)
    return widget


def button(text, style="link"):
    widget = QPushButton(text, objectName=style)
    widget.setCursor(Qt.PointingHandCursor)
    return widget


def brand():
    widget = QWidget()
    row = QHBoxLayout(widget)
    row.setContentsMargins(0, 0, 0, 0)
    logo = QLabel()
    logo.setPixmap(icon("parentio").pixmap(32, 32))
    row.addWidget(logo)
    row.addWidget(label("Parentio", "brand"), 1)
    return widget


class Card(QFrame):
    def __init__(self, title, detail):
        super().__init__(objectName="card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.addWidget(label(title, "field"))
        layout.addWidget(label(detail))


class Input(QFrame):
    def __init__(self, hint, secret=False):
        super().__init__(objectName="input")
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 4, 0)
        self.edit = QLineEdit(placeholderText=hint)
        self.edit.installEventFilter(self)
        row.addWidget(self.edit, 1)
        if secret:
            self.toggle = button("Hiện")
            self.toggle.setCheckable(True)
            self.toggle.toggled.connect(self.reveal)
            self.reveal(False)
            row.addWidget(self.toggle)

    def reveal(self, visible):
        self.edit.setEchoMode(QLineEdit.Normal if visible else QLineEdit.Password)
        self.toggle.setText("Ẩn" if visible else "Hiện")

    def eventFilter(self, obj, event):
        if event.type() in (QEvent.FocusIn, QEvent.FocusOut):
            self.setProperty("focused", event.type() == QEvent.FocusIn)
            self.style().polish(self)
        return super().eventFilter(obj, event)


class RoundedMenu(QMenu):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowFlag(Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setAutoFillBackground(False)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        path = QPainterPath()
        path.addRoundedRect(QRectF(self.rect()), 10, 10)
        self.setMask(QRegion(path.toFillPolygon().toPolygon()))


class ParentioComboBox(QPushButton):
    selected = Signal(int)

    def __init__(self, options, text_width=None):
        super().__init__(objectName="dropdown")
        self.text_width = text_width
        self.options = options
        self.setFixedHeight(42)
        self.arrow = QLabel(self)
        self.arrow.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.arrow.setPixmap(icon("chevron").pixmap(16, 16))
        self.arrow.resize(16, 16)
        self.popup = RoundedMenu(self)
        for index, text in enumerate(options):
            action = self.popup.addAction(text)
            action.setCheckable(True)
            action.setData(text)
            action.setToolTip(text)
            action.triggered.connect(
                lambda checked=False, i=index: self.choose(i))
        self.choose(0)
        self.clicked.connect(self.open_menu)

    def display(self, text):
        if self.text_width:
            return self.fontMetrics().elidedText(text, Qt.ElideMiddle, self.text_width)
        return text

    def choose(self, index):
        self.current_index = index
        for i, action in enumerate(self.popup.actions()):
            action.setChecked(i == index)
        self.setToolTip(self.options[index])
        self.setText(self.display(self.options[index]))
        self.selected.emit(index)

    def open_menu(self):
        screen = self.screen().availableGeometry()
        self.popup.setMinimumWidth(min(screen.width(), self.width()))
        self.popup.setMaximumSize(screen.size())
        hint = self.popup.sizeHint()
        top = self.mapToGlobal(QPoint(0, 0))
        below = top.y() + self.height() + 5
        above = top.y() - hint.height() - 5
        y = below if below + hint.height() <= screen.bottom()+1 else max(screen.top(), above)
        x = max(screen.left(), min(top.x(), screen.right()+1-hint.width()))
        self.popup.popup(QPoint(x, y))
        self.popup.setActiveAction(self.popup.actions()[self.current_index])

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.arrow.move(self.width()-28, (self.height()-16)//2)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key_Down, Qt.Key_Up, Qt.Key_Return, Qt.Key_Enter):
            self.open_menu()
            return
        super().keyPressEvent(event)


Dropdown = ParentioComboBox


class PendingBadge(QLabel):
    def __init__(self, menu_button):
        super().__init__(menu_button, objectName="pendingBadge")
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.setAlignment(Qt.AlignCenter)
        self.ensurePolished()
        row = QHBoxLayout(menu_button)
        row.setContentsMargins(0, 0, 8, 0)
        row.addWidget(self, 0, Qt.AlignRight | Qt.AlignVCenter)
        # Reserve room once, even when the counter is hidden.
        menu_button.ensurePolished()
        menu_button.setMinimumWidth(menu_button.sizeHint().width() +
                                    self.fontMetrics().horizontalAdvance("99+") + 16)
        self.hide()

    def set_count(self, count):
        self.parentWidget().setAccessibleDescription(f"{count} yêu cầu đang chờ duyệt")
        text = str(count) if count <= 99 else "99+"
        self.setText(text)
        width = 24 if count < 10 else max(28, self.fontMetrics().horizontalAdvance(text) + 12)
        self.setFixedSize(width, 24)
        self.setVisible(count > 0)


class Sidebar(QWidget):
    selected = Signal(int)

    def __init__(self, entries, session):
        super().__init__(objectName="white")
        self.setMinimumWidth(226)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 24, 16, 20)
        layout.addWidget(brand())
        layout.addSpacing(20)
        layout.addWidget(label("QUẢN LÝ GIA ĐÌNH", "muted"))
        self.buttons = []
        for i, (text, asset) in enumerate(entries):
            item = button("  " + text, "nav")
            item.setIcon(icon(asset))
            item.setIconSize(QSize(17, 17))
            item.setCheckable(True)
            item.setAutoExclusive(True)
            item.clicked.connect(lambda checked=False, index=i: self.selected.emit(index))
            layout.addWidget(item)
            self.buttons.append(item)
        layout.addWidget(label(session.full_name, "field"))
        mail = label(session.email)
        mail.setMaximumWidth(200)
        mail.setToolTip(session.email)
        layout.addWidget(mail)
        layout.addStretch()
