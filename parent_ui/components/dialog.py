from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QDialog, QFrame, QGraphicsDropShadowEffect, QHBoxLayout, QVBoxLayout, QWidget

from parent_ui.components.widgets import button, label


class ParentioDialog(QDialog):
    def __init__(self, parent, title, kind="info"):
        super().__init__(parent, Qt.Dialog | Qt.FramelessWindowHint)
        self.setObjectName("parentDialog")
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setWindowModality(Qt.WindowModal)
        self.setWindowTitle(title)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 14, 14, 14)
        surface = QFrame(objectName="dialogSurface")
        outer.addWidget(surface)
        shadow = QGraphicsDropShadowEffect(surface)
        shadow.setBlurRadius(20)
        shadow.setOffset(0, 3)
        shadow.setColor(QColor(30, 41, 59, 45))
        surface.setGraphicsEffect(shadow)
        self.body = QVBoxLayout(surface)
        self.body.setContentsMargins(24, 24, 24, 24)
        self.body.setSpacing(12)
        heading = QHBoxLayout()
        self.body.addLayout(heading)
        self.symbol = label("", "mark")
        heading.addWidget(self.symbol)
        self.set_kind(kind)
        heading.addWidget(label(title, "section"), 1)
        close = button("×")
        close.setAccessibleName("Đóng")
        close.setAutoDefault(False)
        close.clicked.connect(self.reject)
        heading.addWidget(close)
        self.overlay = None

    def set_kind(self, kind):
        glyph, style = {"info": ("ⓘ", "mark"), "warning": ("!", "pending"),
                        "error": ("!", "error"), "success": ("✓", "ok")}[kind]
        self.symbol.setObjectName(style)
        self.symbol.setText(glyph)
        self.symbol.style().polish(self.symbol)

    def showEvent(self, event):
        owner = self.parentWidget().window()
        self.setMinimumWidth(min(420, owner.width(), self.screen().availableGeometry().width()))
        self.adjustSize()
        rect = self.frameGeometry()
        rect.moveCenter(owner.frameGeometry().center())
        bounds = owner.screen().availableGeometry()
        self.move(max(bounds.left(), min(rect.x(), bounds.right()-self.width()+1)),
                  max(bounds.top(), min(rect.y(), bounds.bottom()-self.height()+1)))
        self.overlay = QWidget(owner)
        self.overlay.setStyleSheet("background: rgba(30,41,59,48);")
        self.overlay.setGeometry(owner.rect())
        self.overlay.show()
        self.overlay.raise_()
        super().showEvent(event)

    def hideEvent(self, event):
        if self.overlay:
            self.overlay.hide()
            self.overlay.deleteLater()
            self.overlay = None
        super().hideEvent(event)


class ConfirmDialog(ParentioDialog):
    def __init__(self, parent, description, title="Xác nhận thay đổi", ok_label="Xác nhận"):
        super().__init__(parent, title, "warning")
        self.body.addWidget(label(description))
        actions = QHBoxLayout()
        self.body.addLayout(actions)
        back = button("Quay lại", "outline")
        back.clicked.connect(self.reject)
        actions.addWidget(back)
        confirm = button(ok_label, "primary")
        confirm.clicked.connect(self.accept)
        actions.addWidget(confirm)
        back.setDefault(True)
        back.setFocus()

    @classmethod
    def ask(cls, parent, title: str, body: str, ok_label: str = "Xác nhận") -> bool:
        dlg = cls(parent, body, title=title, ok_label=ok_label)
        try:
            return dlg.exec() == QDialog.Accepted
        finally:
            dlg.deleteLater()
