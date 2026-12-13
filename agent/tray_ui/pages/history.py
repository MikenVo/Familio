from datetime import timedelta
from unicodedata import combining, normalize

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import QComboBox, QLineEdit

from ..components.dashboard import Picture, label
from .records import RecordPage, button, card


def searchable(value):
    return "".join(c for c in normalize("NFD", value.casefold().replace("đ", "d")) if not combining(c))


class HistoryPage(RecordPage):
    def __init__(self, client):
        super().__init__(client, "Nhật ký thay đổi", "Xem lại các thay đổi do phụ huynh thực hiện.",
                         "Chưa có thay đổi")
        badge = button(self.content, "Chỉ xem", (636, 34, 60, 25), self.denied.emit)
        badge.setObjectName("readOnly")
        self.search = QLineEdit(self.content)
        self.search.setGeometry(32, 112, 410, 40)
        self.search.setPlaceholderText("Tìm theo nội dung hoặc người thực hiện")
        self.search.setClearButtonEnabled(True)
        self.search.setTextMargins(26, 0, 0, 0)
        Picture(self.search, "search", 12, 12, 16)
        self.kind = QComboBox(self.content)
        self.kind.setGeometry(454, 112, 112, 40)
        self.kind.setAccessibleName("Lọc theo loại hành động")
        self.kind.setObjectName("kind")
        self.kind.addItem("Bộ lọc")
        self.filter_icon = Picture(self.kind, "list-filter", 12, 12, 16)
        for kind in dict.fromkeys(c.kind for c in client.changes):
            self.kind.addItem(kind, kind)
        self.day = QComboBox(self.content)
        self.day.setAccessibleName("Lọc theo ngày")
        self.day.setGeometry(578, 112, 126, 40)
        for combo in (self.kind, self.day):
            Picture(combo, "chevron-down", combo.width() - 22, 13, 14)
        self.day.addItem("7 ngày qua", "week")
        self.day.addItem("Tất cả ngày")
        for day in sorted({c.when.date() for c in client.changes}, reverse=True):
            self.day.addItem(day.strftime("%d/%m/%Y"), day.isoformat())

        panel = card(self.content, "", 32, 168, 672, 432)
        for x, title in ((24, "NỘI DUNG"), (308, "NGƯỜI THỰC HIỆN"), (500, "THỜI GIAN")):
            label(panel, title, "smallBold", x, 12, 164, 22)
        label(panel, "", "divider", 24, 48, 624, 1)
        self.no_match = label(panel, "Không tìm thấy thay đổi phù hợp.", "subtitle", 24, 170, 624, 42, True)
        self.rows = []
        for change in client.changes:
            row = button(panel, "", (24, 0, 624, 52), lambda checked, c=change: self.toggle(c))
            row.setAccessibleName("Xem chi tiết " + change.action)
            label(row, change.action, "recordTitle", 0, 10, 270, 24)
            label(row, change.actor, "detail", 284, 10, 180, 24)
            label(row, change.when.strftime("%d/%m · %H:%M"), "detail", 476, 10, 122, 24)
            arrow = (Picture(row, "chevron-down", 604, 16, 14),
                     Picture(row, "chevron-up", 604, 16, 14))
            label(row, "", "divider", 0, 51, 624, 1)
            self.rows.append((change, row, arrow))
        self.details = button(panel, "", (24, 96, 624, 128), self.denied.emit)
        self.details.setObjectName("recordDetail")
        self.details.setAccessibleName("Chi tiết thay đổi, chỉ xem")
        self.details.setCursor(Qt.ArrowCursor)
        self.fields = []
        for title, x, y, width in (("Địa chỉ IP", 16, 10, 190), ("Giá trị trước", 216, 10, 200),
                                   ("Giá trị mới", 426, 10, 190), ("Người thực hiện", 16, 74, 270),
                                   ("Thời điểm", 300, 74, 295)):
            label(self.details, title, "summary", x, y, width, 19)
            self.fields.append(label(self.details, "", "recordValue", x, y + 17, width, 22))
        label(self.details, "", "divider", 16, 64, 592, 1)
        label(self.content, "Nhật ký chỉ để xem và không thể chỉnh sửa.", "summary", 32, 616, 600, 24)
        for key in (Qt.Key_Delete, Qt.Key_F2, Qt.Key_Backspace):
            shortcut = QShortcut(QKeySequence(key), self)
            shortcut.setContext(Qt.WidgetWithChildrenShortcut)
            shortcut.activated.connect(self.denied.emit)
        self.expanded = next(iter(client.changes), None)
        self.search.textChanged.connect(self.refresh)
        self.kind.currentIndexChanged.connect(self.refresh)
        self.day.currentIndexChanged.connect(self.refresh)
        client.minute_changed.connect(self.refresh)
        self.refresh()

    def toggle(self, change):
        self.expanded = None if self.expanded == change else change
        self.refresh()

    def matches(self, change):
        kind = self.kind.currentData()
        day = self.day.currentData()
        if kind and kind != change.kind:
            return False
        if day == "week":
            if not timedelta(0) <= self.client.now.date() - change.when.date() < timedelta(days=7):
                return False
        elif day and day != change.when.date().isoformat():
            return False
        text = " ".join((change.action, change.actor, change.ip, change.before, change.after, change.kind))
        return searchable(self.search.text().strip()) in searchable(text)

    def refresh(self):
        if not self.available(bool(self.client.changes)):
            return
        self.filter_icon.setVisible(self.kind.currentIndex() == 0)
        self.kind.setStyleSheet("padding-left: 36px;" if self.kind.currentIndex() == 0 else "")
        y = 49
        self.details.hide()
        for change, row, arrow in self.rows:
            visible = self.matches(change)
            row.setVisible(visible)
            if not visible:
                continue
            row.move(24, y)
            y += 53
            expanded = self.expanded == change
            arrow[0].setVisible(not expanded)
            arrow[1].setVisible(expanded)
            if expanded:
                self.details.move(24, y - 5)
                values = (change.ip, change.before, change.after, change.actor,
                          change.when.strftime("%d/%m/%Y · %H:%M"))
                for field, value in zip(self.fields, values):
                    field.setText(value)
                self.details.show()
                y += 128
        self.no_match.setVisible(y == 49)
