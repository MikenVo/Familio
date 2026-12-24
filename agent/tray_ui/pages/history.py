from datetime import timedelta
from unicodedata import combining, normalize

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLineEdit, QPushButton, QVBoxLayout, QWidget

from ..components.combo_box import FamilioComboBox
from ..components.dashboard import Card, Picture
from .records import RecordPage, make_label, make_scroll_body


def searchable(value):
    return "".join(c for c in normalize("NFD", value.casefold().replace("đ", "d")) if not combining(c))


class HistoryPage(RecordPage):
    def __init__(self, client):
        super().__init__(
            client,
            "Nhật ký thay đổi",
            "Xem lại các thay đổi do phụ huynh thực hiện.",
            "Chưa có thay đổi",
        )
        badge = QPushButton("Chỉ xem")
        badge.setObjectName("readOnly")
        badge.setFixedSize(66, 26)
        badge.setCursor(Qt.PointingHandCursor)
        badge.clicked.connect(self.denied.emit)
        self.header_row.addWidget(badge, 0, Qt.AlignTop)

        filters = QHBoxLayout()
        filters.setSpacing(10)
        self.search = QLineEdit()
        self.search.setFixedHeight(40)
        self.search.setPlaceholderText("Tìm theo nội dung hoặc người thực hiện")
        self.search.setClearButtonEnabled(True)
        self.search.setTextMargins(26, 0, 0, 0)
        Picture(self.search, "search", 12, 12, 16)
        filters.addWidget(self.search, 2)

        self.kind = FamilioComboBox(self.content, leading_icon="list-filter")
        self.kind.setFixedHeight(40)
        self.kind.setMinimumWidth(170)
        self.kind.setAccessibleName("Lọc theo loại hành động")
        self.kind.setObjectName("kind")
        self.kind.addItem("Tất cả thay đổi")
        filters.addWidget(self.kind, 1)

        self.day = FamilioComboBox(self.content)
        self.day.setFixedHeight(40)
        self.day.setMinimumWidth(136)
        self.day.setAccessibleName("Lọc theo ngày")
        self.day.addItem("7 ngày qua", "week")
        self.day.addItem("Tất cả ngày")
        filters.addWidget(self.day)
        self.content_layout.addLayout(filters)

        self.panel = Card("", 520, 360)
        p_lay = QVBoxLayout(self.panel)
        p_lay.setContentsMargins(20, 14, 20, 14)
        p_lay.setSpacing(8)

        hdr = QHBoxLayout()
        hdr.addWidget(make_label("NỘI DUNG", "smallBold"), 3)
        hdr.addWidget(make_label("NGƯỜI THỰC HIỆN", "smallBold"), 2)
        hdr.addWidget(make_label("THỜI GIAN", "smallBold"), 1)
        p_lay.addLayout(hdr)

        div = QFrame()
        div.setObjectName("divider")
        div.setFixedHeight(1)
        p_lay.addWidget(div)

        self.no_match = make_label("Không tìm thấy thay đổi phù hợp.", "subtitle", center=True)
        self.no_match.hide()
        p_lay.addWidget(self.no_match)

        area, _body, self.list_layout = make_scroll_body()
        p_lay.addWidget(area, 1)
        self.content_layout.addWidget(self.panel, 1)

        self.content_layout.addWidget(make_label("Nhật ký chỉ để xem và không thể chỉnh sửa.", "summary"))

        for key in (Qt.Key_Delete, Qt.Key_F2, Qt.Key_Backspace):
            shortcut = QShortcut(QKeySequence(key), self)
            shortcut.setContext(Qt.WidgetWithChildrenShortcut)
            shortcut.activated.connect(self.denied.emit)

        self.expanded = next(iter(client.changes), None)
        self._rendered_changes = None
        self.search.textChanged.connect(self.refresh)
        self.kind.currentIndexChanged.connect(self.refresh)
        self.day.currentIndexChanged.connect(self.refresh)
        client.minute_changed.connect(self.refresh)
        self._sync_filter_options()
        self.refresh()

    def _sync_filter_options(self):
        changes = tuple(self.client.changes)
        self._rendered_changes = changes
        labels = {
            "Hạn mức": "Hạn mức hằng ngày",
            "Lịch tuần": "Lịch tuần",
            "Xin giờ": "Xin thêm giờ",
            "Ngân sách": "Ngân sách thời gian",
        }
        cur_kind = self.kind.currentData()
        cur_day = self.day.currentData()
        self.kind.blockSignals(True)
        self.kind.clear()
        self.kind.addItem("Tất cả thay đổi")
        for kind in dict.fromkeys(c.kind for c in changes):
            self.kind.addItem(labels.get(kind, kind), kind)
        k_idx = self.kind.findData(cur_kind)
        self.kind.setCurrentIndex(k_idx if k_idx >= 0 else 0)
        self.kind.blockSignals(False)

        self.day.blockSignals(True)
        self.day.clear()
        self.day.addItem("7 ngày qua", "week")
        self.day.addItem("Tất cả ngày")
        for day in sorted({c.when.date() for c in changes}, reverse=True):
            self.day.addItem(day.strftime("%d/%m/%Y"), day.isoformat())
        d_idx = self.day.findData(cur_day)
        self.day.setCurrentIndex(d_idx if d_idx >= 0 else 0)
        self.day.blockSignals(False)

        if self.expanded not in changes:
            self.expanded = next(iter(changes), None)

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
        text = " ".join((change.action, change.actor, change.before, change.after, change.kind))
        return searchable(self.search.text().strip()) in searchable(text)

    def refresh(self):
        if tuple(self.client.changes) != self._rendered_changes:
            self._sync_filter_options()
        if not self.available(bool(self.client.changes)):
            return

        while self.list_layout.count():
            item = self.list_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.deleteLater()

        visible_changes = [c for c in self.client.changes if self.matches(c)]
        self.no_match.setVisible(not visible_changes)

        for change in visible_changes:
            row = QPushButton()
            row.setAccessibleName("Xem chi tiết " + change.action)
            row.setCursor(Qt.PointingHandCursor)
            row.setFixedHeight(48)
            row.clicked.connect(lambda _checked=False, c=change: self.toggle(c))
            r_lay = QHBoxLayout(row)
            r_lay.setContentsMargins(6, 4, 6, 4)
            r_lay.addWidget(make_label(change.action, "recordTitle"), 3)
            r_lay.addWidget(make_label(change.actor, "detail"), 2)
            r_lay.addWidget(make_label(change.when.strftime("%d/%m · %H:%M"), "detail"), 1)
            self.list_layout.addWidget(row)

            if self.expanded == change:
                det = QFrame()
                det.setObjectName("recordDetail")
                d_grid = QGridLayout(det)
                d_grid.setContentsMargins(14, 10, 14, 10)
                d_grid.setHorizontalSpacing(16)
                d_grid.setVerticalSpacing(8)
                fields_data = [
                    ("Loại thay đổi", change.kind, 0, 0),
                    ("Trước khi đổi", change.before, 0, 1),
                    ("Sau khi đổi", change.after, 0, 2),
                    ("Người thực hiện", change.actor, 1, 0),
                    ("Thời điểm", change.when.strftime("%d/%m/%Y · %H:%M"), 1, 1),
                ]
                for cap, val, r_i, c_i in fields_data:
                    cell = QVBoxLayout()
                    cell.setSpacing(2)
                    cell.addWidget(make_label(cap, "summary"))
                    v_lbl = make_label(val, "recordValue")
                    v_lbl.setWordWrap(True)
                    cell.addWidget(v_lbl)
                    d_grid.addLayout(cell, r_i, c_i)
                self.list_layout.addWidget(det)

            div = QFrame()
            div.setObjectName("divider")
            div.setFixedHeight(1)
            self.list_layout.addWidget(div)

        self.list_layout.addStretch(1)
