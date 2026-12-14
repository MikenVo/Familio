from PySide6.QtCore import Qt, Signal, QRect
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QStyledItemDelegate, QStyle, QAbstractItemView, QHeaderView, QTableWidget, QTableWidgetItem

DAYS = ("Thứ Hai", "Thứ Ba", "Thứ Tư", "Thứ Năm", "Thứ Sáu", "Thứ Bảy", "Chủ nhật")


def hour(slot):
    return f"{slot//2:02}:{30*(slot%2):02}"


class HourHeader(QHeaderView):
    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self.viewport())
        painter.setPen(QColor("#475569"))
        step = 4 if self.sectionSize(0) >= 18 else 8
        for slot in range(0, 48, step):
            x = self.sectionViewportPosition(slot)
            painter.drawText(QRect(x, 0, self.sectionSize(slot)*step, self.height()),
                             Qt.AlignLeft | Qt.AlignVCenter, hour(slot))


class HeatCell(QStyledItemDelegate):
    def paint(self, painter, option, index):
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        rect = option.rect.adjusted(1, 2, -1, -2)
        painter.setPen(QColor("#6366F1") if option.state & QStyle.State_MouseOver else Qt.NoPen)
        painter.setBrush(index.data(Qt.BackgroundRole))
        painter.drawRoundedRect(rect, 3, 3)
        painter.restore()


class ScheduleGrid(QTableWidget):
    edited = Signal()

    def __init__(self, week):
        super().__init__(7, 48)
        self.week = week
        self.paint_value = None
        self.last_cell = None
        self.setObjectName("weekGrid")
        self.viewport().setObjectName("weekViewport")
        self.setShowGrid(False)
        self.setMouseTracking(True)
        self.setItemDelegate(HeatCell(self))
        self.setHorizontalHeader(HourHeader(Qt.Horizontal, self))
        self.setHorizontalHeaderLabels([""]*48)
        self.setVerticalHeaderLabels(DAYS)
        self.horizontalHeader().setMinimumSectionSize(12)
        self.horizontalHeader().setSectionResizeMode(QHeaderView.Fixed)
        self.horizontalHeader().setFixedHeight(28)
        self.verticalHeader().setDefaultSectionSize(30)
        self.verticalHeader().setSectionResizeMode(QHeaderView.Fixed)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setFixedHeight(7*30+28+16)
        self.setMinimumWidth(1)
        self.setEditTriggers(QTableWidget.NoEditTriggers)
        self.setSelectionMode(QTableWidget.NoSelection)
        self.verticalHeader().setSectionsClickable(True)
        self.redraw()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        width = self.viewport().width()
        base, extra = divmod(width, 48)
        for slot in range(48):
            self.setColumnWidth(slot, max(12, base + (slot < extra)))

    def redraw(self):
        for day, row in enumerate(self.week):
            for slot, allowed in enumerate(row):
                item = self.item(day, slot)
                if item is None:
                    item = QTableWidgetItem()
                    self.setItem(day, slot, item)
                item.setBackground(QColor("#86E3AF" if allowed else "#E8EDF4"))
                text = "Cho phép" if allowed else "Hạn chế"
                item.setToolTip(f"{DAYS[day]} · {hour(slot)}–{hour(slot+1)} · {text}")
                item.setData(Qt.AccessibleTextRole, item.toolTip())

    def paint_to(self, event, start=False):
        index = self.indexAt(event.position().toPoint())
        if not index.isValid():
            return
        day, slot = index.row(), index.column()
        if start:
            self.paint_value = 1 - self.week[day][slot]
            self.last_cell = (day, slot)
        prev_day, prev_slot = self.last_cell
        steps = max(abs(day-prev_day), abs(slot-prev_slot), 1)
        for step in range(steps+1):
            r = prev_day + round((day-prev_day)*step/steps)
            c = prev_slot + round((slot-prev_slot)*step/steps)
            self.week[r][c] = self.paint_value
        self.last_cell = day, slot
        self.redraw()
        self.edited.emit()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.paint_to(event, True)

    def mouseMoveEvent(self, event):
        if self.paint_value is not None:
            self.paint_to(event)

    def mouseReleaseEvent(self, event):
        if self.paint_value is not None:
            self.paint_to(event)
        self.paint_value = None
