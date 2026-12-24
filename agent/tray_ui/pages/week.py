from datetime import timedelta

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QWidget

from ..components.dashboard import label
from ..mock_dashboard import DAYS
from .limits import ReadOnlyPage


class WeekGrid(QWidget):
    """Draw 336 read-only cells at the fractional spacing of frame 5:355."""

    def __init__(self, parent, client):
        super().__init__(parent)
        self.setGeometry(24, 71, 624, 314)
        self.client = client
        self.cells = tuple(tuple(any(start <= col < end for start, end in ranges)
                                 for col in range(48)) for ranges in client.sample.week)
        self.setAccessibleName("Lịch sử dụng bảy ngày, mỗi ô 30 phút")
        self.setAttribute(Qt.WA_TransparentForMouseEvents)

    def _resolve_cells(self):
        if getattr(self.client, "is_live", False) and not getattr(self.client, "paired", True):
            return tuple(tuple(False for _ in range(48)) for _ in range(7))
        live_sched = getattr(self.client, "weekly_schedule", None)
        if (
            isinstance(live_sched, list)
            and len(live_sched) == 7
            and all(isinstance(row, list) and len(row) == 48 for row in live_sched)
        ):
            return tuple(tuple(bool(cell) for cell in row) for row in live_sched)
        return self.cells

    def paintEvent(self, event):
        now = self.client.now
        minutes = now.hour * 60 + now.minute
        grid_cells = self._resolve_cells()
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.Antialiasing)
            font = self.font()
            font.setPixelSize(9)
            painter.setFont(font)
            painter.setPen(QColor("#64748b"))
            for hour in range(0, 25, 3):
                x = min(597, 64 + hour * 23)
                painter.drawText(QRectF(x - 23, 14, 46, 16), Qt.AlignCenter, f"{hour:02}:00")
            font.setPixelSize(10)
            for day, row in enumerate(grid_cells):
                y = 43 + day * 37
                today = day == now.weekday()
                if today:
                    painter.setPen(Qt.NoPen)
                    painter.setBrush(QColor("#f5f7ff"))
                    painter.drawRoundedRect(QRectF(0, y - 4, 624, 32), 8, 8)
                font.setWeight(font.Weight.DemiBold if today else font.Weight.Normal)
                painter.setFont(font)
                painter.setPen(QColor("#6366f1" if today else "#64748b"))
                painter.drawText(QRectF(0, y, 56, 23), Qt.AlignVCenter, DAYS[day])
                for col, allowed in enumerate(row):
                    current = today and col == minutes // 30
                    painter.setPen(QPen(QColor("#6366f1"), 1) if current else Qt.NoPen)
                    painter.setBrush(QColor("#86dfa8" if allowed else "#e6eaf0"))
                    painter.drawRoundedRect(QRectF(56 + col * 11.5, y, 10.5, 23), 2, 2)
            x = 56 + minutes * 552 / 1440
            painter.setPen(QPen(QColor("#6366f1"), 2))
            painter.drawLine(round(x), 35, round(x), 305)
            font.setPixelSize(9)
            painter.setFont(font)
            painter.drawText(QRectF(min(578, x - 23), 0, 46, 16), Qt.AlignCenter, now.strftime("%H:%M"))


class WeekPage(ReadOnlyPage):
    def __init__(self, client):
        super().__init__(client, "Lịch sử dụng trong tuần", "Mỗi ô tương ứng 30 phút. Lịch do phụ huynh thiết lập.")
        card = self.card(32, 112, 672, 474, "Tuần này")
        self.dates = label(card, "", "detail", 24, 40, 320, 20)
        for x, role, title in ((402, "allowed", "Được dùng"), (504, "restricted", "Chưa được dùng")):
            label(card, "", role, x, 26, 10, 10)
            label(card, title, "summary", x + 16, 19, 123, 20)
        for y in (70, 386):
            label(card, "", "divider", 24, y, 624, 1)
        self.grid = WeekGrid(card, client)
        label(card, "Khung giờ tiếp theo", "detail", 24, 402, 280, 20)
        self.following = label(card, "", "heading", 24, 423, 492, 23)
        label(card, "Lịch chỉ xem", "summary", 535, 427, 120, 20)
        client.minute_changed.connect(self.refresh)
        client.state_changed.connect(self.refresh)
        client.changed.connect(self.refresh)
        self.refresh()

    def refresh(self):
        now = self.client.now
        start = now - timedelta(days=now.weekday())
        end = start + timedelta(days=6)
        first = str(start.day) if start.month == end.month else f"{start.day}/{start.month}"
        self.dates.setText(f"{first} – {end.day} tháng {end.month}, {end.year}")
        self.following.setText(self.client.next_text())
        self.grid.update()
