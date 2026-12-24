from datetime import timedelta

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QSizePolicy, QVBoxLayout, QWidget

from ..mock_dashboard import DAYS
from ..resources import is_dark_theme
from .limits import ReadOnlyPage, _mk_lbl


class WeekGrid(QWidget):
    """Draw 336 read-only cells dynamically scaling to fill available width & height."""

    def __init__(self, parent, client):
        super().__init__(parent)
        self.setMinimumSize(520, 290)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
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
        dark = is_dark_theme()
        w = max(360, self.width())
        h = max(280, self.height())
        label_w = 56.0
        chart_w = max(240.0, w - label_w - 8.0)
        col_step = chart_w / 48.0
        cell_w = max(3.0, col_step - 1.2)
        top_offset = 42.0
        row_step = (h - top_offset - 10.0) / 7.0
        cell_h = max(16.0, min(28.0, row_step - 10.0))

        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.Antialiasing)
            font = self.font()
            font.setPixelSize(9)
            painter.setFont(font)
            painter.setPen(QColor("#94a3b8" if dark else "#64748b"))
            for hour in range(0, 25, 3):
                x = label_w + (hour / 24.0) * chart_w
                painter.drawText(QRectF(x - 22, 14, 44, 16), Qt.AlignCenter, f"{hour:02}:00")
            font.setPixelSize(10)
            for day, row in enumerate(grid_cells):
                y = top_offset + day * row_step
                today = day == now.weekday()
                if today:
                    painter.setPen(Qt.NoPen)
                    painter.setBrush(QColor("#1e1b4b" if dark else "#f5f7ff"))
                    painter.drawRoundedRect(QRectF(0, y - 4, w, cell_h + 8), 8, 8)
                font.setWeight(font.Weight.DemiBold if today else font.Weight.Normal)
                painter.setFont(font)
                painter.setPen(QColor("#818cf8" if (today and dark) else ("#6366f1" if today else ("#94a3b8" if dark else "#64748b"))))
                painter.drawText(QRectF(0, y, label_w - 4, cell_h), Qt.AlignVCenter, DAYS[day])
                for col, allowed in enumerate(row):
                    current = today and col == minutes // 30
                    painter.setPen(QPen(QColor("#818cf8" if dark else "#6366f1"), 1) if current else Qt.NoPen)
                    if allowed:
                        painter.setBrush(QColor("#22c55e" if dark else "#86dfa8"))
                    else:
                        painter.setBrush(QColor("#334155" if dark else "#e6eaf0"))
                    painter.drawRoundedRect(QRectF(label_w + col * col_step, y, cell_w, cell_h), 2, 2)
            x = label_w + (minutes / 1440.0) * chart_w
            painter.setPen(QPen(QColor("#818cf8" if dark else "#6366f1"), 2))
            painter.drawLine(round(x), 34, round(x), round(top_offset + 7 * row_step - 6))
            font.setPixelSize(9)
            painter.setFont(font)
            painter.drawText(QRectF(max(label_w, min(w - 46, x - 23)), 0, 46, 16), Qt.AlignCenter, now.strftime("%H:%M"))


class WeekPage(ReadOnlyPage):
    def __init__(self, client):
        super().__init__(client, "Lịch sử dụng trong tuần", "Mỗi ô tương ứng 30 phút. Lịch do phụ huynh thiết lập.")
        card_w = self.make_card(420)
        lay = QVBoxLayout(card_w)
        lay.setContentsMargins(24, 18, 24, 18)
        lay.setSpacing(12)

        top = QHBoxLayout()
        left_h = QVBoxLayout()
        left_h.setSpacing(2)
        left_h.addWidget(_mk_lbl("Tuần này", "heading"))
        self.dates = _mk_lbl("", "detail")
        left_h.addWidget(self.dates)
        top.addLayout(left_h, 1)
        for role, title_txt in (("allowed", "Được dùng"), ("restricted", "Chưa được dùng")):
            dot = _mk_lbl("", role)
            dot.setFixedSize(10, 10)
            top.addWidget(dot, 0, Qt.AlignVCenter)
            top.addWidget(_mk_lbl(title_txt, "summary"), 0, Qt.AlignVCenter)
            top.addSpacing(10)
        lay.addLayout(top)

        div1 = QFrame()
        div1.setObjectName("divider")
        div1.setFixedHeight(1)
        lay.addWidget(div1)

        self.grid = WeekGrid(card_w, client)
        lay.addWidget(self.grid, 1)

        div2 = QFrame()
        div2.setObjectName("divider")
        div2.setFixedHeight(1)
        lay.addWidget(div2)

        foot = QHBoxLayout()
        fcol = QVBoxLayout()
        fcol.setSpacing(2)
        fcol.addWidget(_mk_lbl("Khung giờ tiếp theo", "detail"))
        self.following = _mk_lbl("", "heading")
        fcol.addWidget(self.following)
        foot.addLayout(fcol, 1)
        foot.addWidget(_mk_lbl("Lịch chỉ xem", "summary"), 0, Qt.AlignVCenter)
        lay.addLayout(foot)

        self.body_layout.addWidget(card_w, 1)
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
