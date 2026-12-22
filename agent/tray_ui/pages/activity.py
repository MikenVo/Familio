from collections import Counter

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QWidget

from ..components.dashboard import Picture, label
from ..formatting import duration
from .records import RecordPage, card, scroll

COLORS = ("#6366f1", "#818cf8", "#22c55e", "#94a3b8")


class Distribution(QWidget):
    def __init__(self, parent):
        super().__init__(parent)
        self.setGeometry(237, 49, 426, 77)
        self.totals = {}

    def paintEvent(self, event):
        total = sum(self.totals.values())
        if not total:
            return
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.Antialiasing)
            font = self.font()
            font.setPixelSize(10)
            painter.setFont(font)
            x = 0
            for i, (name, seconds) in enumerate(self.totals.items()):
                painter.setPen(Qt.NoPen)
                painter.setBrush(QColor(COLORS[i % len(COLORS)]))
                width = (384 - 3 * (len(self.totals) - 1)) * seconds / total
                painter.drawRoundedRect(QRectF(x, 0, width, 12), 4, 4)
                x += width + 3
                left, top = i % 3 * 140, 30 + i // 3 * 20
                painter.drawEllipse(left, top, 8, 8)
                painter.setPen(QColor("#64748b"))
                painter.drawText(QRectF(left + 14, top - 6, 126, 20), Qt.AlignVCenter,
                                 f"{name} {duration(seconds)}")


class ActivityPage(RecordPage):
    def __init__(self, client):
        super().__init__(client, "Hôm nay em đã dùng gì?",
                         "Một cái nhìn nhỏ về thời gian sử dụng của em.", "Hôm nay chưa có hoạt động")
        summary = card(self.content, "", 32, 112, 672, 132)
        label(summary, "Tổng thời gian", "detail", 24, 15, 180, 22)
        self.total = label(summary, "", "total", 24, 37, 202, 34)
        self.count = label(summary, "", "summary", 24, 75, 180, 22)
        label(summary, "Phân bổ theo hoạt động", "detail", 237, 17, 300, 22)
        self.chart = Distribution(summary)
        self.lists = []
        for x, title in ((32, "Ứng dụng đã dùng"), (376, "Hoạt động trang web")):
            panel = card(self.content, title, x, 260, 328, 316)
            label(panel, "Hôm nay", "summary", 249, 18, 73, 24)
            label(panel, "", "divider", 20, 52, 288, 1)
            self.lists.append(scroll(panel, 20, 53, 300, 250))
        label(self.content, "Dữ liệu hiển thị theo giờ địa phương của thiết bị.", "summary", 32, 600, 630, 22)
        self.last = None
        client.changed.connect(self.refresh)
        self.refresh()

    def refresh(self):
        apps = self.client.applications()
        raw_domains = self.client.domains() if hasattr(self.client, "domains") else []
        has_records = bool(apps or raw_domains)
        if not self.available(has_records):
            return
        self.total.setText(duration(self.client.used))
        self.count.setText(
            f"{len(apps)} ứng dụng · {len(raw_domains)} trang web" if raw_domains else f"{len(apps)} ứng dụng"
        )
        totals = Counter()
        for app in apps:
            totals[app.category] += app.seconds
        self.chart.totals = totals
        self.chart.update()
        dom_snap = [(d.get("domain"), d.get("count"), d.get("blocked")) for d in raw_domains]
        snapshot = ([(a.name, a.site, a.category, a.icon, a.seconds // 60) for a in apps], dom_snap)
        if self.last == snapshot:
            return
        self.last = snapshot
        for index, body in enumerate(self.lists):
            for child in body.findChildren(QWidget, options=Qt.FindDirectChildrenOnly):
                child.hide()
                child.deleteLater()
            if index == 1 and raw_domains:
                body.setFixedHeight(max(1, len(raw_domains)) * 75)
                for i, dom in enumerate(raw_domains):
                    row = QWidget(body)
                    row.setGeometry(0, i * 75, 288, 75)
                    tile = label(row, "", "tile", 0, 17, 40, 40)
                    Picture(tile, "shield" if dom.get("blocked") else "globe", 10, 10, 20)
                    label(row, str(dom.get("domain") or ""), "recordTitle", 52, 14, 150, 23)
                    label(row, "Đã chặn" if dom.get("blocked") else "Đã truy cập", "summary", 52, 35, 152, 21)
                    cnt = label(row, f"{int(dom.get('count') or 0)} lượt", "recordValue", 178, 24, 105, 24)
                    cnt.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
                    if i < len(raw_domains) - 1:
                        label(row, "", "divider", 0, 74, 288, 1)
                    row.show()
                continue
            entries = [a for a in apps if not index or a.site]
            body.setFixedHeight(max(1, len(entries)) * 75)
            for i, app in enumerate(entries):
                row = QWidget(body)
                row.setGeometry(0, i * 75, 288, 75)
                tile = label(row, "", "tile", 0, 17, 40, 40)
                Picture(tile, "globe" if index else app.icon, 10, 10, 20)
                label(row, app.site if index else app.name, "recordTitle", 52, 14, 150, 23)
                label(row, app.category, "summary", 52, 35, 152, 21)
                time = label(row, duration(app.seconds), "recordValue", 178, 24, 105, 24)
                time.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
                if i < len(entries) - 1:
                    label(row, "", "divider", 0, 74, 288, 1)
                row.show()
