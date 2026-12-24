from collections import Counter

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QFrame, QHBoxLayout, QSizePolicy, QVBoxLayout, QWidget

from ..components.dashboard import Card, Picture
from ..formatting import duration
from ..resources import is_dark_theme
from .records import RecordPage, make_label, make_scroll_body

COLORS = ("#6366f1", "#818cf8", "#22c55e", "#94a3b8")


class Distribution(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumSize(240, 74)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.totals = {}

    def paintEvent(self, event):
        total = sum(self.totals.values())
        if not total:
            return
        dark = is_dark_theme()
        avail_w = max(180.0, float(self.width()) - 8.0)
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.Antialiasing)
            font = self.font()
            font.setPixelSize(10)
            painter.setFont(font)
            x = 0.0
            n = len(self.totals)
            for i, (name, seconds) in enumerate(self.totals.items()):
                painter.setPen(Qt.NoPen)
                painter.setBrush(QColor(COLORS[i % len(COLORS)]))
                seg_w = max(4.0, (avail_w - 3.0 * (n - 1)) * seconds / total)
                painter.drawRoundedRect(QRectF(x, 0, seg_w, 12), 4, 4)
                x += seg_w + 3.0
                col_w = max(120.0, avail_w / 3.0)
                left, top = (i % 3) * col_w, 28 + (i // 3) * 20
                painter.drawEllipse(QRectF(left, top, 8, 8))
                painter.setPen(QColor("#94a3b8" if dark else "#64748b"))
                painter.drawText(
                    QRectF(left + 14, top - 6, col_w - 18, 20),
                    Qt.AlignVCenter,
                    f"{name} {duration(seconds)}",
                )


class ActivityPage(RecordPage):
    def __init__(self, client):
        super().__init__(
            client,
            "Hôm nay em đã dùng gì?",
            "Một cái nhìn nhỏ về thời gian sử dụng của em.",
            "Hôm nay chưa có hoạt động",
        )
        summary = Card("", 520, 126)
        s_lay = QHBoxLayout(summary)
        s_lay.setContentsMargins(24, 16, 24, 16)
        s_lay.setSpacing(24)

        left_col = QVBoxLayout()
        left_col.setSpacing(4)
        left_col.addWidget(make_label("Tổng thời gian", "detail"))
        self.total = make_label("", "total")
        left_col.addWidget(self.total)
        self.count = make_label("", "summary")
        left_col.addWidget(self.count)
        left_col.addStretch(1)
        s_lay.addLayout(left_col, 1)

        right_col = QVBoxLayout()
        right_col.setSpacing(8)
        right_col.addWidget(make_label("Phân bổ theo hoạt động", "detail"))
        self.chart = Distribution(summary)
        right_col.addWidget(self.chart)
        s_lay.addLayout(right_col, 2)
        self.content_layout.addWidget(summary)

        cols_row = QHBoxLayout()
        cols_row.setSpacing(16)
        self.list_layouts = []
        for title_txt in ("Ứng dụng đã dùng", "Hoạt động trang web"):
            panel = Card("", 260, 260)
            p_lay = QVBoxLayout(panel)
            p_lay.setContentsMargins(20, 16, 20, 16)
            p_lay.setSpacing(10)
            p_head = QHBoxLayout()
            p_head.addWidget(make_label(title_txt, "heading"), 1)
            p_head.addWidget(make_label("Hôm nay", "summary"))
            p_lay.addLayout(p_head)
            div = QFrame()
            div.setObjectName("divider")
            div.setFixedHeight(1)
            p_lay.addWidget(div)
            area, _body, list_lay = make_scroll_body()
            p_lay.addWidget(area, 1)
            cols_row.addWidget(panel, 1)
            self.list_layouts.append(list_lay)
        self.content_layout.addLayout(cols_row, 1)

        self.content_layout.addWidget(make_label("Dữ liệu hiển thị theo giờ địa phương của thiết bị.", "summary"))
        self.last = None
        client.changed.connect(self.refresh)
        self.refresh()

    @staticmethod
    def _clear_layout(lay: QVBoxLayout) -> None:
        while lay.count():
            item = lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.deleteLater()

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
        snapshot = ([(a.name, a.site, a.category, a.icon, int(a.seconds)) for a in apps], dom_snap)
        if self.last == snapshot:
            return
        self.last = snapshot

        # Column 0: Apps
        app_lay = self.list_layouts[0]
        self._clear_layout(app_lay)
        for i, app in enumerate(apps):
            row_w = QWidget()
            r_lay = QHBoxLayout(row_w)
            r_lay.setContentsMargins(0, 8, 0, 8)
            r_lay.setSpacing(12)
            tile = make_label("", "tile")
            tile.setFixedSize(40, 40)
            Picture(tile, app.icon, 10, 10, 20)
            r_lay.addWidget(tile)
            txt = QVBoxLayout()
            txt.setSpacing(2)
            txt.addWidget(make_label(app.name, "recordTitle"))
            txt.addWidget(make_label(app.category, "summary"))
            r_lay.addLayout(txt, 1)
            r_lay.addWidget(make_label(duration(app.seconds), "recordValue"))
            app_lay.addWidget(row_w)
            if i < len(apps) - 1:
                div = QFrame()
                div.setObjectName("divider")
                div.setFixedHeight(1)
                app_lay.addWidget(div)
        app_lay.addStretch(1)

        # Column 1: Websites
        web_lay = self.list_layouts[1]
        self._clear_layout(web_lay)
        if raw_domains:
            for i, dom in enumerate(raw_domains):
                row_w = QWidget()
                r_lay = QHBoxLayout(row_w)
                r_lay.setContentsMargins(0, 8, 0, 8)
                r_lay.setSpacing(12)
                tile = make_label("", "tile")
                tile.setFixedSize(40, 40)
                Picture(tile, "shield" if dom.get("blocked") else "globe", 10, 10, 20)
                r_lay.addWidget(tile)
                txt = QVBoxLayout()
                txt.setSpacing(2)
                txt.addWidget(make_label(str(dom.get("domain") or ""), "recordTitle"))
                txt.addWidget(make_label("Đã chặn" if dom.get("blocked") else "Đã truy cập", "summary"))
                r_lay.addLayout(txt, 1)
                r_lay.addWidget(make_label(f"{int(dom.get('count') or 0)} lượt", "recordValue"))
                web_lay.addWidget(row_w)
                if i < len(raw_domains) - 1:
                    div = QFrame()
                    div.setObjectName("divider")
                    div.setFixedHeight(1)
                    web_lay.addWidget(div)
        else:
            site_apps = [a for a in apps if a.site]
            for i, app in enumerate(site_apps):
                row_w = QWidget()
                r_lay = QHBoxLayout(row_w)
                r_lay.setContentsMargins(0, 8, 0, 8)
                r_lay.setSpacing(12)
                tile = make_label("", "tile")
                tile.setFixedSize(40, 40)
                Picture(tile, "globe", 10, 10, 20)
                r_lay.addWidget(tile)
                txt = QVBoxLayout()
                txt.setSpacing(2)
                txt.addWidget(make_label(app.site, "recordTitle"))
                txt.addWidget(make_label(app.category, "summary"))
                r_lay.addLayout(txt, 1)
                r_lay.addWidget(make_label(duration(app.seconds), "recordValue"))
                web_lay.addWidget(row_w)
                if i < len(site_apps) - 1:
                    div = QFrame()
                    div.setObjectName("divider")
                    div.setFixedHeight(1)
                    web_lay.addWidget(div)
        web_lay.addStretch(1)
