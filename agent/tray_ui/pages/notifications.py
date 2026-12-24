from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QVBoxLayout

from ..components.dashboard import Card, Picture
from .records import RecordPage, make_label, make_scroll_body


class NotificationsPage(RecordPage):
    def __init__(self, client):
        super().__init__(client, "Thông báo", "Những cập nhật mới từ gia đình của em.", "Chưa có thông báo")
        self.count = make_label("", "today", center=True)
        self.count.setFixedSize(94, 25)
        self.header_row.addWidget(self.count, 0, Qt.AlignTop)

        panel = Card("", 520, 380)
        p_lay = QVBoxLayout(panel)
        p_lay.setContentsMargins(24, 16, 24, 16)
        p_lay.setSpacing(10)

        p_head = QHBoxLayout()
        p_head.addWidget(make_label("Gần đây", "heading"), 1)
        self.all_read = QPushButton("Đánh dấu tất cả đã đọc")
        self.all_read.setObjectName("readAll")
        self.all_read.setCursor(Qt.PointingHandCursor)
        self.all_read.clicked.connect(lambda: client.mark_read())
        p_head.addWidget(self.all_read)
        p_lay.addLayout(p_head)

        div = QFrame()
        div.setObjectName("divider")
        div.setFixedHeight(1)
        p_lay.addWidget(div)

        area, self.body, self.list_layout = make_scroll_body()
        p_lay.addWidget(area, 1)
        self.content_layout.addWidget(panel, 1)

        self.rows = []
        self._rendered_notices = None
        client.notices_changed.connect(self.refresh)
        client.minute_changed.connect(self.refresh)
        self.refresh()

    def mark_row(self):
        self.client.mark_read(self.sender().property("noticeIndex"))

    def _rebuild_notices(self):
        while self.list_layout.count():
            item = self.list_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.deleteLater()
        self.rows = []
        self._rendered_notices = tuple(self.client.notices)
        for index, notice in enumerate(self._rendered_notices):
            row = QPushButton()
            row.setProperty("noticeIndex", index)
            row.setAccessibleName(notice.title)
            row.setCursor(Qt.PointingHandCursor)
            row.setMinimumHeight(82)
            row.clicked.connect(self.mark_row)

            r_lay = QHBoxLayout(row)
            r_lay.setContentsMargins(14, 10, 14, 10)
            r_lay.setSpacing(12)
            tile = make_label("", "tile")
            tile.setFixedSize(40, 40)
            Picture(tile, notice.icon, 11, 11, 18)
            r_lay.addWidget(tile, 0, Qt.AlignTop)

            txt = QVBoxLayout()
            txt.setSpacing(3)
            t_lbl = make_label(notice.title, "recordTitle")
            b_lbl = make_label(notice.body, "detail")
            b_lbl.setWordWrap(True)
            stamp = make_label("", "summary")
            txt.addWidget(t_lbl)
            txt.addWidget(b_lbl)
            txt.addWidget(stamp)
            r_lay.addLayout(txt, 1)

            right = QVBoxLayout()
            right.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
            dot = make_label("", "recordDot")
            dot.setFixedSize(8, 8)
            status = make_label("", "summary", center=True)
            right.addWidget(dot, 0, Qt.AlignRight)
            right.addWidget(status, 0, Qt.AlignRight)
            r_lay.addLayout(right)

            self.list_layout.addWidget(row)
            self.rows.append((row, stamp, dot, status))
        self.list_layout.addStretch(1)

    def refresh(self):
        if not self.available(bool(self.client.notices)):
            self.count.setText("")
            return
        if tuple(self.client.notices) != self._rendered_notices:
            self._rebuild_notices()
        count = self.client.unread_count
        self.count.setText(f"{count} chưa đọc" if count else "Đã đọc hết")
        self.all_read.setEnabled(bool(count))
        for i, (row, stamp, dot, status) in enumerate(self.rows):
            when = self.client.notices[i].when
            diff = (self.client.now.date() - when.date()).days
            day = {0: "Hôm nay", 1: "Hôm qua"}.get(diff, when.strftime("%d/%m/%Y"))
            stamp.setText(f"{day} · {when:%H:%M}")
            unread = i in self.client.unread
            role = "noticeNew" if unread else "noticeRead"
            if row.objectName() == role:
                continue
            row.setObjectName(role)
            row.setToolTip("Đánh dấu đã đọc" if unread else "Đã đọc")
            dot.setVisible(unread)
            status.setText("Chưa đọc" if unread else "Đã đọc")
            status.setObjectName("recordLink" if unread else "summary")
            for item in (row, status):
                item.style().unpolish(item)
                item.style().polish(item)
                item.update()
