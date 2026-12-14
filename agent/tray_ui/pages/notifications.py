from ..components.dashboard import Picture, label
from .records import RecordPage, button, card, scroll


class NotificationsPage(RecordPage):
    def __init__(self, client):
        super().__init__(client, "Thông báo", "Những cập nhật mới từ gia đình của em.", "Chưa có thông báo")
        self.count = label(self.content, "", "today", 607, 34, 88, 25, True)
        panel = card(self.content, "Gần đây", 32, 112, 672, 478)
        self.all_read = button(panel, "Đánh dấu tất cả đã đọc", (469, 14, 180, 32),
                               lambda: client.mark_read())
        self.all_read.setObjectName("readAll")
        label(panel, "", "divider", 24, 54, 624, 1)
        self.body = scroll(panel, 24, 60, 638, 402)
        self.rows = []
        client.notices_changed.connect(self.refresh)
        client.minute_changed.connect(self.refresh)
        self.refresh()

    def mark_row(self):
        self.client.mark_read(self.sender().property("noticeIndex"))

    def prepend_notices(self):
        # The mock inserts new notices at the front, keeping the older rows intact.
        body = self.body
        body.setFixedHeight(96 * len(self.client.notices))
        added = len(self.client.notices) - len(self.rows)
        new_rows = []
        for index, notice in enumerate(self.client.notices[:added]):
            row = button(body, "", (0, index * 96 + 6, 624, 84), self.mark_row)
            row.setAccessibleName(notice.title)
            tile = label(row, "", "tile", 12, 15, 40, 40)
            Picture(tile, notice.icon, 11, 11, 18)
            label(row, notice.title, "recordTitle", 64, 6, 470, 22)
            label(row, notice.body, "detail", 64, 28, 480, 22)
            stamp = label(row, "", "summary", 64, 52, 330, 21)
            dot = label(row, "", "recordDot", 586, 17, 8, 8)
            status = label(row, "", "summary", 522, 50, 88, 22, True)
            new_rows.append((row, stamp, dot, status))
            row.show()
        self.rows[:0] = new_rows
        for i, (row, *_) in enumerate(self.rows):
            row.move(0, i * 96 + 6)
            row.setProperty("noticeIndex", i)

    def refresh(self):
        if not self.available(bool(self.client.notices)):
            return
        if len(self.rows) != len(self.client.notices):
            self.prepend_notices()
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
