from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import QGridLayout, QProgressBar, QPushButton, QWidget

from ..mock_dashboard import DAYS
from ..components.dashboard import Card, Countdown, Picture, icon, label
from ..formatting import duration


class HomePage(QWidget):
    def __init__(self, client):
        super().__init__()
        self.client = client
        self.setFixedSize(736, 680)
        label(self, f"Chào {client.sample.name}! 👋", "welcome", 32, 27, 580, 34)
        label(self, "Hôm nay mình cùng sử dụng thiết bị thật cân bằng nhé.",
              "subtitle", 32, 61, 600, 22)
        Picture(self, "avatar", 660, 30, 44)

        grid = QGridLayout(self)
        grid.setContentsMargins(32, 112, 32, 44)
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(22)
        time = Card("Thời gian còn lại", 400, 312)
        grid.addWidget(time, 0, 0)
        label(time, "HÔM NAY", "today", 294, 20, 68, 23, True)
        self.clock = Countdown(time, client)
        self.clock.move(126, 64)
        self.message = label(time, "", "unit", 12, 218, 376, 22, True)
        extra = QPushButton(icon("plus"), "  Xin thêm 15 phút", time)
        extra.setIconSize(QSize(11, 11))
        extra.setObjectName("request")
        extra.setGeometry(105, 252, 190, 40)
        extra.setCursor(Qt.PointingHandCursor)
        self.extra = extra
        client.request_changed.connect(self.refresh)

        budget = Card("Ngân sách hôm nay", 256, 312)
        self.budget = budget
        grid.addWidget(budget, 0, 1)
        for y, title in ((54, "Tổng thời gian được dùng"), (134, "Đã sử dụng"), (194, "Còn lại")):
            label(budget, title, "detail", 20, y, 216, 20)
        self.total = label(budget, "", "total", 20, 74, 216, 32)
        label(budget, "", "divider", 20, 119, 216, 1)
        self.used = label(budget, "", "used", 20, 151, 216, 26)
        self.left = label(budget, "", "left", 20, 211, 216, 26)
        self.bar = QProgressBar(budget)
        self.bar.setGeometry(20, 259, 216, 8)
        self.bar.setTextVisible(False)
        self.summary = label(budget, "", "summary", 20, 273, 222, 20)
        client.changed.connect(self.refresh)
        self.refresh()

        schedule = Card("Lịch sử dụng hôm nay", 672, 190)
        grid.addWidget(schedule, 1, 0, 1, 2)
        self.date = label(schedule, "", "detail", 497, 19, 156, 22)
        label(schedule, "", "divider", 24, 53, 624, 1)
        label(schedule, "", "line", 32, 87, 2, 46)
        self.slots = []
        for y, asset in (
            (78, "current"),
            (134, "next"),
        ):
            Picture(schedule, asset, 28, y - 1, 10)
            self.slots.append((label(schedule, "", "detail", 52, y - 11, 320, 20),
                               label(schedule, "", "heading", 52, y + 7, 360, 22)))
        client.minute_changed.connect(self.refresh_schedule)
        client.changed.connect(self.refresh_schedule)
        client.restriction_changed.connect(self.refresh_schedule)
        client.state_changed.connect(self.refresh_schedule)
        self.refresh_schedule()
        label(schedule, "Dịch vụ Familio", "summary", 487, 78, 170, 20)
        self.badge = label(schedule, "", "connected", 475, 106, 160, 32, True)
        self.dot = Picture(self.badge, "dot", 45, 13, 6)
        client.state_changed.connect(self.refresh_connection)
        self.refresh_connection()

    def refresh_connection(self):
        offline = self.client.state in ("offline", "error")
        self.dot.setVisible(not offline)
        self.badge.setText("Mất kết nối" if offline else "    Đã kết nối")
        self.badge.setStyleSheet("color: #c2410c; background: #fff7ed; border-radius: 10px;" if offline else "")

    def refresh_schedule(self):
        now = self.client.now
        self.date.setText(f"{DAYS[now.weekday()]}, {now.day} tháng {now.month}")
        current, offset, following = self.client.slots()
        self.slots[0][0].setText("Khung giờ hiện tại")
        self.slots[0][1].setText(current)
        self.slots[1][0].setText("Khung giờ tiếp theo")
        self.slots[1][1].setText(self.client.next_text() if offset else following)

    def refresh(self):
        # Round the remaining budget up to keep both minute labels complementary.
        quota = self.client.quota
        used = self.client.used
        self.bar.setRange(0, max(1, quota))
        self.total.setText(duration(quota))
        self.used.setText(duration(used))
        self.left.setText(duration(self.client.remaining_minutes * 60))
        self.summary.setText(f"{duration(used)} đã dùng trong {duration(quota)}")
        self.bar.setValue(used)
        pending = self.client.request_state == "pending"
        self.extra.setEnabled(not pending)
        self.extra.setText("Yêu cầu đang chờ" if pending else "  Xin thêm 15 phút")
        message = {"outside": "Ngoài khung giờ cho phép", "emergency": "Thiết bị đang tạm khóa",
                   "break": "Đang trong chế độ tạm nghỉ"}.get(self.client.restriction)
        if not message and getattr(self.client, "lock_active", False):
            lock_r = str(getattr(self.client, "lock_reason", "") or "")
            if lock_r in ("outside_schedule", "schedule_restricted"):
                message = "Ngoài khung giờ cho phép"
            elif lock_r == "quota_exceeded":
                message = "Đã hết thời gian hôm nay"
            else:
                message = "Thiết bị đang tạm khóa"
        elif self.client.remaining == 0 and self.client.quota > 0 and self.client.restriction not in ("emergency", "break"):
            message = "Đã hết thời gian hôm nay"
        elif 0 < self.client.remaining <= 600 and self.client.restriction not in ("emergency", "break"):
            message = "Sắp đến giờ nghỉ rồi nhé!"
        elif not message and getattr(self.client, "is_idle", False):
            message = "Đang tạm nghỉ (không thao tác)"
        elif not message and self.client.request_state == "approved":
            granted = getattr(self.client, "last_granted_minutes", 15) or 15
            message = f"Bố mẹ đã thêm {granted} phút!"
        self.message.setText(message or "Em đang làm rất tốt!")
