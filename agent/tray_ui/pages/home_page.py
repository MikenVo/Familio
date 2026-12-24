from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QGridLayout, QProgressBar, QPushButton, QWidget

from ..mock_dashboard import DAYS
from ..components.dashboard import Card, Countdown, Picture, icon, label
from ..formatting import duration


class HomePage(QWidget):
    def __init__(self, client):
        super().__init__()
        self.client = client
        self.setFixedSize(736, 680)
        self.welcome = label(self, self._greeting_text(), "welcome", 32, 27, 440, 34)
        self.subtitle = label(self, "Hôm nay mình cùng sử dụng thiết bị thật cân bằng nhé.",
                              "subtitle", 32, 61, 460, 22)
        self.tasks_btn = QPushButton("★ Nhiệm vụ thưởng giờ", self)
        self.tasks_btn.setObjectName("request")
        self.tasks_btn.setGeometry(480, 33, 168, 36)
        self.tasks_btn.setCursor(Qt.PointingHandCursor)
        self.tasks_btn.hide()
        self.avatar = Picture(self, "avatar", 660, 30, 44)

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
        client.state_changed.connect(self.refresh)
        if hasattr(client, "tasks_changed"):
            client.tasks_changed.connect(self._refresh_tasks_button)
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

    def _is_unpaired(self) -> bool:
        return bool(getattr(self.client, "is_live", False) and not getattr(self.client, "paired", True))

    def _greeting_text(self) -> str:
        if self._is_unpaired():
            return "Chào em! 👋"
        raw_name = str(getattr(self.client, "child_name", "") or "").strip()
        if not raw_name and not getattr(self.client, "is_live", False):
            raw_name = str(getattr(self.client.sample, "name", "") or "").strip()
        if raw_name:
            return f"Chào {raw_name}! 👋"
        return "Chào em! 👋"

    def _refresh_tasks_button(self):
        unpaired = self._is_unpaired()
        if unpaired or not getattr(self.client, "is_live", False):
            self.tasks_btn.hide()
            return
        tasks = list(getattr(self.client, "reward_tasks", []) or [])
        active_cnt = sum(1 for t in tasks if str(t.get("status") or "").upper() in ("PENDING", "CHILD_DONE"))
        self.tasks_btn.setText(f"★ Nhiệm vụ ({active_cnt})" if active_cnt > 0 else "★ Nhiệm vụ")
        self.tasks_btn.show()

    def _refresh_greeting(self):
        unpaired = self._is_unpaired()
        self.welcome.setText(self._greeting_text())
        self.subtitle.setText(
            "Hãy ghép đôi với phụ huynh để bắt đầu sử dụng."
            if unpaired
            else "Hôm nay mình cùng sử dụng thiết bị thật cân bằng nhé."
        )
        self.avatar.set_neutral(unpaired)
        self._refresh_tasks_button()

    def refresh(self):
        self._refresh_greeting()
        unpaired = self._is_unpaired()
        if unpaired:
            self.total.setText("--")
            self.used.setText("--")
            self.left.setText("--")
            self.summary.setText("Chưa có hạn mức")
            self.bar.setRange(0, 1)
            self.bar.setValue(0)
            self.extra.setEnabled(True)
            self.extra.setIcon(QIcon())
            self.extra.setText("Ghép đôi thiết bị")
            self.message.setText("Thiết bị chưa được ghép đôi")
            return

        # Round the remaining budget up to keep both minute labels complementary.
        quota = self.client.quota
        used = self.client.used
        if quota <= 0 and not getattr(self.client, "has_policy", True):
            self.total.setText("--")
            self.used.setText("--")
            self.left.setText("--")
            self.summary.setText("Chưa có hạn mức")
            self.bar.setRange(0, 1)
            self.bar.setValue(0)
        else:
            self.bar.setRange(0, max(1, quota))
            self.total.setText(duration(quota))
            self.used.setText(duration(used))
            self.left.setText(duration(self.client.remaining_minutes * 60))
            self.summary.setText(f"{duration(used)} đã dùng trong {duration(quota)}")
            self.bar.setValue(used)
        pending = self.client.request_state == "pending"
        self.extra.setEnabled(not pending)
        self.extra.setIcon(icon("plus"))
        self.extra.setText("Yêu cầu đang chờ" if pending else "  Xin thêm 15 phút")
        pause_active = bool(getattr(self.client, "pause_active", False))
        pause_rem = int(getattr(self.client, "pause_remaining_sec", 0) or 0)
        if pause_active and pause_rem > 0:
            h, r = divmod(pause_rem, 3600)
            m = (r + 59) // 60 if h else r // 60
            s = r % 60
            rem_str = f"{h}g {m:02}p" if h else f"{m:02}:{s:02}"
            message = f"Đang tạm nghỉ · còn {rem_str}"
        else:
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
