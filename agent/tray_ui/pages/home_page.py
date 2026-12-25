from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ..components.dashboard import Card, Countdown, Picture, icon
from ..formatting import duration
from ..mock_dashboard import DAYS
from ..resources import is_dark_theme
from ..services.prefs import get_local_avatar_path, reset_local_avatar, save_local_avatar


def _mk_label(text: str, role: str, *, center: bool = False) -> QLabel:
    lbl = QLabel(text)
    lbl.setTextFormat(Qt.PlainText)
    lbl.setObjectName(role)
    if center:
        lbl.setAlignment(Qt.AlignCenter)
    return lbl


class HomePage(QWidget):
    def __init__(self, client):
        super().__init__()
        self.client = client
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(32, 24, 32, 28)
        outer.setSpacing(20)

        # Header row (responsive, zero overlap!)
        header = QHBoxLayout()
        header.setSpacing(12)
        title_col = QVBoxLayout()
        title_col.setSpacing(4)
        self.welcome = _mk_label(self._greeting_text(), "welcome")
        self.subtitle = _mk_label("Hôm nay mình cùng sử dụng thiết bị thật cân bằng nhé.", "subtitle")
        self.subtitle.setWordWrap(True)
        title_col.addWidget(self.welcome)
        title_col.addWidget(self.subtitle)
        header.addLayout(title_col, 1)

        self.tasks_btn = QPushButton("★ Nhiệm vụ")
        self.tasks_btn.setObjectName("request")
        self.tasks_btn.setMinimumHeight(36)
        self.tasks_btn.setMinimumWidth(128)
        self.tasks_btn.setCursor(Qt.PointingHandCursor)
        self.tasks_btn.hide()
        header.addWidget(self.tasks_btn, 0, Qt.AlignVCenter)

        self.avatar = Picture(self, "avatar", 0, 0, 44)
        self.avatar.clicked.connect(self._on_avatar_clicked)
        self._load_saved_avatar()
        header.addWidget(self.avatar, 0, Qt.AlignVCenter)
        outer.addLayout(header)

        # Responsive 2-row grid
        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(18)
        grid.setColumnStretch(0, 3)
        grid.setColumnStretch(1, 2)
        grid.setRowStretch(0, 3)
        grid.setRowStretch(1, 2)
        outer.addLayout(grid, 1)

        # Card 1: Thời gian còn lại
        time_card = Card("", 320, 290)
        t_lay = QVBoxLayout(time_card)
        t_lay.setContentsMargins(24, 18, 24, 20)
        t_lay.setSpacing(10)
        t_head = QHBoxLayout()
        t_head.addWidget(_mk_label("Thời gian còn lại", "heading"), 1)
        today_pill = _mk_label("HÔM NAY", "today", center=True)
        today_pill.setFixedSize(68, 23)
        t_head.addWidget(today_pill)
        t_lay.addLayout(t_head)
        t_lay.addStretch(1)

        self.clock = Countdown(time_card, client)
        t_lay.addWidget(self.clock, 0, Qt.AlignCenter)
        self.message = _mk_label("", "unit", center=True)
        self.message.setWordWrap(True)
        t_lay.addWidget(self.message)
        t_lay.addStretch(1)

        extra = QPushButton(icon("plus"), "  Xin thêm 15 phút")
        extra.setIconSize(QSize(11, 11))
        extra.setObjectName("request")
        extra.setFixedHeight(40)
        extra.setMinimumWidth(190)
        extra.setCursor(Qt.PointingHandCursor)
        self.extra = extra
        t_lay.addWidget(extra, 0, Qt.AlignCenter)
        grid.addWidget(time_card, 0, 0)
        client.request_changed.connect(self.refresh)

        # Card 2: Ngân sách hôm nay
        budget = Card("", 240, 290)
        self.budget = budget
        b_lay = QVBoxLayout(budget)
        b_lay.setContentsMargins(20, 18, 20, 20)
        b_lay.setSpacing(6)
        b_lay.addWidget(_mk_label("Ngân sách hôm nay", "heading"))
        b_lay.addSpacing(8)
        b_lay.addWidget(_mk_label("Tổng thời gian được dùng", "detail"))
        self.total = _mk_label("", "total")
        b_lay.addWidget(self.total)

        div_b = QFrame()
        div_b.setObjectName("divider")
        div_b.setFixedHeight(1)
        b_lay.addSpacing(6)
        b_lay.addWidget(div_b)
        b_lay.addSpacing(6)

        b_lay.addWidget(_mk_label("Đã sử dụng", "detail"))
        self.used = _mk_label("", "used")
        b_lay.addWidget(self.used)
        b_lay.addSpacing(4)
        b_lay.addWidget(_mk_label("Còn lại", "detail"))
        self.left = _mk_label("", "left")
        b_lay.addWidget(self.left)
        b_lay.addStretch(1)

        self.bar = QProgressBar()
        self.bar.setFixedHeight(8)
        self.bar.setTextVisible(False)
        b_lay.addWidget(self.bar)
        self.summary = _mk_label("", "summary")
        b_lay.addWidget(self.summary)
        grid.addWidget(budget, 0, 1)

        client.changed.connect(self.refresh)
        client.state_changed.connect(self.refresh)
        if hasattr(client, "tasks_changed"):
            client.tasks_changed.connect(self._refresh_tasks_button)
        self.refresh()

        # Card 3: Lịch sử dụng hôm nay (spans both columns)
        schedule = Card("", 560, 180)
        s_lay = QVBoxLayout(schedule)
        s_lay.setContentsMargins(24, 18, 24, 20)
        s_lay.setSpacing(12)
        s_head = QHBoxLayout()
        s_head.addWidget(_mk_label("Lịch sử dụng hôm nay", "heading"), 1)
        self.date = _mk_label("", "detail")
        s_head.addWidget(self.date)
        s_lay.addLayout(s_head)

        div_s = QFrame()
        div_s.setObjectName("divider")
        div_s.setFixedHeight(1)
        s_lay.addWidget(div_s)

        s_body = QHBoxLayout()
        s_body.setSpacing(20)
        slots_col = QVBoxLayout()
        slots_col.setSpacing(12)
        self.slots = []
        for asset in ("current", "next"):
            row_h = QHBoxLayout()
            row_h.setSpacing(12)
            row_h.addWidget(Picture(schedule, asset, 0, 0, 12), 0, Qt.AlignTop)
            txt_col = QVBoxLayout()
            txt_col.setSpacing(2)
            lbl_cap = _mk_label("", "detail")
            lbl_val = _mk_label("", "heading")
            lbl_val.setWordWrap(True)
            txt_col.addWidget(lbl_cap)
            txt_col.addWidget(lbl_val)
            row_h.addLayout(txt_col, 1)
            slots_col.addLayout(row_h)
            self.slots.append((lbl_cap, lbl_val))
        s_body.addLayout(slots_col, 1)

        status_col = QVBoxLayout()
        status_col.setSpacing(6)
        status_col.setAlignment(Qt.AlignVCenter | Qt.AlignRight)
        status_col.addWidget(_mk_label("Trạng thái bảo vệ", "summary"), 0, Qt.AlignRight)
        self.badge = _mk_label("", "connected", center=True)
        self.badge.setFixedSize(160, 32)
        self.dot = Picture(self.badge, "dot", 45, 13, 6)
        status_col.addWidget(self.badge, 0, Qt.AlignRight)
        s_body.addLayout(status_col)
        s_lay.addLayout(s_body, 1)
        grid.addWidget(schedule, 1, 0, 1, 2)

        client.minute_changed.connect(self.refresh_schedule)
        client.changed.connect(self.refresh_schedule)
        client.restriction_changed.connect(self.refresh_schedule)
        client.state_changed.connect(self.refresh_schedule)
        self.refresh_schedule()
        client.state_changed.connect(self.refresh_connection)
        self.refresh_connection()

    def _load_saved_avatar(self) -> None:
        saved = get_local_avatar_path()
        if saved is not None:
            pix = QPixmap(str(saved))
            if not pix.isNull():
                self.avatar.set_custom_avatar(pix)
                return
        self.avatar.set_custom_avatar(None)

    def _on_avatar_clicked(self) -> None:
        if self._is_unpaired():
            return
        menu = QMenu(self)
        menu.setObjectName("dashboardMenu")
        choose_act = menu.addAction("Chọn ảnh đại diện từ máy tính…")
        has_custom = self.avatar.custom_avatar is not None
        reset_act = menu.addAction("Khôi phục ảnh mặc định") if has_custom else None
        chosen = menu.exec(self.avatar.mapToGlobal(self.avatar.rect().bottomLeft()))
        if chosen is choose_act:
            path, _ = QFileDialog.getOpenFileName(
                self,
                "Chọn ảnh đại diện",
                "",
                "Ảnh (*.png *.jpg *.jpeg *.webp)",
            )
            if not path:
                return
            try:
                saved = save_local_avatar(path)
                self.avatar.set_custom_avatar(QPixmap(str(saved)))
            except ValueError as exc:
                QMessageBox.warning(self, "Không thể đổi ảnh đại diện", str(exc))
        elif reset_act is not None and chosen is reset_act:
            reset_local_avatar()
            self.avatar.set_custom_avatar(None)

    def refresh_connection(self):
        offline = self.client.state in ("offline", "error")
        self.dot.setVisible(not offline)
        self.badge.setText("Tạm ngắt" if offline else "    Đang bật")
        if offline:
            style = (
                "color: #fdba74; background: #431407; border-radius: 10px;"
                if is_dark_theme()
                else "color: #c2410c; background: #fff7ed; border-radius: 10px;"
            )
            self.badge.setStyleSheet(style)
        else:
            self.badge.setStyleSheet("")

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
            "Hãy ghép đôi với bố mẹ để bắt đầu sử dụng."
            if unpaired
            else "Hôm nay mình cùng sử dụng thiết bị thật cân bằng nhé."
        )
        self.avatar.set_neutral(unpaired)
        self.avatar.set_clickable(not unpaired)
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
