from collections import deque
from datetime import datetime
import math
from time import monotonic

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QMainWindow, QPushButton, QTabWidget, QVBoxLayout, QWidget,
)

from .dialogs.extra_time import ExtraTimeDialog
from .pages.overview import GROUP_NAMES, LOCK_REASONS, allowed_time, duration, label, set_rows, table

CONNECTING = "Đang kết nối dịch vụ bảo vệ..."
EVENT_TITLES = {
    "quota_warning": "Sắp hết giờ sử dụng",
    "lock_countdown": "Máy sắp khóa",
    "group_warning": "Hết hạn mức nhóm ứng dụng",
    "app_blocked": "Ứng dụng bị chặn",
    "extra_time_result": "Kết quả xin thêm giờ",
}


class MainWindow(QMainWindow):
    def __init__(self, client, preview_schedule=False):
        super().__init__()
        self.client = client
        self.tray = None
        self.request_id = None
        self.last_result_id = None
        self.request_busy = False
        self.sync_busy = False
        self.connected = False
        self.audit = deque(maxlen=100)
        self.setWindowTitle("Familio")
        self.resize(714, 570)
        self.setMinimumSize(560, 445)

        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.addWidget(label("Familio", "brand"))
        self.connection = label(CONNECTING, "status")
        layout.addWidget(self.connection)

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)
        home = self._tab("Tổng quan")
        home.addWidget(label("Thời gian còn lại hôm nay", "section"))
        self.timer = label("—", "timer")
        home.addWidget(self.timer)
        self.quota = label("Hạn mức —    ·    Đã dùng —")
        home.addWidget(self.quota)
        self.status = label()
        home.addWidget(self.status)
        home.addWidget(label("Hạn mức theo nhóm", "section"))
        self.groups = table(["Nhóm", "Đã dùng", "Hạn mức", "Còn lại", "Trạng thái"])
        home.addWidget(self.groups, 1)
        self.group_empty = label("Chưa nhận thông tin hạn mức theo nhóm.")
        home.addWidget(self.group_empty)
        buttons = QHBoxLayout()
        self.extra = QPushButton("Xin thêm giờ", objectName="primary")
        self.extra.clicked.connect(self.ask_extra)
        buttons.addWidget(self.extra)
        self.sync = QPushButton("Đồng bộ ngay")
        self.sync.clicked.connect(self.force_sync)
        buttons.addWidget(self.sync)
        buttons.addStretch()
        home.addLayout(buttons)
        self.request_status = label()
        self.sync_status = label()
        home.addWidget(self.request_status)
        home.addWidget(self.sync_status)

        activity = self._tab("Hoạt động")
        activity.addWidget(label("Ứng dụng đang được theo dõi", "section"))
        self.apps = table(["Ứng dụng"])
        activity.addWidget(self.apps)
        self.apps_empty = label("Chưa nhận dữ liệu ứng dụng.")
        activity.addWidget(self.apps_empty)
        activity.addWidget(label("Thời lượng theo nhóm nằm ở Tổng quan. Hợp đồng V2 chưa cung cấp thời lượng theo từng ứng dụng hoặc danh sách tên miền."))

        audit = self._tab("Nhật ký")
        audit.addWidget(label("Sự kiện nhận trong phiên này", "section"))
        audit.addWidget(label("Nhật ký kiểm toán lưu trên Agent chưa có trong Hợp đồng V2."))
        self.audit_table = table(["Thời điểm", "Sự kiện", "Chi tiết"])
        audit.addWidget(self.audit_table)
        self.audit_empty = label("Chưa nhận sự kiện.")
        audit.addWidget(self.audit_empty)

        schedule = self._tab("Lịch tuần")
        if preview_schedule:
            schedule.addWidget(label("Lịch mẫu · 48 khung nửa giờ mỗi ngày", "section"))
            grid = table(["Giờ", "T2", "T3", "T4", "T5", "T6", "T7", "CN"])
            grid.horizontalHeader().setSectionResizeMode(grid.horizontalHeader().ResizeMode.Stretch)
            rows = []
            for slot in range(48):
                time = f"{slot // 2:02d}:{slot % 2 * 30:02d}"
                rows.append((time, *(("✓" if 14 <= slot < 42 else "—",) * 7)))
            set_rows(grid, rows)
            schedule.addWidget(grid)
            schedule.addWidget(label("✓ Được sử dụng theo lịch mẫu    ·    — Ngoài giờ mẫu"))
        else:
            schedule.addWidget(label("Hợp đồng V2 chưa cung cấp lịch tuần của thiết bị."))
        schedule.addStretch()

        self.countdown = QDialog(None, Qt.WindowType.Tool | Qt.WindowType.WindowStaysOnTopHint)
        self.countdown.setWindowTitle("Familio · Máy sắp khóa")
        self.countdown.setMinimumWidth(380)
        countdown_layout = QVBoxLayout(self.countdown)
        self.countdown_value = label("", "timer")
        self.countdown_detail = label()
        countdown_layout.addWidget(self.countdown_value)
        countdown_layout.addWidget(self.countdown_detail)
        self.deadline = 0.0
        self.countdown_timer = QTimer(self, interval=200)
        self.countdown_timer.timeout.connect(self.update_countdown)

        client.connection_changed.connect(self.on_connection)
        client.response.connect(self.on_response)
        client.event_received.connect(self.on_event)
        self._actions()

    def _tab(self, title):
        page = QWidget()
        self.tabs.addTab(page, title)
        return QVBoxLayout(page)

    def closeEvent(self, event):
        if self.tray is None:
            super().closeEvent(event)
            return
        event.ignore()
        self.hide()

    def _actions(self):
        self.extra.setEnabled(self.connected and not self.request_busy)
        can_sync = self.connected and not self.sync_busy
        self.sync.setEnabled(can_sync)
        if self.tray:
            self.tray.sync_action.setEnabled(can_sync)

    def on_connection(self, connected):
        self.connected = connected
        self.connection.setText("Đã kết nối dịch vụ bảo vệ" if connected else CONNECTING)
        if not connected:
            self.render_status({})
            self.countdown_timer.stop()
            self.countdown.hide()
        self._actions()

    def render_status(self, data):
        remaining = duration(data.get("quota_remaining_sec"))
        self.timer.setText(remaining)
        self.quota.setText(
            f"Hạn mức {duration(data.get('daily_quota_sec'))}    ·    "
            f"Đã dùng {duration(data.get('quota_used_sec'))}"
        )
        status = ""
        if data:
            if data.get("lock_active") or data.get("is_locked_screen"):
                reason = LOCK_REASONS.get(data.get("lock_reason"), "Máy đang khóa")
                status = f"{reason} · Có thể dùng lại: {allowed_time(data.get('next_allowed_time'))}"
                lock_remaining = data.get("lock_remaining_sec")
                if type(lock_remaining) in (int, float) and 0 < lock_remaining < math.inf:
                    status += f" · Còn khóa {duration(lock_remaining)}"
                if data.get("lock_active"):
                    self.countdown_timer.stop()
                    self.countdown.hide()
            elif data.get("is_idle"):
                status = "Máy đang nghỉ"
            elif data.get("is_counting"):
                status = "Đang tính thời gian sử dụng"
            else:
                status = "Đang tạm dừng tính giờ"
            if data.get("fail_open_active"):
                status += " · Đang tạm nới hạn chế do mất kết nối máy chủ"
        self.status.setText(status)
        groups = data.get("group_usage")
        rows = []
        if isinstance(groups, dict):
            for key, stats in groups.items():
                if isinstance(stats, dict):
                    rows.append((GROUP_NAMES.get(key, key),
                                 duration(stats.get("used_sec")),
                                 duration(stats.get("limit_sec")),
                                 duration(stats.get("remaining_sec")),
                                 "Hết hạn mức" if stats.get("exceeded") else "Còn giờ"))
        set_rows(self.groups, rows)
        self.group_empty.setText("Chưa có hạn mức theo nhóm." if data else "Chưa nhận thông tin hạn mức theo nhóm.")
        self.group_empty.setVisible(not rows)
        apps = data.get("active_monitored_apps")
        app_rows = [(app,) for app in apps if isinstance(app, str)] if isinstance(apps, list) else []
        set_rows(self.apps, app_rows)
        self.apps_empty.setText("Hiện chưa có ứng dụng được theo dõi đang mở." if data else "Chưa nhận dữ liệu ứng dụng.")
        self.apps_empty.setVisible(not app_rows)
        if self.tray:
            self.tray.update_status(f"Còn lại hôm nay: {remaining}" if data else CONNECTING)

    def ask_extra(self):
        dialog = ExtraTimeDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.request_busy = self.client.request("request_extra_time", dialog.request_payload())
            self.request_status.setText("Đang gửi yêu cầu…" if self.request_busy else CONNECTING)
            self._actions()

    def force_sync(self):
        self.sync_busy = self.client.request("force_sync")
        self.sync_status.setText("Đang đồng bộ…" if self.sync_busy else CONNECTING)
        self._actions()

    def on_response(self, action, frame):
        if action == "get_status":
            if frame["ok"]:
                self.connection.setText("Đã kết nối dịch vụ bảo vệ")
                self.render_status(frame["payload"])
            elif self.connected:
                self.render_status({})
                self.connection.setText(frame["error"].get("message", "Không đọc được trạng thái Agent."))
            return
        body = frame["payload"] if frame["ok"] else frame["error"]
        if action == "request_extra_time":
            self.request_busy = False
            if frame["ok"]:
                received_id = body.get("request_id")
                if not received_id or self.last_result_id != received_id:
                    self.request_id = received_id
                    self.request_status.setText(body.get("message", "Đã gửi. Đang chờ phụ huynh duyệt."))
            else:
                self.request_status.setText(body.get("message", "Gửi yêu cầu thất bại."))
        elif action == "force_sync":
            self.sync_busy = False
            message = body.get("message", "Không thể đồng bộ.")
            self.sync_status.setText(message)
            if self.tray and not self.isVisible():
                self.tray.notify("Đồng bộ chính sách", message)
        self._actions()

    def on_event(self, frame):
        kind, data = frame.get("type"), frame["payload"]
        if not isinstance(kind, str) or kind not in EVENT_TITLES:
            return
        title = EVENT_TITLES[kind]
        message = data.get("message") or title
        if kind == "app_blocked":
            reason = {
                "blacklist": "Ứng dụng bị hạn chế",
                "group_budget_exceeded": "Hết thời gian của nhóm ứng dụng",
            }.get(data.get("reason"), data.get("reason") or "Chưa rõ")
            message = f"{message}\nỨng dụng: {data.get('app_name', '—')} · Lý do: {reason}"
        if kind == "extra_time_result":
            result = "Đã duyệt" if data.get("approved") else "Đã từ chối"
            message = f"{result} · {message}"
            self.last_result_id = data.get("request_id")
            if self.request_id is None or self.last_result_id == self.request_id:
                self.request_status.setText(message)
                self.request_id = None
        try:
            moment = datetime.fromisoformat(frame.get("timestamp", "")).strftime("%d/%m %H:%M:%S")
        except (TypeError, ValueError):
            moment = "—"
        self.audit.appendleft((moment, title, message.replace("\n", " ")))
        set_rows(self.audit_table, list(self.audit))
        self.audit_empty.hide()
        if kind == "lock_countdown":
            self.start_countdown(data, message)
        elif self.tray:
            self.tray.notify(title, message)

    def start_countdown(self, data, message):
        grace = data.get("grace_sec", 60)
        if type(grace) not in (int, float) or not 0 <= grace < math.inf:
            grace = 60
        self.deadline = monotonic() + grace
        reason = LOCK_REASONS.get(data.get("reason"), data.get("reason") or "Chưa rõ")
        self.countdown_detail.setText(
            f"{message}\nLý do: {reason}\nCó thể dùng lại: {allowed_time(data.get('next_allowed_time'))}"
        )
        self.countdown.show()
        self.countdown.raise_()
        self.countdown_timer.start()
        self.update_countdown()

    def update_countdown(self):
        seconds = max(0, math.ceil(self.deadline - monotonic()))
        self.countdown_value.setText(duration(seconds))
        if seconds == 0:
            self.countdown_timer.stop()
            self.countdown.hide()
