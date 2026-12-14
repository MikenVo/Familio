"""Local UI simulation only. No sockets, policies or Agent commands."""
import os
import platform
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from time import monotonic

from PySide6.QtCore import QObject, Qt, QTimer, Signal

from .mock_parent_access import MockParentAccess
from .mock_records import Application, Notice, records

DAYS = ("Thứ Hai", "Thứ Ba", "Thứ Tư", "Thứ Năm", "Thứ Sáu", "Thứ Bảy", "Chủ Nhật")
# Half-open ranges in half-hour slots, Monday first.
WEEK = (((30, 34), (38, 40)),) * 5 + (((18, 22), (30, 34), (38, 40)),) * 2


@dataclass(frozen=True)
class Budget:
    name: str
    asset: str
    total: int | None
    used: int
    kind: str = "Danh mục"

    @property
    def remaining(self):
        if self.total is None:
            return None
        return max(0, self.total - self.used)

    @property
    def state(self):
        if self.total is None:
            return "normal"
        if not self.remaining:
            return "empty"
        return "warning" if self.remaining <= 300 else "normal"


@dataclass(frozen=True)
class DashboardSample:
    name: str = "Minh Anh"
    device: str = "Máy tính của em"
    system: str = "macOS" if platform.system() == "Darwin" else platform.system()
    version: str = "1.0.0"
    policy_version: str = "v12"
    quota: int = 7200
    weekend: int = 10800
    used: int = 2700
    week: tuple = WEEK
    budgets: tuple = (
        Budget("Học tập", "study", 1800, 1500),
        Budget("Video", "video", 2700, 900),
        Budget("Trò chơi", "game", 1800, 300),
    )
    active: str = "study"
    apps: tuple = (("OLM", "olm.vn", "study"), ("YouTube", "youtube.com", "video"),
                   ("Cờ vua", "chesskid.com", "game"))

    def daily_quota(self, now):
        return self.weekend if now.weekday() >= 5 else self.quota


def interval(start, end):
    def fmt(slot):
        return f"{slot // 2:02}:{slot % 2 * 30:02}"
    return f"{fmt(start)} – {fmt(end)}"


class MockAgentClient(QObject):
    is_live = False

    changed = Signal(int)
    minute_changed = Signal()
    state_changed = Signal()
    notices_changed = Signal()
    request_changed = Signal(str)
    warning = Signal(int)
    restriction_changed = Signal(str)
    alert_event = Signal(str, object)
    sync_status_changed = Signal(str)

    def __init__(self, sample, parent=None, now=datetime.now):
        super().__init__(parent)
        self.sample = sample
        self._now = now
        self.now = now()
        self.started = monotonic()
        self._reset_usage(min(sample.used, self.sample.daily_quota(self.now)))
        self.changes, self.notices = records(self.now, sample)
        self.unread = set(range(min(2, len(self.notices))))
        self.last_sync = self.now - timedelta(minutes=2)
        self.set_state(os.getenv("FAMILIO_DEMO_STATE", "ready"))
        self.extra_seconds = 0
        self.request_state = "idle"
        self.reason = ""
        self.requested_minutes = 15
        self.last_granted_minutes = 15
        self.last_error_message = ""
        self.policy_version = sample.policy_version
        self.demo_result = "pending"
        self.response_due = None
        self.restriction_override = None
        self.restriction = ""
        self.remaining = None
        self.tick()
        self.timer = QTimer(self)
        self.timer.setTimerType(Qt.PreciseTimer)
        self.timer.timeout.connect(self.tick)
        self.parent_access = MockParentAccess(self)
        self.timer.start(1000)

    @property
    def connected(self):
        return self.state not in ("error", "offline")

    @property
    def remaining_minutes(self):
        return (self.remaining + 59) // 60

    def _reset_usage(self, seconds):
        self.initial_used = seconds
        left = self.initial_used
        budgets = []
        for budget in self.sample.budgets:
            used = min(budget.used, left)
            budgets.append(replace(budget, used=used))
            left -= used
        self.initial_budgets = tuple(budgets)

    def tick(self):
        now = self._now()
        minute_changed = now.replace(second=0, microsecond=0) != self.now.replace(second=0, microsecond=0)
        previous = self.remaining
        new_day = now.date() != self.now.date()
        if new_day:
            previous = None
            self.extra_seconds = 0
            self.request_state = "idle"
            self.reason = ""
            self.response_due = None
            self.started = monotonic()
            self._reset_usage(0)
        self.now = now
        self.quota = self.sample.daily_quota(now) + self.extra_seconds
        elapsed = max(0, int(monotonic() - self.started))
        self.used = min(self.quota, self.initial_used + elapsed)
        self.remaining = self.quota - self.used
        # The active category consumes the same seconds, never adds to device quota.
        spent = max(0, self.used - self.initial_used)
        self.budgets = tuple(
            replace(b, used=min(b.total, b.used + spent)) if b.asset == self.sample.active else b
            for b in self.initial_budgets
        )
        old = self.restriction
        slot = now.hour * 2 + now.minute // 30
        in_schedule = any(start <= slot < end for start, end in self.sample.week[now.weekday()])
        self.restriction = self.restriction_override or ("" if in_schedule else "outside")
        # Scripted results use the same tick as the countdown.
        if self.response_due is not None and monotonic() >= self.response_due:
            self.resolve_request(self.demo_result)
        else:
            self.changed.emit(self.remaining)
        if new_day:
            self.request_changed.emit("idle")
        if old != self.restriction:
            self.restriction_changed.emit(self.restriction)
        if previous is not None and self.restriction not in ("break", "emergency"):
            # A delayed tick crossing multiple boundaries shows only the most urgent.
            for threshold in (0, 60, 300, 600):
                if previous > threshold >= self.remaining:
                    self.warning.emit(threshold)
                    break
        if minute_changed:
            self.minute_changed.emit()

    def request_extra(self, reason, minutes=15):
        if self.request_state == "pending":
            return
        self.reason = reason.strip()[:200]
        self.requested_minutes = max(5, min(120, int(minutes)))
        self.last_error_message = ""
        if self.state in ("error", "offline") or self.demo_result == "error":
            self.request_state = "error"
        else:
            self.request_state = "pending"
            if self.demo_result in ("approved", "rejected"):
                self.response_due = monotonic() + 3
        self.request_changed.emit(self.request_state)

    def force_sync(self):
        self.last_sync = self._now()
        self.state_changed.emit()
        self.sync_status_changed.emit("Đã đồng bộ dữ liệu mô phỏng.")

    def simulate_blocked_domain(self, domain="tiktok.com", category="social_media", message=None):
        msg = message or f"Trang web {domain} đã bị chặn theo chính sách bảo vệ của phụ huynh."
        payload = {
            "domain": domain,
            "reason": "blocked_category" if category else "blocked_domain",
            "category": category,
            "message": msg,
        }
        self.add_notice(Notice(f"Trang web {domain} bị chặn", msg, self.now, "globe"))
        self.alert_event.emit("blocked_domain", payload)

    def simulate_app_blocked(self, app_name="Solitaire.exe", reason="group_budget_exceeded", message=None):
        msg = message or f"Ứng dụng {app_name} đã bị đóng theo chính sách bảo vệ của phụ huynh."
        payload = {"app_name": app_name, "reason": reason, "message": msg}
        self.add_notice(Notice(f"Ứng dụng {app_name} bị đóng", msg, self.now, "shield"))
        self.alert_event.emit("app_blocked", payload)

    def simulate_lock_countdown(self, grace_sec=60, reason="quota_exceeded", next_allowed_time=None, message=None):
        msg = message or f"Đã hết thời gian sử dụng hôm nay. Máy sẽ tự động khóa sau {grace_sec} giây."
        payload = {
            "grace_sec": int(grace_sec),
            "reason": reason,
            "next_allowed_time": next_allowed_time,
            "message": msg,
        }
        self.add_notice(Notice("Máy sắp khóa", msg, self.now, "lock"))
        self.alert_event.emit("lock_countdown", payload)

    def resolve_request(self, result):
        """Apply a simulated response once. Only the local fixture owns the quota."""
        if self.request_state != "pending" or result not in ("approved", "rejected", "error"):
            return
        self.request_state = result
        self.response_due = None
        if result != "error":
            self.reason = ""
        if result == "approved":
            if self.remaining == 0:
                # Time spent waiting at zero must not consume the new allowance.
                self.started = monotonic()
                self.initial_used = self.used
                self.initial_budgets = self.budgets
            self.extra_seconds += 900
            self.quota += 900
            self.remaining = self.quota - self.used
        self.changed.emit(self.remaining)
        if result != "error":
            approved = result == "approved"
            notice = Notice("Yêu cầu thêm thời gian được duyệt" if approved else "Yêu cầu thêm thời gian bị từ chối",
                            "Bố mẹ đã đồng ý thêm 15 phút cho em." if approved else "Bố mẹ chưa thể đồng ý lần này.",
                            self.now, "check" if approved else "bell")
            self.add_notice(notice)
        self.request_changed.emit(result)

    def add_notice(self, notice):
        self.notices = (notice,) + self.notices
        self.unread = {index + 1 for index in self.unread} | {0}
        self.notices_changed.emit()

    def simulate_remaining(self, seconds):
        """Jump the mock clock forward or back for threshold tests."""
        if not 0 <= seconds <= self.quota:
            raise ValueError("Thời gian mô phỏng nằm ngoài hạn mức")
        self.started = monotonic()
        self._reset_usage(self.quota - seconds)
        self.remaining = seconds + 1
        self.tick()

    def simulate_restriction(self, state):
        same = self.restriction == state
        self.restriction_override = state
        self.tick()
        if same:
            self.restriction_changed.emit(state)

    def set_state(self, state):
        reconnecting = hasattr(self, "state") and not self.connected
        self.state = state if state in ("loading", "offline", "error", "empty") else "ready"
        if reconnecting and self.connected:
            self.last_sync = self._now()
        self.state_changed.emit()

    def mark_read(self, index=None):
        if self.state != "ready":
            return
        if index is None:
            self.unread.clear()
        else:
            self.unread.discard(index)
        self.notices_changed.emit()

    @property
    def unread_count(self):
        return len(self.unread) if self.state == "ready" else 0

    def applications(self):
        by_asset = {b.asset: b for b in self.budgets}
        apps = []
        for name, site, asset in self.sample.apps:
            budget = by_asset.get(asset)
            if budget and budget.used:
                apps.append(Application(name, site, budget.name, asset, budget.used))
        # The device timer may outlive the active category's separate budget.
        other = self.used - sum(a.seconds for a in apps)
        if other > 0:
            apps.append(Application("Ứng dụng khác", "", "Khác", "activity", other))
        return apps if self.used else []

    def slots(self):
        day = self.now.weekday()
        slot = self.now.hour * 2 + self.now.minute // 30
        current = "Ngoài khung giờ"
        for offset in range(8):
            for start, end in self.sample.week[(day + offset) % 7]:
                if not offset and start <= slot < end:
                    current = interval(start, end)
                elif offset or start > slot:
                    return current, offset, interval(start, end)
        return current, None, "Chưa có lịch tiếp theo"

    def next_text(self):
        _, offset, value = self.slots()
        if offset is None:
            return value
        date = self.now + timedelta(days=offset)
        prefix = "Hôm nay" if not offset else f"{DAYS[date.weekday()]} {date.day}/{date.month}"
        return f"{prefix}, {value}"
