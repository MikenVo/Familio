"""Live IPC V2 adapter bridging AgentClient (Named Pipe / TCP) to the Figma Child Dashboard."""

from __future__ import annotations

from datetime import datetime
import math
import platform
import socket
from typing import Any

from PySide6.QtCore import QObject, Qt, QTimer, Signal

from .mock_dashboard import Budget, DashboardSample
from .mock_parent_access import MockParentAccess
from .mock_records import Application, Change, Notice
from .pages.overview import GROUP_NAMES, LOCK_REASONS, allowed_time

_GROUP_ASSETS: dict[str, str] = {
    "study": "study",
    "creative": "video",
    "video": "video",
    "entertainment": "video",
    "games": "game",
    "game": "game",
}

_APP_BLOCK_REASONS: dict[str, str] = {
    "blacklist": "Ứng dụng nằm trong danh sách hạn chế của phụ huynh",
    "group_budget_exceeded": "Nhóm ứng dụng đã dùng hết thời gian cho phép hôm nay",
    "allowlist_not_permitted": "Ứng dụng không nằm trong danh sách được phép (Allowlist)",
}

_WEB_CATEGORY_LABELS: dict[str, str] = {
    "social_media": "Mạng xã hội",
    "inappropriate": "Nội dung không phù hợp",
    "games": "Trò chơi",
    "entertainment": "Giải trí",
    "education": "Giáo dục",
    "uncategorized": "Chưa phân loại",
}


class LiveDashboardClient(QObject):
    """Reactive view-model over AgentClient matching DashboardWindow's interface 100%."""

    is_live = True

    changed = Signal(int)
    minute_changed = Signal()
    state_changed = Signal()
    notices_changed = Signal()
    request_changed = Signal(str)
    warning = Signal(int)
    restriction_changed = Signal(str)
    alert_event = Signal(str, object)
    sync_status_changed = Signal(str)
    enroll_finished = Signal(bool, object)

    def __init__(self, ipc_client, parent=None, now=datetime.now):
        super().__init__(parent)
        self.ipc = ipc_client
        self._now = now
        self.now = now()
        self.sample = DashboardSample(
            name="em",
            device=socket.gethostname() or "Máy tính của em",
            system=f"{platform.system()} {platform.release()}".strip(),
            version="1.0.0",
            policy_version="—",
            quota=0,
            weekend=0,
            used=0,
            budgets=(),
            apps=(),
        )
        self.policy_version = "—"
        self.quota = 0
        self.used = 0
        self.remaining = 0
        self.budgets: tuple[Budget, ...] = ()
        self._active_apps: list[str] = []
        self.changes: tuple[Change, ...] = ()
        self.notices: tuple[Notice, ...] = ()
        self.unread: set[int] = set()
        self.last_sync = self.now
        self.state = "loading"
        self._ipc_connected = False
        self.is_counting = False
        self.is_idle = False
        self.is_locked_screen = False
        self.fail_open_active = False
        self.lock_active = False
        self.lock_remaining_sec = 0.0
        self.lock_reason = ""
        self.next_allowed_time: str | None = None
        self.restriction = ""

        self.request_state = "idle"
        self.reason = ""
        self.requested_minutes = 15
        self.last_granted_minutes = 15
        self.last_error_message = ""
        self._pending_request_id: str | None = None
        self._last_result_id: str | None = None
        self._sync_busy = False
        self._enroll_busy = False
        self.revoked = False

        self.timer = QTimer(self)
        self.timer.setTimerType(Qt.PreciseTimer)
        self.timer.timeout.connect(self.tick)
        self.parent_access = MockParentAccess(self)
        self.timer.start(1000)

        self.ipc.connection_changed.connect(self._on_connection)
        self.ipc.response.connect(self._on_response)
        self.ipc.event_received.connect(self._on_event)

    def start(self):
        self.ipc.start()

    def close(self):
        self.timer.stop()
        self.ipc.close()

    @property
    def connected(self) -> bool:
        return self._ipc_connected and self.state not in ("error", "offline")

    @property
    def remaining_minutes(self) -> int:
        return (max(0, int(self.remaining)) + 59) // 60

    @property
    def unread_count(self) -> int:
        return len(self.unread) if self.state == "ready" else 0

    def tick(self):
        now = self._now()
        minute_changed = now.replace(second=0, microsecond=0) != self.now.replace(second=0, microsecond=0)
        self.now = now
        if minute_changed:
            self.minute_changed.emit()

    def set_state(self, state: str):
        if state == "ready" and not self._ipc_connected:
            self.state = "loading"
            self.state_changed.emit()
            return
        if state == "ready" and self._ipc_connected:
            self.force_sync()
        self.state = state if state in ("loading", "offline", "error", "empty") else "ready"
        self.state_changed.emit()

    def _on_connection(self, is_connected: bool):
        self._ipc_connected = bool(is_connected)
        if not is_connected:
            self.state = "offline"
            self._sync_busy = False
            self._enroll_busy = False
            self.state_changed.emit()
        else:
            self.last_sync = self._now()
            self.state = "ready"
            self.state_changed.emit()

    def _on_response(self, action: str, frame: dict[str, Any]):
        ok = bool(frame.get("ok"))
        body = frame.get("payload") if ok else frame.get("error")
        if not isinstance(body, dict):
            body = {}

        if action == "get_status":
            if ok:
                self._apply_status(body)
            elif self._ipc_connected:
                self.state = "error"
                self.state_changed.emit()
            return

        if action == "request_extra_time":
            if ok:
                req_id = body.get("request_id")
                if not req_id or self._last_result_id != req_id:
                    self._pending_request_id = req_id
                    self.request_state = "pending"
                    self.last_error_message = ""
                    self.request_changed.emit("pending")
            else:
                self.request_state = "error"
                self.last_error_message = str(
                    body.get("message") or "Không thể gửi yêu cầu xin thêm giờ."
                )
                self.request_changed.emit("error")
            return

        if action == "force_sync":
            self._sync_busy = False
            msg = str(body.get("message") or ("Đã đồng bộ chính sách." if ok else "Không thể đồng bộ."))
            if ok:
                ver = body.get("policy_version")
                if ver is not None:
                    self.policy_version = f"v{ver}"
                self.last_sync = self._now()
                self.state_changed.emit()
            self.sync_status_changed.emit(msg)
            return

        if action == "enroll":
            self._enroll_busy = False
            if ok:
                self.revoked = False
                dev_id = str(body.get("device_id") or "—")
                when = self._now()
                self.add_notice(
                    Notice(
                        "Ghép đôi thiết bị thành công",
                        str(body.get("message") or f"Thiết bị đã kích hoạt ({dev_id})."),
                        when,
                        "check",
                    )
                )
                self._add_change(
                    Change("Thiết bị", "Ghép đôi thiết bị", "Phụ huynh", when, "—", "Chưa ghép đôi", dev_id)
                )
                self.enroll_finished.emit(True, dict(body))
            else:
                self.enroll_finished.emit(
                    False,
                    {
                        "code": str(body.get("code") or "INTERNAL_ERROR"),
                        "message": str(body.get("message") or "Ghép đôi thiết bị thất bại."),
                    },
                )

    def _apply_status(self, data: dict[str, Any]):
        self.now = self._now()
        self.last_sync = self.now
        was_ready = self.state == "ready"
        self.state = "ready"

        quota_sec = max(0, int(round(float(data.get("daily_quota_sec") or 0))))
        used_sec = max(0, int(round(float(data.get("quota_used_sec") or 0))))
        rem_raw = data.get("quota_remaining_sec")
        rem_sec = (
            max(0, int(round(float(rem_raw))))
            if rem_raw is not None
            else max(0, quota_sec - used_sec)
        )
        self.quota = quota_sec
        self.used = used_sec
        self.remaining = rem_sec
        self.is_counting = bool(data.get("is_counting", False))
        self.is_idle = bool(data.get("is_idle", False))
        self.is_locked_screen = bool(data.get("is_locked_screen", False))
        self.fail_open_active = bool(data.get("fail_open_active", False))
        self.lock_active = bool(data.get("lock_active", False))
        raw_lock_rem = data.get("lock_remaining_sec")
        self.lock_remaining_sec = (
            float(raw_lock_rem)
            if isinstance(raw_lock_rem, (int, float)) and not isinstance(raw_lock_rem, bool) and math.isfinite(raw_lock_rem)
            else 0.0
        )
        self.lock_reason = str(data.get("lock_reason") or "")
        self.next_allowed_time = data.get("next_allowed_time")

        groups = data.get("group_usage")
        parsed_budgets: list[Budget] = []
        if isinstance(groups, dict):
            for key, stats in groups.items():
                if not isinstance(stats, dict):
                    continue
                lim_raw = stats.get("limit_sec")
                limit_sec = None if lim_raw is None else max(0, int(round(float(lim_raw))))
                g_used = max(0, int(round(float(stats.get("used_sec") or 0))))
                label_name = GROUP_NAMES.get(str(key), str(key))
                asset = _GROUP_ASSETS.get(str(key).lower(), "study")
                parsed_budgets.append(Budget(label_name, asset, limit_sec, g_used))
        self.budgets = tuple(parsed_budgets)

        apps = data.get("active_monitored_apps")
        self._active_apps = [str(a) for a in apps if isinstance(a, str)] if isinstance(apps, list) else []

        old_restriction = self.restriction
        if self.fail_open_active:
            self.restriction = "break"
        elif self.lock_active:
            if self.lock_reason in ("outside_schedule", "schedule_restricted"):
                self.restriction = "outside"
            elif self.lock_reason and self.lock_reason != "quota_exceeded":
                self.restriction = "emergency"
            else:
                self.restriction = ""
        else:
            self.restriction = ""

        if not was_ready:
            self.state_changed.emit()
        self.changed.emit(self.remaining)
        if old_restriction != self.restriction:
            self.restriction_changed.emit(self.restriction)

    def _on_event(self, frame: dict[str, Any]):
        kind = frame.get("type")
        data = frame.get("payload")
        if not isinstance(kind, str) or not isinstance(data, dict):
            return
        try:
            ts_str = frame.get("timestamp")
            when = datetime.fromisoformat(ts_str).replace(tzinfo=None) if isinstance(ts_str, str) else self._now()
        except ValueError:
            when = self._now()

        if kind == "quota_warning":
            rem_min = int(data.get("remaining_min") or 0)
            threshold = rem_min * 60 if rem_min in (10, 5, 1) else (0 if rem_min <= 0 else 60)
            self.warning.emit(threshold)
            return

        if kind == "lock_countdown":
            msg = str(data.get("message") or "Máy sắp tự động khóa.")
            self.add_notice(Notice("Máy sắp khóa", msg, when, "lock"))
            self.alert_event.emit("lock_countdown", dict(data))
            return

        if kind == "group_warning":
            msg = str(data.get("message") or "Nhóm ứng dụng sắp hết hạn mức hôm nay.")
            self.add_notice(Notice("Sắp hết hạn mức nhóm", msg, when, "time_active"))
            self.alert_event.emit("group_warning", dict(data))
            return

        if kind == "app_blocked":
            app_name = str(data.get("app_name") or "Ứng dụng")
            reason_code = str(data.get("reason") or "blacklist")
            reason_vi = _APP_BLOCK_REASONS.get(reason_code, reason_code)
            msg = str(data.get("message") or f"{app_name} đã bị đóng ({reason_vi}).")
            self.add_notice(Notice(f"Ứng dụng {app_name} bị đóng", msg, when, "shield"))
            self.alert_event.emit("app_blocked", {**data, "reason_text": reason_vi})
            return

        if kind in ("blocked_domain", "domain_blocked"):
            domain = str(data.get("domain") or data.get("subject") or "trang web")
            category = data.get("category")
            cat_vi = _WEB_CATEGORY_LABELS.get(str(category or "").lower(), str(category or ""))
            msg = str(data.get("message") or f"Trang web {domain} đã bị chặn theo chính sách bảo vệ.")
            self.add_notice(Notice(f"Trang web {domain} bị chặn", msg, when, "globe"))
            self.alert_event.emit(
                "blocked_domain",
                {**data, "domain": domain, "category_label": cat_vi},
            )
            return

        if kind == "extra_time_result":
            approved = bool(data.get("approved"))
            granted = int(data.get("granted_minutes") or 0)
            msg = str(
                data.get("message")
                or (
                    f"Bố mẹ đã đồng ý thêm {granted} phút cho em."
                    if approved
                    else "Bố mẹ chưa thể đồng ý yêu cầu lần này."
                )
            )
            self._last_result_id = data.get("request_id")
            self._pending_request_id = None
            self.last_granted_minutes = granted if approved else 0
            self.reason = ""
            self.request_state = "approved" if approved else "rejected"
            self.add_notice(
                Notice(
                    "Yêu cầu thêm thời gian được duyệt" if approved else "Yêu cầu thêm thời gian bị từ chối",
                    msg,
                    when,
                    "check" if approved else "bell",
                )
            )
            self._add_change(
                Change(
                    "Xin giờ",
                    "Yêu cầu thêm thời gian",
                    "Phụ huynh",
                    when,
                    "—",
                    "Đang chờ",
                    f"Duyệt +{granted} phút" if approved else "Từ chối",
                )
            )
            self.request_changed.emit(self.request_state)
            return

        if kind == "policy_updated":
            ver = data.get("policy_version")
            prev = self.policy_version
            if ver is not None:
                self.policy_version = f"v{ver}"
            msg = str(data.get("message") or f"Chính sách đã được cập nhật ({self.policy_version}).")
            self.add_notice(Notice("Chính sách đã cập nhật", msg, when, "time_active"))
            self._add_change(
                Change("Hạn mức", "Cập nhật chính sách", "Phụ huynh", when, "—", prev, self.policy_version)
            )
            self.state_changed.emit()
            return

        if kind == "device_revoked":
            self.revoked = True
            msg = str(
                data.get("message")
                or "Thiết bị đã bị phụ huynh thu hồi khỏi tài khoản. Vui lòng ghép đôi lại bằng mã mới."
            )
            self.add_notice(Notice("Thiết bị đã bị thu hồi", msg, when, "shield"))
            self._add_change(
                Change("Thiết bị", "Thu hồi thiết bị", "Phụ huynh", when, "—", "Đang kích hoạt", "Đã thu hồi")
            )
            self.alert_event.emit("device_revoked", dict(data))
            self.state_changed.emit()

    def request_extra(self, reason: str, minutes: int = 15):
        if self.request_state == "pending":
            return
        self.reason = reason.strip()[:200]
        self.requested_minutes = max(5, min(120, int(minutes)))
        sent = self.ipc.request(
            "request_extra_time",
            {"requested_minutes": self.requested_minutes, "reason": self.reason},
        )
        if not sent:
            self.request_state = "error"
            self.last_error_message = "Đang kết nối dịch vụ bảo vệ. Vui lòng thử lại sau."
            self.request_changed.emit("error")

    def force_sync(self) -> bool:
        if self._sync_busy:
            return False
        sent = self.ipc.request("force_sync")
        if sent:
            self._sync_busy = True
            self.sync_status_changed.emit("Đang đồng bộ chính sách…")
        else:
            self.sync_status_changed.emit("Đang kết nối dịch vụ bảo vệ…")
        return sent

    def enroll(self, server_url: str, enroll_code: str) -> bool:
        """Gửi lệnh ghép đôi thiết bị qua IPC V2 để tiến trình Agent trực tiếp ghi DPAPI và nạp nóng phiên."""
        if self._enroll_busy:
            return False
        sent = self.ipc.request(
            "enroll",
            {"server_url": str(server_url).strip().rstrip("/"), "enroll_code": str(enroll_code).strip()},
        )
        if sent:
            self._enroll_busy = True
            return True
        self.enroll_finished.emit(
            False,
            {
                "code": "DISCONNECTED",
                "message": "Chưa kết nối tới dịch vụ bảo vệ Familio Agent. Vui lòng khởi chạy Agent rồi thử lại.",
            },
        )
        return False

    def add_notice(self, notice: Notice):
        self.notices = (notice,) + self.notices
        self.unread = {index + 1 for index in self.unread} | {0}
        self.notices_changed.emit()

    def _add_change(self, change: Change):
        self.changes = (change,) + self.changes
        self.state_changed.emit()

    def mark_read(self, index=None):
        if self.state != "ready":
            return
        if index is None:
            self.unread.clear()
        else:
            self.unread.discard(index)
        self.notices_changed.emit()

    def applications(self) -> list[Application]:
        apps: list[Application] = []
        for name in self._active_apps:
            apps.append(Application(name, "", "Đang theo dõi", "activity", 0))
        if not apps and self.budgets:
            for b in self.budgets:
                if b.used > 0:
                    apps.append(Application(b.name, "", b.name, b.asset, b.used))
        return apps

    def slots(self):
        if not self._ipc_connected:
            return "Đang kết nối dịch vụ bảo vệ...", None, "Chưa có dữ liệu"
        if self.lock_active:
            reason = LOCK_REASONS.get(self.lock_reason, "Thiết bị đang khóa")
            return reason, 0, self.next_text()
        if self.fail_open_active:
            return "Tạm nới hạn chế (ngoại tuyến > 4 ngày)", None, "Theo lịch phụ huynh"
        if self.is_idle:
            return "Đang nghỉ (không thao tác)", None, "Tiếp tục khi thao tác lại"
        if self.is_counting:
            return "Đang tính thời gian sử dụng", None, "Theo lịch của phụ huynh"
        return "Đang tạm dừng tính giờ", None, "Theo lịch của phụ huynh"

    def next_text(self) -> str:
        if self.next_allowed_time:
            return allowed_time(self.next_allowed_time)
        return "Theo lịch của phụ huynh"
