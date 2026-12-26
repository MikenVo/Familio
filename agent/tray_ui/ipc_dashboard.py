"""Live IPC V2 adapter bridging AgentClient (Named Pipe / TCP) to the Figma Child Dashboard."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
import json
import math
import platform
import socket
from time import monotonic, time as wall_time
from typing import Any

from PySide6.QtCore import QObject, Qt, QTimer, Signal

from agent.utils.os_info import detect_os_display_name

from .mock_dashboard import Budget, DashboardSample
from .mock_records import Application, Change, Notice
from .pages.overview import GROUP_NAMES, LOCK_REASONS, allowed_time
from .services.eye_care import EyeCareTracker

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
    "allowlist_not_permitted": "Ứng dụng không nằm trong danh sách được phép (Danh sách cho phép)",
}

_WEB_CATEGORY_LABELS: dict[str, str] = {
    "social_media": "Mạng xã hội",
    "inappropriate": "Nội dung không phù hợp",
    "games": "Trò chơi",
    "entertainment": "Giải trí",
    "education": "Giáo dục",
    "uncategorized": "Chưa phân loại",
}

_AUDIT_ACTION_LABELS: dict[str, tuple[str, str]] = {
    "UPDATE_POLICY": ("Hạn mức", "Cập nhật cài đặt sử dụng"),
    "DECIDE_UNLOCK_REQUEST": ("Xin giờ", "Phản hồi yêu cầu thêm thời gian"),
    "DISPATCH_COMMAND": ("Thiết bị", "Điều khiển thiết bị từ xa"),
    "ADMIN_DISPATCH": ("Thiết bị", "Điều khiển thiết bị"),
    "CREATE_ENROLL_CODE": ("Thiết bị", "Tạo mã ghép đôi thiết bị"),
    "REVOKE_DEVICE": ("Thiết bị", "Gỡ liên kết thiết bị"),
    "WIPE_CHILD_DATA": ("Dữ liệu", "Xóa lịch sử hoạt động"),
    "CLOCK_SKEW_DETECTED": ("Bảo mật", "Phát hiện thay đổi giờ hệ thống"),
    "PARENT_VERIFY_DEVICE": ("Bảo mật", "Xác thực bố mẹ trên thiết bị"),
    "PARENT_VERIFY_FAILED": ("Bảo mật", "Nhập sai mật khẩu bố mẹ"),
    "UNINSTALL_REQUESTED": ("Bảo mật", "Xác thực gỡ cài đặt Familio"),
    "CREATE_CHILD": ("Hồ sơ", "Tạo hồ sơ"),
    "UPDATE_CHILD": ("Hồ sơ", "Đổi tên hồ sơ"),
    "DELETE_CHILD": ("Hồ sơ", "Xóa hồ sơ"),
    "UPDATE_DEVICE": ("Thiết bị", "Đổi tên thiết bị"),
    "START_PAUSE": ("Tạm nghỉ", "Bật chế độ tạm nghỉ"),
    "END_PAUSE": ("Tạm nghỉ", "Kết thúc chế độ tạm nghỉ"),
    "CREATE_REWARD_TASK": ("Thưởng giờ", "Tạo nhiệm vụ thưởng giờ"),
    "CHILD_DONE_REWARD_TASK": ("Thưởng giờ", "Em báo đã hoàn thành nhiệm vụ"),
    "COMPLETE_REWARD_TASK": ("Thưởng giờ", "Hoàn thành nhiệm vụ & thưởng giờ"),
    "DELETE_REWARD_TASK": ("Thưởng giờ", "Xóa nhiệm vụ thưởng giờ"),
}


def _summarize_json_field(raw: Any) -> str:
    if raw is None or raw == "":
        return "—"
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return "—"
        try:
            parsed = json.loads(text)
        except ValueError:
            return text[:80]
    else:
        parsed = raw
    if isinstance(parsed, dict):
        if "policy_version" in parsed:
            ver = parsed.get("policy_version")
            dq = parsed.get("daily_quota_min")
            if isinstance(dq, dict):
                return f"v{ver} ({dq.get('weekday', '?')}p / {dq.get('weekend', '?')}p)"
            return f"Phiên bản v{ver}"
        if "status" in parsed and "granted_minutes" in parsed:
            st = parsed.get("status")
            mins = parsed.get("granted_minutes")
            return f"{st} (+{mins} phút)" if mins else str(st)
        if "type" in parsed:
            return str(parsed.get("type"))
        parts = [f"{k}={v}" for k, v in list(parsed.items())[:3]]
        return ", ".join(parts)[:80] or "—"
    return str(parsed)[:80]


class LiveParentAccess(QObject):
    """Real parent password verification & uninstall flow routed through Agent IPC -> OGK-Server."""

    is_live = True
    updated = Signal()
    uninstall_event = Signal(str)
    quit_authorized = Signal()
    minimum = 10
    limit = 5
    lock_seconds = 15 * 60

    def __init__(self, client: "LiveDashboardClient"):
        super().__init__(client)
        self.client = client
        self.state = "idle"
        self.purpose: str | None = None
        self.attempts_left = self.limit
        self.deadline: float | None = None
        self.seconds_left = 0
        self.last_message = ""
        self._verified_password: str | None = None
        self._pending_confirm = False
        client.timer.timeout.connect(self.refresh)
        client.state_changed.connect(self.connection_changed)

    def _set(self, state: str, message: str = ""):
        self.state = state
        self.last_message = message
        self.updated.emit()

    def refresh(self):
        if self.deadline is None:
            return
        seconds = max(0, math.ceil(self.deadline - monotonic()))
        if seconds == self.seconds_left:
            return
        self.seconds_left = seconds
        if not seconds:
            self.deadline = None
            self.attempts_left = self.limit
            if self.state == "locked":
                self._set("prompt" if self.client.connected else "offline")
        elif self.state == "locked":
            self.updated.emit()

    def connection_changed(self):
        if not self.client.connected and self.state in ("prompt", "wrong", "confirm", "verifying"):
            self._verified_password = None
            self._pending_confirm = False
            self._set("offline", "Không thể kết nối lúc này. Vui lòng thử lại sau.")

    def begin(self, purpose: str):
        if purpose not in ("manage", "uninstall", "quit"):
            raise ValueError("Thao tác không hợp lệ")
        self.refresh()
        self.purpose = purpose
        self._verified_password = None
        self._pending_confirm = False
        if not self.client.connected:
            self._set("offline", "Không thể kết nối lúc này. Vui lòng thử lại sau.")
        else:
            self._set("locked" if self.deadline is not None else "prompt")

    def submit(self, password: str):
        if self.state not in ("prompt", "wrong"):
            return
        if not self.client.connected:
            self._set("offline", "Không thể kết nối lúc này. Vui lòng thử lại sau.")
            return
        if not password or len(password) < self.minimum:
            self._set("wrong", f"Mật khẩu phải có ít nhất {self.minimum} ký tự.")
            return
        self._verified_password = password if self.purpose == "uninstall" else None
        self._pending_confirm = False
        self._set("verifying", "Đang kiểm tra mật khẩu…")
        ipc_purpose = "uninstall" if self.purpose == "uninstall" else "manage"
        sent = self.client.ipc.request(
            "verify_parent_password",
            {
                "password": password,
                "purpose": ipc_purpose,
                "confirm_uninstall": False,
            },
        )
        if not sent:
            self._verified_password = None
            self._set("offline", "Không thể kết nối lúc này. Vui lòng thử lại sau.")

    def confirm_uninstall(self):
        if self.state != "confirm" or self.purpose != "uninstall":
            return
        if not self.client.connected or not self._verified_password:
            self._verified_password = None
            self._set("offline", "Phiên xác thực đã hết. Vui lòng thử lại.")
            return
        pwd = self._verified_password
        self._verified_password = None
        self._pending_confirm = True
        self._set("verifying", "Đang xác nhận gỡ cài đặt và khôi phục cài đặt mạng…")
        sent = self.client.ipc.request(
            "verify_parent_password",
            {
                "password": pwd,
                "purpose": "uninstall",
                "confirm_uninstall": True,
            },
        )
        if not sent:
            self._pending_confirm = False
            self._set("failure", "Không thể kết nối lúc này. Vui lòng thử lại sau.")

    def handle_ipc_response(self, ok: bool, body: dict[str, Any]):
        if self.state != "verifying":
            return
        if ok:
            self.attempts_left = self.limit
            self.deadline = None
            self.seconds_left = 0
            if self._pending_confirm:
                self._pending_confirm = False
                self._verified_password = None
                self._set("success", "Đã xác thực gỡ cài đặt, ghi nhật ký máy chủ và khôi phục cài đặt mạng.")
                self.client.refresh_records()
                self.uninstall_event.emit("success")
            elif self.purpose == "uninstall":
                self._set("confirm")
            elif self.purpose == "quit":
                self._verified_password = None
                self._set("authenticated", "Đã xác thực mật khẩu bố mẹ. Đang thoát ứng dụng…")
                self.quit_authorized.emit()
            else:
                self._verified_password = None
                self._set("authenticated", "Đã xác thực mật khẩu phụ huynh thật và ghi nhật ký.")
                self.client.refresh_records()
            return

        self._verified_password = None
        was_confirm = self._pending_confirm
        self._pending_confirm = False
        code = str(body.get("code") or "INVALID_CREDENTIALS")
        msg = str(body.get("message") or "Xác thực thất bại.")
        if code in ("SERVER_UNREACHABLE", "DISCONNECTED"):
            self._set("failure" if was_confirm else "offline", msg)
            if was_confirm:
                self.uninstall_event.emit("failure")
            return
        if code == "ACCOUNT_LOCKED":
            retry = max(1, int(body.get("retry_after") or self.lock_seconds))
            self.attempts_left = 0
            self.deadline = monotonic() + retry
            self.seconds_left = retry
            self._set("locked", msg)
            return
        if "attempts_left" in body:
            self.attempts_left = max(0, int(body["attempts_left"]))
        else:
            self.attempts_left = max(0, self.attempts_left - 1)
        if self.attempts_left <= 0:
            self.deadline = monotonic() + self.lock_seconds
            self.seconds_left = self.lock_seconds
            self._set("locked", msg)
        else:
            self._set("wrong", msg)

    def cancel(self):
        self._verified_password = None
        self._pending_confirm = False
        if self.state == "confirm":
            self._set("cancelled")
            self.uninstall_event.emit("cancelled")
        else:
            self.finish()

    def finish(self):
        self._verified_password = None
        self._pending_confirm = False
        self.purpose = None
        self.state = "idle"
        self.last_message = ""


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
    notify_tray = Signal(str, str)
    eye_care_reminder = Signal()
    eye_care_dismiss = Signal()
    tasks_changed = Signal()

    def __init__(self, ipc_client, parent=None, now=datetime.now):
        super().__init__(parent)
        self.ipc = ipc_client
        self._now = now
        self.now = now()
        self.sample = DashboardSample(
            name="em",
            device=socket.gethostname() or "Máy tính của em",
            system=detect_os_display_name(include_details=False),
            version="1.0.0",
            policy_version="—",
            quota=0,
            weekend=0,
            used=0,
            week=((),) * 7,
            budgets=(),
            apps=(),
        )
        self.paired: bool = False
        self.has_policy: bool = False
        self.reward_tasks: list[dict[str, Any]] = []
        self.reward_tasks_error: str = ""
        self.policy_version = "—"
        self.quota = 0
        self.weekday_quota_sec = 0
        self.weekend_quota_sec = 0
        self.weekly_schedule: list[list[int]] | None = None
        self.used = 0
        self.remaining = 0
        self.budgets: tuple[Budget, ...] = ()
        self._active_apps: list[str] = []
        self._today_apps: list[dict[str, Any]] = []
        self._today_domains: list[dict[str, Any]] = []
        self._server_changes: tuple[Change, ...] = ()
        self._local_changes: tuple[Change, ...] = ()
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
        self.pause_active = False
        self.pause_until = 0
        self.pause_remaining_sec = 0
        self.child_name = ""
        self.device_display_name = socket.gethostname() or "Máy tính của em"
        self.lock_active = False
        self.lock_remaining_sec = 0.0
        self.lock_reason = ""
        self.next_allowed_time: str | None = None
        self.restriction = ""
        self.eye_care = EyeCareTracker()
        self._last_eye_tick_mono = monotonic()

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
        self._last_records_poll_mono = 0.0

        self.timer = QTimer(self)
        self.timer.setTimerType(Qt.PreciseTimer)
        self.timer.timeout.connect(self.tick)
        self.realtime_timer = QTimer(self)
        self.realtime_timer.setInterval(3000)
        self.realtime_timer.timeout.connect(self.refresh_realtime_now)
        self._window_visible = False
        self.parent_access = LiveParentAccess(self)
        self.timer.start(1000)

        self.ipc.connection_changed.connect(self._on_connection)
        self.ipc.response.connect(self._on_response)
        self.ipc.event_received.connect(self._on_event)

    def start(self):
        self.ipc.start()

    def close(self):
        self.realtime_timer.stop()
        self.timer.stop()
        self.ipc.close()

    def set_window_visible(self, visible: bool) -> None:
        flag = bool(visible)
        self._window_visible = flag
        if flag:
            if not self.realtime_timer.isActive():
                self.realtime_timer.start()
            self.refresh_realtime_now()
        else:
            self.realtime_timer.stop()

    def refresh_realtime_now(self) -> None:
        """Làm mới ngay trạng thái thời gian, ngân sách và hoạt động trong ngày (mỗi 3 giây khi cửa sổ mở)."""
        if not self._ipc_connected:
            return
        self.ipc.request("get_status", {})
        self.ipc.request("get_today_activity", {})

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

        # Cập nhật đếm ngược chế độ tạm nghỉ (F4 Bonus)
        if self.pause_until > 0:
            rem = max(0, int(self.pause_until - wall_time()))
            self.pause_remaining_sec = rem
            if rem <= 0 and self.pause_active:
                self.pause_active = False
                self.pause_until = 0
                if not self.fail_open_active and self.restriction == "break":
                    self.restriction = ""
                    self.restriction_changed.emit("")
                self.changed.emit(self.remaining)
            elif self.pause_active:
                self.changed.emit(self.remaining)

        # Bộ đếm nhắc nghỉ mắt 20-20-20 (F3)
        now_m = monotonic()
        dt = max(0.0, now_m - self._last_eye_tick_mono)
        self._last_eye_tick_mono = now_m
        locked_now = bool(self.lock_active or self.is_locked_screen)
        paused_now = bool(self.pause_active or self.restriction == "break")
        if locked_now or self.is_idle or paused_now:
            self.eye_care_dismiss.emit()
        should_remind = self.eye_care.tick(
            dt,
            is_active=bool(self.paired and self._ipc_connected and self.state == "ready" and self.is_counting),
            is_locked=locked_now,
            is_idle=bool(self.is_idle),
            is_paused=paused_now,
        )
        if should_remind:
            self.add_notice(
                Notice(
                    "Nhắc nghỉ mắt 20-20-20",
                    "Em đã dùng máy liên tục 20 phút. Hãy nhìn ra xa ~6 mét trong 20 giây nhé!",
                    self.now,
                    "time_active",
                )
            )
            self.eye_care_reminder.emit()

        if self._ipc_connected and (now_m - self._last_records_poll_mono) >= 15.0:
            self.refresh_records()

    def refresh_records(self):
        if not self._ipc_connected:
            return
        self._last_records_poll_mono = monotonic()
        self.ipc.request("get_today_activity", {})
        self.ipc.request("get_audit_logs", {"limit": 50})
        if self.paired:
            self.ipc.request("get_reward_tasks", {})

    def refresh_reward_tasks(self):
        if not self._ipc_connected:
            self.reward_tasks_error = "Không thể kết nối lúc này. Vui lòng thử lại sau."
            self.tasks_changed.emit()
            return
        if not self.paired:
            self.reward_tasks = []
            self.reward_tasks_error = "Thiết bị chưa được ghép đôi."
            self.tasks_changed.emit()
            return
        self.reward_tasks_error = ""
        sent = self.ipc.request("get_reward_tasks", {})
        if not sent:
            self.reward_tasks_error = "Không thể kết nối lúc này. Vui lòng thử lại sau."
            self.tasks_changed.emit()

    def mark_task_done(self, task_id: int) -> bool:
        if not (self._ipc_connected and self.paired):
            return False
        tid = int(task_id)
        for item in self.reward_tasks:
            if int(item.get("task_id") or 0) == tid and str(item.get("status") or "").upper() == "PENDING":
                item["status"] = "CHILD_DONE"
        self.tasks_changed.emit()
        return self.ipc.request("mark_reward_task_done", {"task_id": tid})

    def set_state(self, state: str):
        if state == "ready" and not self._ipc_connected:
            self.state = "loading"
            self.state_changed.emit()
            return
        if state == "ready" and self._ipc_connected:
            self.force_sync()
            self.refresh_records()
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
            self.refresh_records()

    def _rebuild_changes(self):
        merged = list(self._local_changes) + list(self._server_changes)
        merged.sort(key=lambda c: c.when, reverse=True)
        self.changes = tuple(merged[:80])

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

        if action == "get_today_activity":
            if ok:
                ver = body.get("policy_version")
                if ver is not None and int(ver) > 0:
                    self.policy_version = f"v{int(ver)}"
                dq = body.get("daily_quota_min")
                if isinstance(dq, dict):
                    self.weekday_quota_sec = max(0, int(dq.get("weekday") or 0) * 60)
                    self.weekend_quota_sec = max(0, int(dq.get("weekend") or 0) * 60)
                sched = body.get("weekly_schedule")
                if isinstance(sched, list) and len(sched) == 7:
                    self.weekly_schedule = sched
                apps = body.get("apps")
                if isinstance(apps, list):
                    self._today_apps = [a for a in apps if isinstance(a, dict)]
                domains = body.get("domains")
                if isinstance(domains, list):
                    self._today_domains = [d for d in domains if isinstance(d, dict)]
                self.state_changed.emit()
                self.changed.emit(self.remaining)
            return

        if action == "get_audit_logs":
            if ok:
                raw_logs = body.get("audit_logs")
                if isinstance(raw_logs, list):
                    parsed: list[Change] = []
                    for item in raw_logs:
                        if not isinstance(item, dict):
                            continue
                        act_code = str(item.get("action") or "")
                        kind, act_label = _AUDIT_ACTION_LABELS.get(act_code, ("Hệ thống", act_code or "Thay đổi"))
                        actor = str(item.get("actor_name") or item.get("actor_role") or "Phụ huynh")
                        ts_val = int(item.get("created_at") or 0)
                        when = datetime.fromtimestamp(ts_val) if ts_val > 0 else self._now()
                        before = _summarize_json_field(item.get("old_value_json"))
                        after = _summarize_json_field(item.get("new_value_json"))
                        parsed.append(Change(kind, act_label, actor, when, "—", before, after))
                    self._server_changes = tuple(parsed)
                    self._rebuild_changes()
                    self.state_changed.emit()
            return

        if action == "get_reward_tasks":
            if ok:
                raw_tasks = body.get("tasks")
                if isinstance(raw_tasks, list):
                    self.reward_tasks = [dict(t) for t in raw_tasks if isinstance(t, dict)]
                    self.reward_tasks_error = ""
                else:
                    self.reward_tasks_error = "Dữ liệu nhiệm vụ trả về không hợp lệ."
            else:
                self.reward_tasks_error = str(
                    body.get("message") or "Không thể tải danh sách nhiệm vụ từ máy chủ."
                )
            self.tasks_changed.emit()
            return

        if action == "mark_reward_task_done":
            if ok:
                self.reward_tasks_error = ""
                tid = int(body.get("task_id") or 0)
                for item in self.reward_tasks:
                    if int(item.get("task_id") or 0) == tid:
                        item["status"] = str(body.get("status") or "CHILD_DONE")
                self.tasks_changed.emit()
                self.refresh_reward_tasks()
            else:
                self.reward_tasks_error = str(
                    body.get("message") or "Không thể báo hoàn thành nhiệm vụ."
                )
                self.tasks_changed.emit()
                self.refresh_reward_tasks()
            return

        if action == "verify_parent_password":
            self.parent_access.handle_ipc_response(ok, body)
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
            msg = str(body.get("message") or ("Đã cập nhật cài đặt mới nhất." if ok else "Không thể kết nối lúc này. Vui lòng thử lại sau."))
            if ok:
                ver = body.get("policy_version")
                if ver is not None and int(ver) > 0:
                    self.policy_version = f"v{int(ver)}"
                self.last_sync = self._now()
                self.state_changed.emit()
                self.refresh_records()
            self.sync_status_changed.emit(msg)
            return

        if action == "enroll":
            self._enroll_busy = False
            if ok:
                self.revoked = False
                self.paired = True
                dev_id = str(body.get("device_id") or "—")
                cname = str(body.get("child_name") or "").strip()
                dname = str(body.get("display_name") or "").strip()
                if cname:
                    self.child_name = cname
                    self.sample = replace(self.sample, name=cname)
                if dname:
                    self.device_display_name = dname
                    self.sample = replace(self.sample, device=dname)
                when = self._now()
                msg = str(body.get("message") or f"Thiết bị đã kích hoạt ({dev_id}).")
                self.add_notice(Notice("Ghép đôi thiết bị thành công", msg, when, "check"))
                self._add_change(
                    Change("Thiết bị", "Ghép đôi thiết bị", "Phụ huynh", when, "—", "Chưa ghép đôi", dev_id)
                )
                self.notify_tray.emit("Ghép đôi thiết bị thành công", msg)
                self.state_changed.emit()
                self.changed.emit(self.remaining)
                self.enroll_finished.emit(True, dict(body))
                self.refresh_records()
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
        raw_cname_probe = str(data.get("child_name") or "").strip()
        if "paired" in data:
            new_paired = bool(data.get("paired"))
        else:
            # Tương thích ngược với payload rút gọn không chứa khóa "paired"
            new_paired = bool(
                quota_sec > 0
                or used_sec > 0
                or bool(raw_cname_probe)
                or bool(data.get("lock_active"))
                or bool(data.get("pause_active"))
                or bool(data.get("has_policy"))
            )
        if "has_policy" in data:
            new_has_policy = bool(data.get("has_policy"))
        else:
            new_has_policy = bool(new_paired and (quota_sec > 0 or self.weekly_schedule is not None))

        prev_paired = self.paired
        identity_changed = (new_paired != self.paired) or (new_has_policy != self.has_policy)
        self.paired = new_paired
        self.has_policy = new_has_policy
        if (not prev_paired) and self.paired and self._ipc_connected:
            self.refresh_reward_tasks()

        if not self.paired:
            quota_sec = 0
            used_sec = 0
            rem_sec = 0

        self.quota = quota_sec
        self.used = used_sec
        self.remaining = rem_sec
        self.is_counting = bool(data.get("is_counting", False)) if self.paired else False
        self.is_idle = bool(data.get("is_idle", False)) if self.paired else False
        self.is_locked_screen = bool(data.get("is_locked_screen", False)) if self.paired else False
        self.fail_open_active = bool(data.get("fail_open_active", False)) if self.paired else False
        self.pause_active = bool(data.get("pause_active", False)) if self.paired else False
        self.pause_until = max(0, int(data.get("pause_until") or 0)) if self.paired else 0
        self.pause_remaining_sec = max(0, int(data.get("pause_remaining_sec") or 0)) if self.paired else 0
        if self.pause_active and self.pause_until > 0 and self.pause_remaining_sec <= 0:
            self.pause_remaining_sec = max(0, int(self.pause_until - wall_time()))

        raw_cname = data.get("child_name") if self.paired else ""
        if isinstance(raw_cname, str):
            clean_cname = raw_cname.strip()
            if clean_cname != self.child_name:
                self.child_name = clean_cname
                self.sample = replace(self.sample, name=clean_cname or "em")
                identity_changed = True
        raw_dname = data.get("device_display_name") if self.paired else ""
        if isinstance(raw_dname, str) and raw_dname.strip():
            clean_dname = raw_dname.strip()
            if clean_dname != self.device_display_name:
                self.device_display_name = clean_dname
                self.sample = replace(self.sample, device=clean_dname)
                identity_changed = True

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
        if self.pause_active or self.fail_open_active:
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

        if not was_ready or identity_changed:
            self.state_changed.emit()
        self.changed.emit(self.remaining)
        if old_restriction != self.restriction:
            if self.restriction == "break":
                msg = (
                    "Phụ huynh đã bật chế độ tạm nghỉ. Các giới hạn tạm thời được tạm dừng."
                    if self.pause_active
                    else "Chế độ tạm nghỉ / nới hạn chế đang bật. Các giới hạn tạm thời được nới lỏng."
                )
                self.add_notice(Notice("Chế độ tạm nghỉ", msg, self.now, "time_active"))
                self.notify_tray.emit("Chế độ tạm nghỉ", msg)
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
            msg = str(data.get("message") or f"Bạn chỉ còn {rem_min} phút sử dụng máy tính hôm nay.")
            self.warning.emit(threshold)
            self.notify_tray.emit("Cảnh báo thời gian sử dụng", msg)
            return

        if kind == "lock_countdown":
            msg = str(data.get("message") or "Máy sắp tự động khóa.")
            self.add_notice(Notice("Máy sắp khóa", msg, when, "lock"))
            self.alert_event.emit("lock_countdown", dict(data))
            self.notify_tray.emit("Máy sắp khóa", msg)
            return

        if kind == "device_unlocked":
            msg = str(data.get("message") or "Phụ huynh đã mở khóa thiết bị. Em có thể tiếp tục sử dụng.")
            self.add_notice(Notice("Thiết bị đã được mở khóa", msg, when, "check"))
            self.alert_event.emit("device_unlocked", dict(data))
            self.notify_tray.emit("Thiết bị đã được mở khóa", msg)
            if self._ipc_connected:
                self.ipc.request("get_status", {})
            self.refresh_records()
            return

        if kind == "data_wiped":
            msg = str(data.get("message") or "Phụ huynh đã xóa lịch sử hoạt động cục bộ trên thiết bị.")
            self._today_apps = []
            self._today_domains = []
            self.add_notice(Notice("Đã xóa dữ liệu hoạt động", msg, when, "shield"))
            self.alert_event.emit("data_wiped", dict(data))
            self.notify_tray.emit("Đã xóa dữ liệu hoạt động", msg)
            self.refresh_records()
            self.changed.emit(self.remaining)
            return

        if kind == "group_warning":
            msg = str(data.get("message") or "Nhóm ứng dụng sắp hết hạn mức hôm nay.")
            self.add_notice(Notice("Sắp hết hạn mức nhóm", msg, when, "time_active"))
            self.alert_event.emit("group_warning", dict(data))
            self.notify_tray.emit("Sắp hết hạn mức nhóm", msg)
            return

        if kind == "app_blocked":
            app_name = str(data.get("app_name") or "Ứng dụng")
            reason_code = str(data.get("reason") or "blacklist")
            reason_vi = _APP_BLOCK_REASONS.get(reason_code, reason_code)
            msg = str(data.get("message") or f"{app_name} đã bị đóng ({reason_vi}).")
            self.add_notice(Notice(f"Ứng dụng {app_name} bị đóng", msg, when, "shield"))
            self.alert_event.emit("app_blocked", {**data, "reason_text": reason_vi})
            self.notify_tray.emit(f"Ứng dụng {app_name} bị đóng", msg)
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
            self.notify_tray.emit(f"Trang web {domain} bị chặn", msg)
            return

        if kind == "extra_time_result":
            approved = bool(data.get("approved"))
            granted = int(data.get("granted_minutes") or 0)
            task_title = str(data.get("task_title") or "").strip()
            is_reward = bool(task_title or data.get("reason") == "reward_task")
            msg = str(
                data.get("message")
                or (
                    f"Chúc mừng! Em được thưởng +{granted} phút vì hoàn thành nhiệm vụ: {task_title}"
                    if is_reward and task_title
                    else (
                        f"Bố mẹ đã đồng ý thêm {granted} phút cho em."
                        if approved
                        else "Bố mẹ chưa thể đồng ý yêu cầu lần này."
                    )
                )
            )
            self._last_result_id = data.get("request_id")
            self._pending_request_id = None
            self.last_granted_minutes = granted if approved else 0
            self.reason = ""
            if is_reward and approved:
                title_txt = f"Chúc mừng! Thưởng +{granted} phút"
                self.add_notice(Notice(title_txt, msg, when, "check"))
                self._add_change(
                    Change(
                        "Thưởng giờ",
                        f"Nhiệm vụ: {task_title or 'Hoàn thành nhiệm vụ'}",
                        "Phụ huynh",
                        when,
                        "—",
                        "Hoàn thành",
                        f"+{granted} phút",
                    )
                )
                self.alert_event.emit(
                    "reward_granted",
                    {
                        "granted_minutes": granted,
                        "task_title": task_title,
                        "message": msg,
                    },
                )
                self.notify_tray.emit(title_txt, msg)
                if self._ipc_connected:
                    self.ipc.request("get_status", {})
                self.refresh_records()
                return

            self.request_state = "approved" if approved else "rejected"
            title_txt = "Yêu cầu thêm thời gian được duyệt" if approved else "Yêu cầu thêm thời gian bị từ chối"
            self.add_notice(Notice(title_txt, msg, when, "check" if approved else "bell"))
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
            self.notify_tray.emit(title_txt, msg)
            self.request_changed.emit(self.request_state)
            if self._ipc_connected:
                self.ipc.request("get_status", {})
            self.refresh_records()
            return

        if kind == "pause_updated":
            p_active = bool(data.get("pause_active"))
            p_until = max(0, int(data.get("pause_until") or 0))
            self.pause_active = p_active
            self.pause_until = p_until if p_active else 0
            self.pause_remaining_sec = max(0, int(p_until - wall_time())) if p_active and p_until > 0 else 0
            msg = str(
                data.get("message")
                or (
                    "Phụ huynh đã bật chế độ tạm nghỉ. Các giới hạn tạm thời được tạm dừng."
                    if p_active
                    else "Chế độ tạm nghỉ đã kết thúc. Các giới hạn đã được bật lại."
                )
            )
            title_txt = "Đang trong chế độ tạm nghỉ" if p_active else "Đã kết thúc tạm nghỉ"
            self.add_notice(Notice(title_txt, msg, when, "time_active"))
            old_r = self.restriction
            self.restriction = "break" if (p_active or self.fail_open_active) else ("" if old_r == "break" else old_r)
            if p_active:
                self.eye_care.reset("paused")
                self.eye_care_dismiss.emit()
            if old_r != self.restriction:
                self.restriction_changed.emit(self.restriction)
            self.notify_tray.emit(title_txt, msg)
            self.changed.emit(self.remaining)
            if self._ipc_connected:
                self.ipc.request("get_status", {})
            self.refresh_records()
            return

        if kind == "policy_updated":
            ver = data.get("policy_version")
            prev = self.policy_version
            if ver is not None and int(ver) > 0:
                self.policy_version = f"v{int(ver)}"
            msg = str(data.get("message") or f"Chính sách bảo vệ đã được phụ huynh cập nhật ({self.policy_version}).")
            self.add_notice(Notice("Chính sách đã cập nhật", msg, when, "time_active"))
            self._add_change(
                Change("Hạn mức", "Cập nhật chính sách", "Phụ huynh", when, "—", prev, self.policy_version)
            )
            self.alert_event.emit("policy_updated", {**data, "message": msg, "policy_version": self.policy_version})
            self.notify_tray.emit("Chính sách đã cập nhật", msg)
            self.state_changed.emit()
            self.refresh_records()
            return

        if kind == "reward_task_created":
            tid = int(data.get("task_id") or 0)
            t_title = str(data.get("title") or "").strip()
            r_min = max(1, int(data.get("reward_min") or 5))
            msg = str(
                data.get("message")
                or f"Bố mẹ vừa giao nhiệm vụ mới: \"{t_title}\" (+{r_min} phút thưởng)."
            )
            title_txt = f"Nhiệm vụ mới (+{r_min} phút)"
            if tid > 0 and not any(int(t.get("task_id") or 0) == tid for t in self.reward_tasks):
                self.reward_tasks.insert(
                    0,
                    {
                        "task_id": tid,
                        "title": t_title or "Nhiệm vụ mới",
                        "reward_min": r_min,
                        "status": "PENDING",
                    },
                )
                self.reward_tasks_error = ""
                self.tasks_changed.emit()
            self.add_notice(Notice(title_txt, msg, when, "time_active"))
            self.alert_event.emit(
                "reward_task_created",
                {
                    "task_id": tid,
                    "title": t_title,
                    "reward_min": r_min,
                    "message": msg,
                },
            )
            self.notify_tray.emit(title_txt, msg)
            self.refresh_reward_tasks()
            return

        if kind == "device_revoked":
            self.revoked = True
            self.paired = False
            self.has_policy = False
            self.reward_tasks = []
            self.tasks_changed.emit()
            self.quota = 0
            self.used = 0
            self.remaining = 0
            self.child_name = ""
            self.budgets = ()
            self.weekly_schedule = None
            self.weekday_quota_sec = 0
            self.weekend_quota_sec = 0
            self.policy_version = "—"
            self.sample = replace(self.sample, name="em")
            msg = str(
                data.get("message")
                or "Thiết bị đã bị phụ huynh thu hồi khỏi tài khoản. Vui lòng ghép đôi lại bằng mã mới."
            )
            self.add_notice(Notice("Thiết bị đã bị thu hồi", msg, when, "shield"))
            self._add_change(
                Change("Thiết bị", "Thu hồi thiết bị", "Phụ huynh", when, "—", "Đang kích hoạt", "Đã thu hồi")
            )
            self.alert_event.emit("device_revoked", dict(data))
            self.notify_tray.emit("Thiết bị đã bị thu hồi", msg)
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
            self.last_error_message = "Không thể kết nối lúc này. Vui lòng thử lại sau."
            self.request_changed.emit("error")

    def force_sync(self) -> bool:
        if self._sync_busy:
            return False
        sent = self.ipc.request("force_sync")
        if sent:
            self._sync_busy = True
            self.sync_status_changed.emit("Đang cập nhật cài đặt…")
        else:
            self.sync_status_changed.emit("Không thể kết nối lúc này. Vui lòng thử lại sau.")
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
                "message": "Không thể kết nối lúc này. Vui lòng thử lại sau.",
            },
        )
        return False

    def add_notice(self, notice: Notice):
        self.notices = (notice,) + self.notices
        self.unread = {index + 1 for index in self.unread} | {0}
        self.notices_changed.emit()

    def _add_change(self, change: Change):
        self._local_changes = (change,) + self._local_changes[:30]
        self._rebuild_changes()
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
        seen: set[str] = set()
        for item in self._today_apps:
            name = str(item.get("name") or "").strip()
            if not name or name.lower() in seen:
                continue
            seen.add(name.lower())
            secs = max(0, int(item.get("duration_sec") or 0))
            apps.append(Application(name, "", "Ứng dụng hôm nay", "activity", secs))
        for name in self._active_apps:
            if name.lower() not in seen:
                seen.add(name.lower())
                apps.append(Application(name, "", "Đang mở", "activity", 0))
        if not apps and self.budgets:
            for b in self.budgets:
                if b.used > 0:
                    apps.append(Application(b.name, "", b.name, b.asset, b.used))
        return apps

    def domains(self) -> list[dict[str, Any]]:
        return list(self._today_domains)

    def slots(self):
        if not self._ipc_connected:
            return "Đang kết nối dịch vụ bảo vệ...", None, "Chưa có dữ liệu"
        if not self.paired:
            return "Chưa ghép đôi", None, "Chưa có lịch từ phụ huynh"
        if self.fail_open_active:
            return "Tạm nới hạn chế (ngoại tuyến > 4 ngày)", None, "Theo lịch phụ huynh"
        if self.lock_active:
            if self.lock_reason in ("outside_schedule", "schedule_restricted"):
                return "Ngoài khung giờ cho phép", 1, self.next_text()
            if self.lock_reason == "quota_exceeded":
                return "Đã hết hạn mức sử dụng hôm nay", 1, self.next_text()
            reason = LOCK_REASONS.get(self.lock_reason, self.lock_reason or "Thiết bị đang tạm khóa")
            return reason, 0, "Chờ phụ huynh mở khóa"
        if self.is_idle:
            return "Đang nghỉ (không thao tác)", None, "Tiếp tục khi thao tác lại"
        if self.is_counting:
            return "Đang tính thời gian sử dụng", None, "Theo lịch của phụ huynh"
        return "Đang tạm dừng tính giờ", None, "Theo lịch của phụ huynh"

    def next_text(self) -> str:
        if not self.paired:
            return "Chưa có lịch từ phụ huynh"
        if self.next_allowed_time:
            return allowed_time(self.next_allowed_time)
        return "Theo lịch của phụ huynh"
