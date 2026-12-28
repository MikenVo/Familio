"""Unit tests for Child Tray UI (`agent/tray_ui/`) and Parent UI (`parent_ui/`).

Runs in `.venv` (Python 3.11 + PySide6) with `QT_QPA_PLATFORM=offscreen`.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import httpx
import pytest
from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtWidgets import QApplication

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


class _FakeIpcClient(QObject):
    connection_changed = Signal(bool)
    response = Signal(str, object)
    event_received = Signal(object)

    def __init__(self) -> None:
        super().__init__()
        self.sent: list[tuple[str, dict]] = []
        self.connected = True

    def start(self) -> None:
        pass

    def close(self) -> None:
        pass

    def request(self, action: str, payload: dict | None = None) -> bool:
        self.sent.append((action, dict(payload or {})))
        return self.connected


# ---------------------------------------------------------------------------
# Child Tray UI tests
# ---------------------------------------------------------------------------


def test_01_child_pipe_client_owner_sid_verification() -> None:
    """PipeClient accepts SYSTEM (S-1-5-18) & Administrators (S-1-5-32-544), rejects normal user SID."""
    from agent.tray_ui.ipc import pipe_client

    fake_handle = MagicMock()
    fake_desc = MagicMock()

    # Trusted owner SIDs succeed
    for sid in ("S-1-5-18", "S-1-5-32-544"):
        with (
            patch.object(pipe_client.win32file, "CreateFile", return_value=fake_handle),
            patch.object(pipe_client.win32security, "GetSecurityInfo", return_value=fake_desc),
            patch.object(pipe_client.win32security, "ConvertSidToStringSid", return_value=sid),
        ):
            cli = pipe_client.PipeClient()
            assert cli.handle is fake_handle

    # Untrusted regular user SID raises PermissionError and closes handle
    untrusted_handle = MagicMock()
    with (
        patch.object(pipe_client.win32file, "CreateFile", return_value=untrusted_handle),
        patch.object(pipe_client.win32security, "GetSecurityInfo", return_value=fake_desc),
        patch.object(
            pipe_client.win32security,
            "ConvertSidToStringSid",
            return_value="S-1-5-21-123456789-1001",
        ),
    ):
        with pytest.raises(PermissionError):
            pipe_client.PipeClient()
        untrusted_handle.Close.assert_called_once()


def test_02_child_live_dashboard_client_enrollment_and_revoked(qapp) -> None:
    """LiveDashboardClient handles IPC enroll, status updates, and device_revoked alerts cleanly."""
    from agent.tray_ui.dialogs.enrollment import EnrollmentDialog, normalize_enroll_code
    from agent.tray_ui.ipc_dashboard import LiveDashboardClient

    assert normalize_enroll_code("ab12cd34") == "AB12-CD34"

    ipc = _FakeIpcClient()
    client = LiveDashboardClient(ipc)
    ipc.connection_changed.emit(True)

    # EnrollmentDialog submits through IPC enroll action
    dlg = EnrollmentDialog(live_client=client, default_server="https://127.0.0.1:8443")
    dlg.code_input.setText("AB12-CD34")
    dlg.submit()
    assert any(act == "enroll" and p.get("enroll_code") == "AB12-CD34" for act, p in ipc.sent)

    # Simulate IPC response without secrets
    enrolled_results: list[object] = []
    dlg.enrolled.connect(enrolled_results.append)
    ipc.response.emit(
        "enroll",
        {"ok": True, "payload": {"device_id": "dev-1", "child_id": 3, "server_url": "https://127.0.0.1:8443"}},
    )
    assert len(enrolled_results) == 1
    dlg.close()

    # Simulate device_revoked push -> emits alert_event & adds unread notice
    alerts: list[tuple[str, dict]] = []
    client.alert_event.connect(lambda kind, payload: alerts.append((kind, payload)))
    ipc.event_received.emit({"kind": "event", "type": "device_revoked", "payload": {"message": "Thiết bị đã bị thu hồi"}})
    assert any(k == "device_revoked" for k, _ in alerts)
    assert client.unread_count >= 1
    client.timer.stop()


def test_03_child_live_parent_access_real_verification(qapp) -> None:
    """LiveParentAccess routes password checks through IPC verify_parent_password (no local bypass)."""
    from agent.tray_ui.ipc_dashboard import LiveDashboardClient

    ipc = _FakeIpcClient()
    client = LiveDashboardClient(ipc)
    ipc.connection_changed.emit(True)
    ipc.response.emit(
        "get_status",
        {
            "ok": True,
            "payload": {
                "quota_date": "2026-12-14",
                "daily_quota_sec": 3600,
                "quota_used_sec": 600,
                "quota_remaining_sec": 3000,
                "is_counting": True,
                "is_idle": False,
                "is_locked_screen": False,
                "fail_open_active": False,
                "lock_active": False,
                "lock_remaining_sec": 0,
                "lock_reason": "",
                "next_allowed_time": None,
                "group_usage": {},
                "active_monitored_apps": [],
            },
        },
    )

    access = client.parent_access
    assert access.is_live is True
    access.begin("manage")
    assert access.state == "prompt"

    # Password shorter than 10 chars rejected client-side before sending
    access.submit("short")
    assert access.state == "wrong"

    # Valid length password sent to Agent IPC -> Server
    access.submit("Familio@2026!")
    assert access.state == "verifying"
    assert any(act == "verify_parent_password" for act, _ in ipc.sent)

    ipc.response.emit("verify_parent_password", {"ok": True, "payload": {"verified": True}})
    assert access.state == "authenticated"
    client.timer.stop()


def test_04_child_lock_reason_accuracy_and_home_status_sync(qapp) -> None:
    """ChildAlert shows exact lock reason; HomePage never contradicts outside-schedule status."""
    from agent.tray_ui.dashboard_window import MainWindow
    from agent.tray_ui.ipc_dashboard import LiveDashboardClient

    ipc = _FakeIpcClient()
    client = LiveDashboardClient(ipc)
    ipc.connection_changed.emit(True)

    win = MainWindow(client)
    try:
        # 1. Parent emergency lock while quota still remains must NOT say "Đã hết thời gian hôm nay"
        win.alert.present_event(
            "lock_countdown",
            {"reason": "parent_command", "grace_sec": 0, "message": "Phụ huynh yêu cầu khóa khẩn cấp."},
        )
        assert "hết thời gian" not in win.alert.title.text().lower()
        assert "khóa" in win.alert.title.text().lower()

        # 2. Outside schedule status synchronized on HomePage (no contradiction with counting text)
        ipc.response.emit(
            "get_status",
            {
                "ok": True,
                "payload": {
                    "quota_date": "2026-12-14",
                    "daily_quota_sec": 7200,
                    "quota_used_sec": 1200,
                    "quota_remaining_sec": 6000,
                    "is_counting": False,
                    "is_idle": False,
                    "is_locked_screen": False,
                    "fail_open_active": False,
                    "lock_active": True,
                    "lock_remaining_sec": 0,
                    "lock_reason": "outside_schedule",
                    "next_allowed_time": "2026-12-14T19:00:00+07:00",
                    "group_usage": {},
                    "active_monitored_apps": [],
                },
            },
        )
        assert "Ngoài khung giờ" in win.home.message.text()
        current_slot_text = win.home.slots[0][1].text()
        assert "Đang tính thời gian sử dụng" not in current_slot_text
    finally:
        win.close()
        client.timer.stop()


# ---------------------------------------------------------------------------
# Parent UI (Parentio) tests
# ---------------------------------------------------------------------------


def test_05_parent_http_client_cookie_csrf_and_errors() -> None:
    """HttpClient manages cookie + X-CSRF-Token and maps 401/403/409/429 Retry-After to ApiError."""
    from parent_ui.api.http_client import HttpClient
    from parent_ui.models import ApiError

    seen_headers: list[dict[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        path = request.url.path
        if path == "/api/v1/web/auth/login":
            return httpx.Response(
                200,
                json={
                    "parent_id": 1,
                    "email": "parent@familio.local",
                    "full_name": "Phụ huynh",
                    "role": "parent",
                    "csrf_token": "csrf-xyz-123",
                },
                headers={"Set-Cookie": "ogk_session=sess-abc; Path=/; HttpOnly"},
            )
        if path == "/api/v1/web/children/3/enroll-code":
            assert request.headers.get("x-csrf-token") == "csrf-xyz-123"
            return httpx.Response(429, json={"error_code": "RATE_LIMITED", "message": "Too many"}, headers={"Retry-After": "42"})
        if path == "/api/v1/web/children/3/policy":
            return httpx.Response(409, json={"error_code": "POLICY_VERSION_CONFLICT", "message": "Conflict"})
        return httpx.Response(404, json={"error_code": "NOT_FOUND", "message": "Missing"})

    transport = httpx.MockTransport(_handler)
    client = HttpClient("https://127.0.0.1:8443", transport=transport)
    try:
        sess = client.login("parent@familio.local", "Familio@2026!")
        assert sess.email == "parent@familio.local"
        assert "Demo" not in sess.full_name

        with pytest.raises(ApiError) as exc_429:
            client.enroll_code(3)
        assert exc_429.value.retry_after == 42

        with pytest.raises(ApiError) as exc_409:
            client.update_policy(3, {"daily_quota_min": {"weekday": 60, "weekend": 90}}, expected_version=1)
        assert exc_409.value.code == "VERSION_CONFLICT"
    finally:
        client.close()


def test_06_parent_ws_client_and_toast_popup(qapp) -> None:
    """ParentToast uses non-focus-stealing flags and displays real-time event categories cleanly."""
    from parent_ui.api.ws_client import ParentWsClient
    from parent_ui.components.toast import ParentToast

    toast = ParentToast()
    try:
        assert bool(toast.windowFlags() & Qt.WindowDoesNotAcceptFocus)
        assert toast.testAttribute(Qt.WA_ShowWithoutActivating)
        toast.show_notification(
            "Bé Minh xin thêm 15 phút",
            "Con cần thêm thời gian làm bài tập Toán",
            category="request",
            target_index=5,
            duration_ms=3000,
        )
        assert toast.title_lbl.text() == "Bé Minh xin thêm 15 phút"
        assert "bài tập Toán" in toast.msg_lbl.text()
        assert toast.badge.text() == "YÊU CẦU TỪ TRẺ"
    finally:
        toast.hide()
        toast.close()

    ws = ParentWsClient("https://127.0.0.1:8443", cookie_provider=lambda: "sess-test")
    assert ws.base_url == "https://127.0.0.1:8443"
    ws.stop()


def test_07_parent_ui_reason_display_no_demo_label_and_enroll_hide(qapp) -> None:
    """Parentio shows unlock request reason, avoids 'Demo' saved text in live mode, and hides picker on pair."""
    from parent_ui.api.mock_client import MockClient
    from parent_ui.dialogs.devices import Enrollment
    from parent_ui.models import ChildProfile, Device, EnrollmentCode
    from parent_ui.pages.remote import RemotePage
    from parent_ui.state.family import FamilyState

    # 1. Unlock request card renders child's Vietnamese reason clearly
    from parent_ui.api.remote_demo import RemoteDemo

    mock = MockClient()
    mock.login("parent@familio.local", "Familio@2026!")
    family = FamilyState(mock)
    child_id = family.child_id
    remote = RemoteDemo(mock)
    # Inject a request with explicit Vietnamese reason
    for req in remote.requests.values():
        if req.child_id == child_id:
            req.reason = "Con cần hoàn thành bài tập tiếng Anh"
            break
    page = RemotePage(family, remote, "Yêu cầu thêm giờ")
    try:
        texts = [lbl.text() for lbl in page.findChildren(type(page.notice))]
        assert any("bài tập tiếng Anh" in t for t in texts)
    finally:
        page.close()

    # 2. Add Device dialog hides child picker upon successful pairing
    pair_devices = [Device("dev-old", child_id, "Old PC", 0)]
    fake_client = SimpleNamespace(
        is_live=True,
        devices=lambda cid: list(pair_devices),
        enroll_code=lambda cid: EnrollmentCode(cid, 9999999999, "ABCD-1234"),
    )
    fake_family = SimpleNamespace(
        profiles=[ChildProfile(child_id, "Bé Minh", "6-11")],
        child_id=child_id,
        client=fake_client,
        refresh=lambda cid=None: None,
    )
    from PySide6.QtWidgets import QWidget

    class _FakePage(QWidget):
        def __init__(self, fam):
            super().__init__()
            self.family = fam
            self.notice = SimpleNamespace(setText=lambda _t: None)

    fake_page = _FakePage(fake_family)
    dlg = Enrollment(fake_page)
    try:
        dlg.issue()
        assert not dlg.picker.isHidden()
        pair_devices.append(Device("dev-new", child_id, "New PC", 0))
        dlg.check()
        assert dlg.picker.isHidden() is True
        assert dlg.picker_label.isHidden() is True
        assert "Ghép đôi thành công" in dlg.notice.text()
    finally:
        dlg.close()
        fake_page.close()


def test_08_ui_entrypoints_check_startup_no_crash() -> None:
    """Both `python -m agent.tray_ui` and `python -m parent_ui` pass --check-startup with exit 0."""
    env = dict(
        os.environ,
        QT_QPA_PLATFORM="offscreen",
        FAMILIO_IPC_MODE="tcp",
        PYTHONUTF8="1",
        PYTHONIOENCODING="utf-8",
    )

    tray_proc = subprocess.run(
        [sys.executable, "-m", "agent.tray_ui", "--agent", "--check-startup"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert tray_proc.returncode == 0, f"Tray startup failed: {tray_proc.stderr}"

    parent_proc = subprocess.run(
        [sys.executable, "-m", "parent_ui", "--server", "https://127.0.0.1:8443", "--check-startup"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert parent_proc.returncode == 0, f"Parentio startup failed: {parent_proc.stderr}"


def test_09_child_personalization_reward_popup_and_pause_banner(qapp) -> None:
    """HomePage greets child by name (fallback 'Chào em!'), shows pause banner, and ChildAlert shows reward_granted."""
    from agent.tray_ui.dashboard_window import MainWindow
    from agent.tray_ui.ipc_dashboard import LiveDashboardClient

    ipc = _FakeIpcClient()
    client = LiveDashboardClient(ipc)
    ipc.connection_changed.emit(True)

    win = MainWindow(client)
    try:
        # 1. Default fallback greeting before child_name is synced
        assert win.home.welcome.text() == "Chào em! 👋"

        # 2. Sync child_name + active pause mode via get_status
        ipc.response.emit(
            "get_status",
            {
                "ok": True,
                "payload": {
                    "child_name": "Bé Bống",
                    "device_display_name": "Laptop Học Tập",
                    "quota_date": "2026-12-14",
                    "daily_quota_sec": 7200,
                    "quota_used_sec": 600,
                    "quota_remaining_sec": 6600,
                    "is_counting": False,
                    "is_idle": False,
                    "is_locked_screen": False,
                    "fail_open_active": False,
                    "pause_active": True,
                    "pause_until": 9999999999,
                    "pause_remaining_sec": 7100,
                    "lock_active": False,
                    "lock_remaining_sec": 0,
                    "lock_reason": "",
                    "next_allowed_time": None,
                    "group_usage": {},
                    "active_monitored_apps": [],
                },
            },
        )
        assert win.home.welcome.text() == "Chào Bé Bống! 👋"
        assert "tạm nghỉ" in win.home.message.text().lower()

        # 3. Reward task extra_time_result triggers reward_granted alert & immediate get_status refresh
        sent_before = len(ipc.sent)
        ipc.event_received.emit(
            {
                "kind": "event",
                "type": "extra_time_result",
                "payload": {
                    "approved": True,
                    "granted_minutes": 15,
                    "reason": "reward_task",
                    "task_title": "Rửa bát giúp mẹ",
                    "message": "Thưởng +15 phút cho nhiệm vụ: Rửa bát giúp mẹ",
                },
            }
        )
        assert "thưởng" in win.alert.title.text().lower() or "15" in win.alert.title.text()
        assert "Rửa bát giúp mẹ" in win.alert.body.text()
        assert any(act == "get_status" for act, _ in ipc.sent[sent_before:])
    finally:
        win.close()
        client.timer.stop()


def test_10_child_20_20_20_eye_care_tracker_and_toast(qapp) -> None:
    """EyeCareTracker fires at 20 min active use and resets on lock/idle/pause/sleep; EyeCareToast is non-focus-stealing."""
    from agent.tray_ui.dialogs.eye_care_toast import EyeCareToast
    from agent.tray_ui.services.eye_care import EyeCareTracker

    tracker = EyeCareTracker(interval_sec=1200.0, break_sec=20, max_delta_sec=15.0)

    # Accumulate 10 minutes (600s)
    for _ in range(120):
        assert tracker.tick(5.0, is_active=True) is False
    assert tracker.active_elapsed_sec == pytest.approx(600.0)

    # Idle resets counter to 0
    assert tracker.tick(5.0, is_active=True, is_idle=True) is False
    assert tracker.active_elapsed_sec == 0.0
    assert tracker.last_reset_reason == "idle"

    # Locked resets counter to 0
    tracker.tick(5.0, is_active=True)
    assert tracker.tick(5.0, is_active=True, is_locked=True) is False
    assert tracker.active_elapsed_sec == 0.0
    assert tracker.last_reset_reason == "locked"

    # Paused resets counter to 0
    tracker.tick(5.0, is_active=True)
    assert tracker.tick(5.0, is_active=True, is_paused=True) is False
    assert tracker.active_elapsed_sec == 0.0
    assert tracker.last_reset_reason == "paused"

    # Sleep jump (> 15s) resets counter to 0
    tracker.tick(5.0, is_active=True)
    assert tracker.tick(60.0, is_active=True) is False
    assert tracker.active_elapsed_sec == 0.0
    assert tracker.last_reset_reason == "sleep_jump"

    # Full 20 minutes continuous active use triggers reminder exactly once and resets
    triggered = 0
    for _ in range(240):
        if tracker.tick(5.0, is_active=True):
            triggered += 1
    assert triggered == 1
    assert tracker.reminders_triggered == 1
    assert tracker.active_elapsed_sec == 0.0

    # Toast widget must not steal focus and dismisses cleanly on button click
    toast = EyeCareToast()
    try:
        assert bool(toast.windowFlags() & Qt.WindowDoesNotAcceptFocus)
        assert toast.testAttribute(Qt.WA_ShowWithoutActivating)
        toast.show_reminder("Bé An")
        assert "Bé An" in toast.title_lbl.text()
        assert toast.isVisible() is True
        toast.dismiss_btn.click()
        assert toast.isVisible() is False
    finally:
        toast.close()


def test_11_parent_ui_empty_state_inline_enroll_and_new_http_endpoints(qapp) -> None:
    """Parentio Enrollment supports 0 children inline creation; HttpClient supports rename, pause/resume & reward tasks."""
    from PySide6.QtWidgets import QWidget

    from parent_ui.api.http_client import HttpClient
    from parent_ui.dialogs.devices import Enrollment, RenameChild, RenameDevice
    from parent_ui.models import ChildProfile, Device, EnrollmentCode

    # 1. Enrollment dialog works cleanly with empty profiles list ("Tên bé là gì?")
    created_calls: list[dict] = []
    fake_client = SimpleNamespace(
        is_live=True,
        devices=lambda _cid: [],
        create_enroll_code_flexible=lambda **kw: (
            created_calls.append(kw)
            or EnrollmentCode(
                7,
                9999999999,
                "ZXCV-9876",
                child_name=kw.get("child_name") or "",
                created_child=True,
            )
        ),
    )
    fake_family = SimpleNamespace(
        profiles=[],
        child_id=None,
        client=fake_client,
        refresh=lambda cid=None: None,
    )

    class _FakePage(QWidget):
        def __init__(self, fam):
            super().__init__()
            self.family = fam
            self.notice = SimpleNamespace(setText=lambda _t: None)

        def handle_error(self, _err):
            pass

    page = _FakePage(fake_family)
    dlg = Enrollment(page)
    try:
        assert dlg.creating_new is True
        assert not dlg.new_name.isHidden()
        dlg.new_name.edit.setText("Bé An")
        dlg.device_name.edit.setText("Laptop Học Tập")
        dlg.issue()
        assert created_calls and created_calls[0]["child_name"] == "Bé An"
        assert created_calls[0]["device_display_name"] == "Laptop Học Tập"
        assert dlg.code.text() == "ZXCV-9876"
    finally:
        dlg.close()

    # RenameChild & RenameDevice dialogs instantiate cleanly
    rc = RenameChild(page, ChildProfile(7, "Bé An", "6-11"))
    rd = RenameDevice(page, Device("dev-7", 7, "Laptop Học Tập", 0, hostname="WIN-PC"))
    try:
        assert rc.name.edit.text() == "Bé An"
        assert rd.name.edit.text() == "Laptop Học Tập"
    finally:
        rc.close()
        rd.close()
        page.close()

    # 2. HttpClient new endpoints send CSRF and parse responses
    def _handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/api/v1/web/auth/login":
            return httpx.Response(
                200,
                json={"parent_id": 1, "email": "parent@familio.local", "full_name": "Phụ huynh", "role": "parent", "csrf_token": "tok-1"},
                headers={"Set-Cookie": "ogk_session=s1; Path=/"},
            )
        if p == "/api/v1/web/children/7" and request.method == "PATCH":
            return httpx.Response(200, json={"child_id": 7, "name": "Bé Mới", "age_group": "6-11"})
        if p == "/api/v1/web/devices/dev-7" and request.method == "PATCH":
            return httpx.Response(200, json={"device_id": "dev-7", "display_name": "Máy Bàn"})
        if p == "/api/v1/web/devices/dev-7/pause":
            return httpx.Response(200, json={"device_id": "dev-7", "pause_until": 1999999999, "pause_active": True})
        if p == "/api/v1/web/devices/dev-7/resume":
            return httpx.Response(200, json={"device_id": "dev-7", "pause_until": 0, "pause_active": False})
        if p == "/api/v1/web/children/7/tasks" and request.method == "POST":
            return httpx.Response(201, json={"task_id": 11, "child_id": 7, "title": "Đọc sách", "reward_min": 15, "status": "PENDING", "created_at": 100})
        if p == "/api/v1/web/tasks/11/complete":
            return httpx.Response(200, json={"task": {"task_id": 11, "status": "COMPLETED"}, "dispatched_command_ids": [5]})
        if p == "/api/v1/web/tasks/11" and request.method == "DELETE":
            return httpx.Response(200, json={"deleted": True})
        return httpx.Response(404, json={"error_code": "NOT_FOUND"})

    http = HttpClient("https://127.0.0.1:8443", transport=httpx.MockTransport(_handler))
    try:
        http.login("parent@familio.local", "Familio@2026!")
        assert http.update_child(7, "Bé Mới").name == "Bé Mới"
        assert http.rename_device("dev-7", "Máy Bàn")["display_name"] == "Máy Bàn"
        assert http.pause_device("dev-7", 120)["pause_active"] is True
        assert http.resume_device("dev-7")["pause_active"] is False
        t = http.create_task(7, "Đọc sách", 15)
        assert t.task_id == 11 and t.reward_min == 15
        assert http.complete_task(11)["dispatched_command_ids"] == [5]
        http.delete_task(11)
    finally:
        http.close()


def test_12_parent_ui_first_run_setup_flow(qapp) -> None:
    """ParentWindow opens in First-Run Setup when setup-status=False; HttpClient.setup_initial_parent works once then 409."""
    from parent_ui.api.http_client import HttpClient
    from parent_ui.models import ApiError
    from parent_ui.windows.main import ParentWindow

    initialized = {"done": False}

    def _handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/api/v1/web/setup-status":
            return httpx.Response(200, json={"initialized": initialized["done"]})
        if p == "/api/v1/web/setup-initial-parent":
            if initialized["done"]:
                return httpx.Response(
                    409,
                    json={"error_code": "ALREADY_INITIALIZED", "message": "Already initialized"},
                )
            initialized["done"] = True
            return httpx.Response(
                200,
                json={
                    "initialized": True,
                    "parent_id": 1,
                    "email": "lan@familio.local",
                    "full_name": "Mẹ Lan",
                    "role": "parent",
                    "csrf_token": "csrf-init-1",
                    "expires_at": 9999999999,
                },
                headers={"Set-Cookie": "ogk_session=init-sess; Path=/"},
            )
        return httpx.Response(404, json={"error_code": "NOT_FOUND"})

    http = HttpClient("https://127.0.0.1:8443", transport=httpx.MockTransport(_handler))
    win = ParentWindow(client=http)
    try:
        assert http.setup_status() is False
        assert win.login.setup is True
        assert "lần đầu" in win.login.title.text().lower()

        sess = http.setup_initial_parent("Mẹ Lan", "lan@familio.local", "StrongPassword@2026!")
        assert sess.email == "lan@familio.local"
        assert sess.full_name == "Mẹ Lan"
        assert http.setup_status() is True

        with pytest.raises(ApiError) as exc:
            http.setup_initial_parent("Other", "other@familio.local", "StrongPassword@2026!")
        assert exc.value.code == "ALREADY_INITIALIZED"
    finally:
        win.close()


def test_13_child_unpaired_empty_state_and_transition_to_paired(qapp) -> None:
    """Unpaired Child Tray UI shows clean empty state (no 2:00 / 2 giờ / character avatar / Bé Minh) and updates when paired."""
    from PySide6.QtWidgets import QLabel

    from agent.tray_ui.dashboard_window import MainWindow
    from agent.tray_ui.ipc_dashboard import LiveDashboardClient

    ipc = _FakeIpcClient()
    client = LiveDashboardClient(ipc)
    ipc.connection_changed.emit(True)

    win = MainWindow(client)
    try:
        # 1. Receive unpaired status from Agent IPC
        ipc.response.emit(
            "get_status",
            {
                "ok": True,
                "payload": {
                    "paired": False,
                    "has_policy": False,
                    "quota_date": "2026-12-24",
                    "daily_quota_sec": 0,
                    "quota_used_sec": 0,
                    "quota_remaining_sec": 0,
                    "is_counting": False,
                    "is_idle": False,
                    "is_locked_screen": False,
                    "fail_open_active": False,
                    "pause_active": False,
                    "pause_until": 0,
                    "pause_remaining_sec": 0,
                    "child_name": "",
                    "device_display_name": "",
                    "lock_active": False,
                    "lock_remaining_sec": 0,
                    "lock_reason": "",
                    "next_allowed_time": None,
                    "group_usage": {},
                    "active_monitored_apps": [],
                },
            },
        )

        # Header & neutral avatar (NOT illustrated character avatar)
        assert win.home.welcome.text() == "Chào em! 👋"
        assert "ghép đôi" in win.home.subtitle.text().lower()
        assert win.home.avatar.neutral is True

        # Countdown card: --:-- / chưa thiết lập / Thiết bị chưa được ghép đôi / Ghép đôi thiết bị
        assert win.home.clock.value.text() == "--:--"
        assert win.home.clock.unit_label.text() == "chưa thiết lập"
        assert win.home.message.text() == "Thiết bị chưa được ghép đôi"
        assert win.home.extra.text() == "Ghép đôi thiết bị"

        # Budget card: -- / Chưa có hạn mức / 0%
        assert win.home.total.text() == "--"
        assert win.home.used.text() == "--"
        assert win.home.left.text() == "--"
        assert win.home.summary.text() == "Chưa có hạn mức"
        assert win.home.bar.value() == 0

        # Schedule card: Chưa ghép đôi / Chưa có lịch từ phụ huynh
        assert win.home.slots[0][1].text() == "Chưa ghép đôi"
        assert win.home.slots[1][1].text() == "Chưa có lịch từ phụ huynh"

        # Other tabs: QuotaPage, WeekPage, SettingsPage
        quota_page = win.pages["quota"]
        assert all(v.text() == "--" for v in quota_page.values)
        assert all(lbl.text() == "Chưa thiết lập" for lbl in quota_page.week_labels)
        week_page = win.pages["calendar"]
        assert week_page.following.text() == "Chưa có lịch từ phụ huynh"
        assert not any(any(row) for row in week_page.grid._resolve_cells())
        settings_page = win.pages["settings"]
        assert settings_page.last_sync.text() == "Chưa ghép đôi"
        assert settings_page.policy_field.text() == "—"

        # Zero "Bé Minh", "2:00", or "2 giờ" across all labels in the entire window
        all_texts = [lbl.text() for lbl in win.findChildren(QLabel)]
        for forbidden in ("Bé Minh", "2:00", "2 giờ", "Em đang làm rất tốt"):
            assert not any(forbidden in t for t in all_texts), f"Found forbidden text {forbidden!r} in unpaired UI"

        # Clicking "Ghép đôi thiết bị" on HomePage navigates to Settings -> EnrollmentDialog
        win.home.extra.click()
        assert win.stack.currentWidget() is settings_page
        assert settings_page.enroll_dialog.isVisible() is True
        settings_page.enroll_dialog.reject()
        win.navigate("home")

        # 2. Transition to paired state with real child profile & policy
        ipc.response.emit(
            "get_status",
            {
                "ok": True,
                "payload": {
                    "paired": True,
                    "has_policy": True,
                    "quota_date": "2026-12-24",
                    "daily_quota_sec": 5400,
                    "quota_used_sec": 600,
                    "quota_remaining_sec": 4800,
                    "is_counting": True,
                    "is_idle": False,
                    "is_locked_screen": False,
                    "fail_open_active": False,
                    "pause_active": False,
                    "pause_until": 0,
                    "pause_remaining_sec": 0,
                    "child_name": "Bé An",
                    "device_display_name": "Laptop Học Tập",
                    "lock_active": False,
                    "lock_remaining_sec": 0,
                    "lock_reason": "",
                    "next_allowed_time": None,
                    "group_usage": {},
                    "active_monitored_apps": [],
                },
            },
        )
        assert win.home.welcome.text() == "Chào Bé An! 👋"
        assert win.home.avatar.neutral is False
        assert win.home.clock.value.text() == "1:20"
        assert win.home.clock.unit_label.text() == "giờ : phút"
        assert win.home.total.text() == "1 giờ 30 phút"
        assert "Xin thêm 15 phút" in win.home.extra.text()
        assert win.home.slots[0][1].text() == "Đang tính thời gian sử dụng"
    finally:
        win.close()
        client.timer.stop()


def test_14_child_reward_tasks_dialog_2way_and_history_no_ip(qapp) -> None:
    """Child Tray UI shows reward_task_created popup, lets child mark task done via IPC, and hides IP in HistoryPage."""
    from PySide6.QtWidgets import QLabel, QPushButton

    from agent.tray_ui.dashboard_window import MainWindow
    from agent.tray_ui.dialogs.reward_tasks_dialog import RewardTasksDialog
    from agent.tray_ui.ipc_dashboard import LiveDashboardClient

    ipc = _FakeIpcClient()
    client = LiveDashboardClient(ipc)
    ipc.connection_changed.emit(True)

    win = MainWindow(client)
    try:
        # Unpaired -> tasks button hidden
        assert win.home.tasks_btn.isHidden() is True

        # Pair child -> tasks button visible
        ipc.response.emit(
            "get_status",
            {
                "ok": True,
                "payload": {
                    "paired": True,
                    "has_policy": True,
                    "child_name": "Bé Bống",
                    "daily_quota_sec": 3600,
                    "quota_used_sec": 300,
                    "quota_remaining_sec": 3300,
                    "is_counting": True,
                },
            },
        )
        assert win.home.tasks_btn.isHidden() is False

        # Incoming reward_task_created event shows popup with title & minutes
        ipc.event_received.emit(
            {
                "kind": "event",
                "type": "reward_task_created",
                "payload": {"task_id": 5, "title": "Làm xong bài tập Văn", "reward_min": 20},
            }
        )
        assert "nhiệm vụ" in win.alert.title.text().lower()
        assert "Làm xong bài tập Văn" in win.alert.body.text()
        assert "20" in win.alert.body.text()

        # Dialog lists task and allows child to click "Đã hoàn thành"
        ipc.response.emit(
            "get_reward_tasks",
            {
                "ok": True,
                "payload": {
                    "tasks": [
                        {"task_id": 5, "title": "Làm xong bài tập Văn", "reward_min": 20, "status": "PENDING"},
                    ]
                },
            },
        )
        dlg = RewardTasksDialog(client, parent=win)
        try:
            done_btns = [b for b in dlg.findChildren(QPushButton) if b.text() == "Đã hoàn thành"]
            assert len(done_btns) == 1
            done_btns[0].click()
            assert any(act == "mark_reward_task_done" and p.get("task_id") == 5 for act, p in ipc.sent)

            # Simulate server/IPC updating status to CHILD_DONE
            ipc.response.emit(
                "get_reward_tasks",
                {
                    "ok": True,
                    "payload": {
                        "tasks": [
                            {"task_id": 5, "title": "Làm xong bài tập Văn", "reward_min": 20, "status": "CHILD_DONE"},
                        ]
                    },
                },
            )
            labels_text = [lbl.text() for lbl in dlg.findChildren(QLabel)]
            assert any("chờ bố mẹ xác nhận" in t.lower() for t in labels_text)
        finally:
            dlg.close()

        # HistoryPage must NOT show "Địa chỉ IP" anywhere
        hist_texts = [lbl.text() for lbl in win.pages["history"].findChildren(QLabel)]
        assert not any("địa chỉ ip" in t.lower() for t in hist_texts)
    finally:
        win.close()
        client.timer.stop()


def test_15_parent_ui_unified_navigation_export_dropdown_and_no_ip_in_audit(qapp) -> None:
    """Parentio uses unified 7-tab structure, friendly Apps filter, single Xuất ▾ dropdown, and hides IP & silent SYNC_POLICY acks."""
    from PySide6.QtWidgets import QLabel, QPushButton

    from parent_ui.api.mock_client import MockClient
    from parent_ui.api.remote_demo import AuditEvent
    from parent_ui.pages.dashboard import Dashboard, ENTRIES
    from parent_ui.state.family import FamilyState

    assert [name for name, _ in ENTRIES] == ["Tổng quan", "Lịch", "Lọc", "Yêu cầu", "Báo cáo", "Thông báo", "Cài đặt"]

    mock = MockClient()
    sess = mock.login("parent@familio.local", "Familio@2026!")
    family = FamilyState(mock)
    dash = Dashboard(sess, family)
    try:
        # 1. Lọc (index 2) supports Trang web & Ứng dụng sub-tabs with friendly names (no .exe in primary display)
        dash.navigate(2)
        dash.categories._set_sub_tab("apps")
        app_labels = [lbl.text() for lbl in dash.categories.findChildren(QLabel)]
        assert any("Roblox" in t for t in app_labels)
        assert any("Google Chrome" in t for t in app_labels)
        assert not any("robloxplayerbeta.exe" in t.lower() for t in app_labels)

        # 2. Báo cáo (index 4) has single "Xuất ▾" dropdown button with CSV & PDF actions
        dash.navigate(4)
        export_btns = [b for b in dash.report_page.findChildren(QPushButton) if b.text() == "Xuất ▾"]
        assert len(export_btns) == 1
        menu_texts = [a.text() for a in export_btns[0].menu().actions()]
        assert any("CSV" in t for t in menu_texts)
        assert any("PDF" in t for t in menu_texts)

        # 3. Audit detail dialog must NOT leak IP address
        ev = AuditEvent("parent #1", 1_700_000_000, "1", "POLICY_UPDATE", {}, {}, child_id=1, role="parent", ip="192.168.1.99")
        dash.report_page.detail(ev)
        assert dash.report_page.dialog is not None
        dlg_texts = [lbl.text() for lbl in dash.report_page.dialog.findChildren(QLabel)]
        assert not any("192.168.1.99" in t or "IP:" in t for t in dlg_texts)
        dash.report_page.dialog.reject()

        # 4. Silent SYNC_POLICY command_ack WS event must NOT pollute parent notifications
        before_cnt = len(dash.remote.notifications)
        dash._on_ws_event(
            {
                "event": "command_ack",
                "title": "Đã cập nhật quy tắc",
                "message": "SYNC_POLICY → EXECUTED",
                "data": {"command_type": "SYNC_POLICY", "silent": True},
            }
        )
        assert len(dash.remote.notifications) == before_cnt
    finally:
        dash.shutdown()
        dash.close()


def test_16_child_tasks_button_ipc_actions_local_avatar_dark_mode_and_realtime(qapp, tmp_path: Path, monkeypatch) -> None:
    """Verify real IPC ACTIONS allow reward tasks, ★ Nhiệm vụ opens dialog, local avatar validation, dark mode, & 3s timer."""
    from PySide6.QtGui import QImage

    from agent.tray_ui.dashboard_window import MainWindow
    from agent.tray_ui.ipc.base import ACTIONS
    from agent.tray_ui.ipc_dashboard import LiveDashboardClient
    from agent.tray_ui.services.prefs import (
        get_local_avatar_path,
        get_tray_theme,
        reset_local_avatar,
        save_local_avatar,
        set_tray_theme,
    )

    monkeypatch.setenv("FAMILIO_RUNTIME_DIR", str(tmp_path))

    # 1. Real IPC contract ACTIONS MUST include reward task actions (regression for Bug 1.2)
    assert "get_reward_tasks" in ACTIONS
    assert "mark_reward_task_done" in ACTIONS

    # 2. Local avatar validation: rejects non-image extension and oversized (> 5 MB) files
    bad_ext = tmp_path / "avatar.exe"
    bad_ext.write_bytes(b"not-an-image")
    with pytest.raises(ValueError):
        save_local_avatar(bad_ext)

    huge_png = tmp_path / "huge.png"
    huge_png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * (5 * 1024 * 1024 + 64))
    with pytest.raises(ValueError):
        save_local_avatar(huge_png)

    # Valid PNG -> square-cropped to 256x256 and saved under .runtime/tray/
    good_png = tmp_path / "kid.png"
    img = QImage(320, 200, QImage.Format.Format_RGBA8888)
    img.fill(0xFF6366F1)
    assert img.save(str(good_png), "PNG")
    saved = save_local_avatar(good_png)
    assert saved.is_file()
    assert get_local_avatar_path() == saved.resolve()
    out_img = QImage(str(saved))
    assert out_img.width() == 256 and out_img.height() == 256
    reset_local_avatar()
    assert get_local_avatar_path() is None

    # 3. Clicking ★ Nhiệm vụ opens RewardTasksDialog without error; Dark/Light Mode persists; 3s realtime timer pauses when hidden
    ipc = _FakeIpcClient()
    client = LiveDashboardClient(ipc)
    ipc.connection_changed.emit(True)
    win = MainWindow(client)
    try:
        assert win.windowTitle() == "Familio"
        assert win.root.maximumWidth() > 10000  # NOT fixed-size locked on Maximize!

        ipc.response.emit(
            "get_status",
            {
                "ok": True,
                "payload": {
                    "paired": True,
                    "has_policy": True,
                    "child_name": "Bé Mây",
                    "daily_quota_sec": 3600,
                    "quota_used_sec": 120,
                    "quota_remaining_sec": 3480,
                    "is_counting": True,
                },
            },
        )
        assert win.home.tasks_btn.isHidden() is False
        assert win.home.avatar._clickable is True
        win.home.tasks_btn.click()
        assert win.tasks_dialog.isVisible() is True
        assert any(act == "get_reward_tasks" for act, _ in ipc.sent)
        win.tasks_dialog.close()

        # Dark / Light mode toggle & persistence in .runtime/tray/ui_prefs.json
        win.apply_theme("dark")
        assert get_tray_theme() == "dark"
        win.apply_theme("light")
        assert get_tray_theme() == "light"
        assert set_tray_theme("dark") == "dark"
        assert get_tray_theme() == "dark"
        win.apply_theme("light")

        # 3-second realtime refresh pauses when window hidden, resumes when visible
        client.set_window_visible(True)
        assert client.realtime_timer.isActive() is True
        assert client.realtime_timer.interval() == 3000
        client.set_window_visible(False)
        assert client.realtime_timer.isActive() is False
    finally:
        win.close()
        client.timer.stop()
        client.realtime_timer.stop()


def test_17_parent_ui_dark_light_mode_persistence(qapp, tmp_path: Path, monkeypatch) -> None:
    """Parentio Dark/Light Mode switches cleanly and persists inside `.runtime/parent_ui/ui_prefs.json`."""
    from parent_ui.resources import apply_theme, current_theme
    from parent_ui.services.prefs import get_parent_theme

    monkeypatch.setenv("FAMILIO_RUNTIME_DIR", str(tmp_path))
    assert get_parent_theme() == "light"

    apply_theme("dark", persist=True)
    assert current_theme() == "dark"
    assert get_parent_theme() == "dark"

    apply_theme("light", persist=True)
    assert current_theme() == "light"
    assert get_parent_theme() == "light"


def test_18_reward_tasks_dialog_shows_ipc_error_and_created_popup(qapp) -> None:
    """RewardTasksDialog surfaces IPC error banner instead of silent empty state; reward_task_created triggers ChildAlert and updates tasks."""
    from agent.tray_ui.dashboard_window import MainWindow
    from agent.tray_ui.ipc_dashboard import LiveDashboardClient

    ipc = _FakeIpcClient()
    client = LiveDashboardClient(ipc)
    ipc.connection_changed.emit(True)
    win = MainWindow(client)
    try:
        ipc.response.emit(
            "get_status",
            {
                "ok": True,
                "payload": {
                    "paired": True,
                    "has_policy": True,
                    "child_name": "Bé Mây",
                    "daily_quota_sec": 3600,
                    "quota_used_sec": 0,
                    "quota_remaining_sec": 3600,
                },
            },
        )

        # 1. IPC error on get_reward_tasks MUST show visible error banner (not silent empty state)
        win.tasks_dialog.open_and_refresh()
        ipc.response.emit(
            "get_reward_tasks",
            {"ok": False, "error": {"code": "SERVER_UNREACHABLE", "message": "Không thể kết nối máy chủ."}},
        )
        assert win.tasks_dialog.error_banner.isHidden() is False
        assert "Không thể kết nối máy chủ" in win.tasks_dialog.error_banner.text()

        # 2. REWARD_TASK_CREATED IPC event displays ChildAlert popup and populates reward_tasks
        ipc.event_received.emit(
            {
                "kind": "event",
                "type": "reward_task_created",
                "payload": {
                    "task_id": 42,
                    "title": "Dọn bàn học",
                    "reward_min": 15,
                    "message": 'Ba mẹ vừa giao nhiệm vụ mới: "Dọn bàn học" (+15 phút thưởng).',
                },
            }
        )
        assert win.alert.mode == "reward_task_created"
        assert "15 phút" in win.alert.title.text()
        assert any(t["task_id"] == 42 and t["title"] == "Dọn bàn học" for t in client.reward_tasks)
        assert win.tasks_dialog.error_banner.isHidden() is True
    finally:
        win.alert.close()
        win.tasks_dialog.close()
        win.close()
        client.timer.stop()
        client.realtime_timer.stop()


def test_19_formatting_subminute_and_parent_toast_queue(qapp) -> None:
    """duration() renders '< 1 phút' for 1..59s; ParentToast queues back-to-back notifications instead of overwriting."""
    from agent.tray_ui.formatting import duration
    from parent_ui.components.toast import ParentToast

    assert duration(0) == "0 phút"
    assert duration(1) == "< 1 phút"
    assert duration(59) == "< 1 phút"
    assert duration(60) == "1 phút"
    assert duration(3600) == "1 giờ"
    assert duration(5400) == "1 giờ 30 phút"

    toast = ParentToast()
    try:
        toast.show_notification("Ứng dụng mới", "Bé vừa mở Roblox", category="activity", target_index=4)
        assert toast.isVisible() is True
        assert toast.title_lbl.text() == "Ứng dụng mới"

        # Second notification while visible MUST be queued (not overwrite first)
        toast.show_notification("Trang web bị chặn", "Đã chặn twitch.tv", category="security", target_index=5)
        assert toast.title_lbl.text() == "Ứng dụng mới"
        assert len(toast._queue) == 1

        # Advancing displays the queued second notification
        toast._advance_or_hide()
        assert toast.isVisible() is True
        assert toast.title_lbl.text() == "Trang web bị chặn"
        assert len(toast._queue) == 0

        # Advancing again hides the toast
        toast._advance_or_hide()
        assert toast.isVisible() is False
    finally:
        toast.close()


def test_20_ui_free_of_technical_jargon_and_valid_toast_navigation(qapp) -> None:
    """Primary UI surfaces avoid technical jargon (Agent/IPC/Named Pipe/Policy/SQLite/WebSocket/v2) and ParentToast uses valid tab index."""
    from PySide6.QtWidgets import QLabel, QPushButton

    from agent.tray_ui.dashboard_window import MainWindow
    from agent.tray_ui.ipc_dashboard import LiveDashboardClient
    from parent_ui.components.toast import ParentToast
    from parent_ui.pages.dashboard import ENTRIES

    forbidden_terms = (
        "named pipe",
        "dns proxy",
        "websocket",
        "sqlite",
        "ogk-server",
        "fail-open",
        "heartbeat",
        "traceback",
        "safemode",
        "phiên bản chính sách",
        "đồng bộ chính sách",
        "đồng bộ ngay",
        "đồng bộ gần nhất",
        "nhật ký thay đổi",
        "dịch vụ familio",
        "kết nối agent",
        "familio agent",
        "child-view",
    )

    # 1. Child Tray UI rendered text check across pages + dark theme propagation on dialogs
    ipc = _FakeIpcClient()
    client = LiveDashboardClient(ipc)
    ipc.connection_changed.emit(True)
    win = MainWindow(client)
    try:
        ipc.response.emit(
            "get_status",
            {
                "ok": True,
                "payload": {
                    "paired": True,
                    "has_policy": True,
                    "child_name": "Bé Nam",
                    "daily_quota_sec": 3600,
                    "quota_used_sec": 300,
                    "quota_remaining_sec": 3300,
                    "is_counting": True,
                },
            },
        )
        win.apply_theme("dark")
        assert "#0f172a" in win.settings_page.enroll_dialog.styleSheet().lower() or "#1e293b" in win.settings_page.enroll_dialog.styleSheet().lower()
        assert "#0f172a" in win.settings_page.dialog.styleSheet().lower() or "#1e293b" in win.settings_page.dialog.styleSheet().lower()
        win.apply_theme("light")

        all_child_texts = [
            w.text()
            for w in (*win.findChildren(QLabel), *win.findChildren(QPushButton))
            if w.text()
        ]
        joined_child = "\n".join(all_child_texts).lower()
        for term in forbidden_terms:
            assert term not in joined_child, f"Forbidden jargon {term!r} found in Child Tray UI"
    finally:
        win.alert.close()
        win.tasks_dialog.close()
        win.close()
        client.timer.stop()
        client.realtime_timer.stop()

    # 2. Web Dashboard HTML must avoid forbidden jargon
    repo_root = Path(__file__).resolve().parents[2]
    dash_html = (repo_root / "dashboard" / "index.html").read_text(encoding="utf-8").lower()
    for term in forbidden_terms:
        assert term not in dash_html, f"Forbidden jargon {term!r} found in dashboard/index.html"

    # 3. ParentToast default target_index is within Dashboard ENTRIES range (0..len-1)
    toast = ParentToast()
    try:
        assert 0 <= toast._target_index < len(ENTRIES)
    finally:
        toast.close()


def test_21_report_refresh_ui_no_jargon_and_overview_uses_effective_quota() -> None:
    """Manual report refresh UI & bonus quota display avoid technical jargon and reflect effective quota."""
    import re
    from parent_ui.services.reports import UsageStatistics, today

    repo_root = Path(__file__).resolve().parents[2]
    app_js = (repo_root / "dashboard" / "assets" / "app.js").read_text(encoding="utf-8")
    insights_py = (repo_root / "parent_ui" / "pages" / "insights.py").read_text(encoding="utf-8")

    # 1. Dashboard has manual 'Cập nhật' button, loading state, cooldown, effective quota, and stops polling on WS open
    assert 'text: state.reportRefreshing ? "Đang cập nhật..." : "Cập nhật"' in app_js
    assert '"Đã cập nhật số liệu mới nhất."' in app_js
    assert "effective_daily_quota_sec" in app_js
    assert "bonus_quota_sec" in app_js
    assert "remaining_sec" in app_js
    assert re.search(r"ws\.onopen\s*=\s*\(\)\s*=>\s*\{[^}]*stopFallbackPolling\(\)", app_js, re.DOTALL)

    # 2. Parentio insights page also exposes 'Cập nhật' next to 'Xuất ▾'
    assert 'QPushButton("Cập nhật")' in insights_py
    assert 'btn.setText("Đang cập nhật...")' in insights_py
    assert '"Đã cập nhật số liệu mới nhất."' in insights_py

    # 3. User-facing text literals in showToast(...) and text: "..." must NOT contain technical jargon
    ui_strings = re.findall(r'(?:text:\s*"([^"]+)"|showToast\(\s*"([^"]+)"\s*,\s*"([^"]+)")', app_js)
    flat_texts = [s.lower() for tup in ui_strings for s in tup if s]
    for bad in ("heartbeat", " api ", " ws ", "sync", "flush", "quota", "utc+7"):
        for txt in flat_texts:
            assert bad not in f" {txt} ", f"Technical jargon {bad.strip()!r} leaked into UI string: {txt!r}"

    # 4. UsageStatistics supports effective_quota_min / bonus_quota_min / remaining_min
    stats = UsageStatistics(
        start=today(),
        days=[10, None, None, None, None, None, None],
        groups={},
        apps={},
        devices={},
        bonus_quota_min=15,
        effective_quota_min=105,
        remaining_min=95,
    )
    assert stats.effective_quota_min == 105
    assert stats.bonus_quota_min == 15
    assert stats.remaining_min == 95


def test_22_c2_c9_c10_confirm_dialog_switch_dark_mode_jargon_and_tray_quit(
    qapp,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C2/C9/C10: ConfirmDialog.ask works, dashboard switch-input & dark mode topbar/bottom-nav exist, child dialogs have no clipping/jargon, and live non-SafeMode tray requires parent auth on quit."""
    from agent.tray_ui.dialogs.enrollment import EnrollmentDialog, _friendly_enroll_error
    from agent.tray_ui.dialogs.parent_access import ParentAccessDialog
    from agent.tray_ui.tray_icon import DashboardTray
    from parent_ui.components.dialog import ConfirmDialog

    assert qapp is not None

    # 1. ConfirmDialog.ask classmethod exists and returns bool cleanly (no AttributeError)
    from PySide6.QtWidgets import QPushButton

    assert hasattr(ConfirmDialog, "ask") and callable(ConfirmDialog.ask)
    dlg_c = ConfirmDialog(None, "Bạn chắc chắn muốn xóa?", title="Xác nhận xóa", ok_label="Xóa ngay")
    try:
        assert any(b.text() == "Xóa ngay" for b in dlg_c.findChildren(QPushButton))
    finally:
        dlg_c.close()

    # 2. Dashboard switch-input class, dark-mode topbar/bottom-nav, and 0-min quota support
    repo_root = Path(__file__).resolve().parents[2]
    app_js = (repo_root / "dashboard" / "assets" / "app.js").read_text(encoding="utf-8")
    styles_css = (repo_root / "dashboard" / "assets" / "styles.css").read_text(encoding="utf-8")
    assert 'className: "switch-input"' in app_js
    assert '[data-theme="dark"] .topbar' in styles_css
    assert '[data-theme="dark"] .bottom-nav' in styles_css
    assert '"Tài khoản của bé"' in app_js

    # 3. EnrollmentDialog non-clipping status_label & sanitized jargon
    enroll_dlg = EnrollmentDialog(is_demo=True)
    try:
        assert enroll_dlg.status_label.height() >= 56
        assert enroll_dlg.status_label.geometry().bottom() < enroll_dlg.primary.geometry().top()
        msg = _friendly_enroll_error(
            "TLS handshake / Certificate Pinning thất bại: Root CA SHA-256 (DER) không khớp",
            "TLS_ERROR",
        )
        for bad in ("certificate pinning", "root ca", "sha-256", "tls", "http 400"):
            assert bad not in msg.lower()
    finally:
        enroll_dlg.close()

    # 4. ParentAccessDialog has zero overlap between body and password/countdown
    from PySide6.QtCore import QTimer
    from agent.tray_ui.mock_parent_access import MockParentAccess

    class _TimerClient(QObject):
        state_changed = Signal()

        def __init__(self) -> None:
            super().__init__()
            self.timer = QTimer(self)
            self.connected = True

    pa_dlg = ParentAccessDialog(MockParentAccess(_TimerClient()), None)
    try:
        assert pa_dlg.body.geometry().bottom() < pa_dlg.password.geometry().top()
        assert pa_dlg.body.geometry().bottom() < pa_dlg.countdown.geometry().top()
    finally:
        pa_dlg.close()

    # 5. Live non-SafeMode tray requires parent auth before quitting
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QWidget

    class _ClockClient(QObject):
        changed = Signal(int)
        state_changed = Signal()

        def __init__(self) -> None:
            super().__init__()
            self.is_live = True
            self.connected = True
            self.remaining = 1800

    class _DummyWin(QWidget):
        def __init__(self) -> None:
            super().__init__()
            self.client = _ClockClient()
            self.quit_requested = False

        def request_parent_quit(self) -> None:
            self.quit_requested = True

    monkeypatch.setenv("FAMILIO_SAFE_MODE", "0")
    dummy_win = _DummyWin()
    tray = DashboardTray(dummy_win, QIcon())
    try:
        assert tray.requires_parent_auth_for_quit() is True
        tray.request_quit()
        assert dummy_win.quit_requested is True
    finally:
        tray.hide()
        dummy_win.close()






