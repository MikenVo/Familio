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
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen", FAMILIO_IPC_MODE="tcp")

    tray_proc = subprocess.run(
        [sys.executable, "-m", "agent.tray_ui", "--agent", "--check-startup"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=25,
    )
    assert tray_proc.returncode == 0, f"Tray startup failed: {tray_proc.stderr}"

    parent_proc = subprocess.run(
        [sys.executable, "-m", "parent_ui", "--server", "https://127.0.0.1:8443", "--check-startup"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=25,
    )
    assert parent_proc.returncode == 0, f"Parentio startup failed: {parent_proc.stderr}"
