"""
Bộ kiểm thử tự động cho Bước 5 — Windows Named Pipe Local IPC Server (`agent/ipc/`).

Dùng tên ống dẫn ngẫu nhiên `\\\\.\\pipe\\FamilioAgent_Test_<uuid>` và `tmp_path`
để tuyệt đối không chạm vào pipe thật (`\\\\.\\pipe\\FamilioAgent`) hay dữ liệu sản xuất.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any
import uuid

import pytest
import win32con
import win32file
import win32security

import agent.ipc as ipc_pkg
from agent.enforcer.app_controller import AppController, EnforcerCoordinator
from agent.enforcer.dns_proxy import LocalDnsProxy
from agent.enforcer.screentime import ScreenTimeEnforcer, build_default_schedule_7x48
from agent.ipc.mock_tray_cli import NamedPipeTrayClient
from agent.ipc.pipe_server import (
    DEFAULT_PIPE_MODE,
    ERR_FORBIDDEN,
    ERR_INVALID_JSON,
    ERR_RATE_LIMITED,
    ERR_SERVER_UNREACHABLE,
    ERR_UNKNOWN_ACTION,
    MAX_MESSAGE_BYTES,
    PIPE_REJECT_REMOTE_CLIENTS,
    IpcPipeServer,
    build_pipe_security_attributes,
)
from agent.storage.crypto import compute_policy_hmac
from agent.storage.db import TZ_UTC7, LocalStorage

TEST_POLICY_SECRET: str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
TEST_REFRESH_TOKEN: str = "secret_refresh_token_never_expose_in_ipc_1234567890"
TEST_ACCESS_TOKEN: str = "secret_jwt_access_token_never_expose_in_ipc_abcdef"


def _make_unique_pipe_name() -> str:
    return rf"\\.\pipe\FamilioAgent_Test_{uuid.uuid4().hex[:12]}"


def _build_sample_policy(version: int = 3, daily_quota_min: int = 90) -> dict[str, Any]:
    return {
        "policy_id": 205,
        "child_id": 7,
        "policy_version": version,
        "updated_at": 1795537900,
        "daily_quota_min": daily_quota_min,
        "grace_period_sec": 60,
        "idle_timeout_sec": 300,
        "schedule_7x48": build_default_schedule_7x48(1),
        "group_budgets": {
            "games": {
                "daily_limit_sec": 2700,
                "grace_period_sec": 60,
                "kill_on_lock": True,
                "apps": [{"app_name": "Solitaire.exe", "exe_names": ["solitaire.exe"]}],
            },
            "creative": {
                "daily_limit_sec": 3600,
                "grace_period_sec": 60,
                "kill_on_lock": False,
                "apps": [{"app_name": "mspaint.exe", "exe_names": ["mspaint.exe"]}],
            },
        },
        "dns_control": {
            "enforce_safesearch": True,
            "blocked_categories": ["social_media", "inappropriate"],
            "blocked_domains": ["tiktok.com"],
            "allowed_domains": ["khanacademy.org"],
        },
    }


def _create_wired_components(
    tmp_path: Path,
    *,
    policy_version: int = 3,
    daily_quota_min: int = 90,
) -> tuple[LocalStorage, ScreenTimeEnforcer, AppController, LocalDnsProxy, EnforcerCoordinator]:
    db_path = tmp_path / "ipc_test_agent.db"
    storage = LocalStorage(db_path=db_path)
    storage.save_device_config(
        device_id="77-11111111-2222-3333-4444-555555555555",
        child_id=7,
        refresh_token=TEST_REFRESH_TOKEN,
        policy_secret=TEST_POLICY_SECRET,
    )
    policy = _build_sample_policy(
        version=policy_version,
        daily_quota_min=daily_quota_min,
    )
    sig = compute_policy_hmac(policy, TEST_POLICY_SECRET)
    storage.save_policy(policy, sig, policy_secret_hex=TEST_POLICY_SECRET)

    fixed_wall = datetime(2026, 11, 27, 14, 30, 0, tzinfo=TZ_UTC7)
    storage.update_sync_state(
        quota_date="2026-11-27",
        quota_used_sec=1200,
        group_used={"games": 600, "creative": 300},
        fail_open_active=False,
        lock_active=False,
        lock_remaining_sec=0.0,
        lock_reason="",
    )

    screentime = ScreenTimeEnforcer(
        storage=storage,
        dry_run=True,
        wall_time_fn=lambda: fixed_wall,
        idle_sec_fn=lambda: 12.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: True,
    )
    app_controller = AppController(
        storage=storage,
        dry_run=True,
        wall_time_fn=lambda: fixed_wall,
        process_iter_fn=lambda: [],
    )
    app_controller._last_monitored_apps_summary = [
        {"pid": 1234, "app_name": "Solitaire.exe", "process_name": "Solitaire.exe"},
        {"pid": 5678, "app_name": "mspaint.exe", "process_name": "mspaint.exe"},
    ]
    coordinator = EnforcerCoordinator(
        storage=storage,
        screentime=screentime,
        app_controller=app_controller,
        dry_run_lock=True,
        dry_run_apps=True,
    )
    dns_proxy = LocalDnsProxy(storage=storage, host="127.0.0.1", port=0)
    return storage, screentime, app_controller, dns_proxy, coordinator


class _StubSyncClient:
    """Fake SyncClient kiểm soát phản hồi đồng bộ và đẩy sự kiện cho test end-to-end."""

    def __init__(
        self,
        storage: LocalStorage,
        *,
        dns_proxy: Any = None,
        app_controller: Any = None,
        screentime: Any = None,
        next_policy_version: int = 12,
        offline: bool = False,
    ) -> None:
        self.storage = storage
        self.dns_proxy = dns_proxy
        self.app_controller = app_controller
        self.screentime = screentime
        self.next_policy_version = next_policy_version
        self.offline = offline
        self.sync_calls: list[bool] = []
        self.flush_calls: int = 0
        self.access_token = TEST_ACCESS_TOKEN

    def get_trusted_time(self) -> int:
        return 1795538000

    def sync_policy_if_needed(
        self,
        latest_policy_version: int | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        self.sync_calls.append(bool(force))
        if self.offline:
            return {
                "ok": False,
                "synced": False,
                "offline": True,
                "policy_version": 3,
            }
        new_policy = _build_sample_policy(
            version=self.next_policy_version,
            daily_quota_min=120,
        )
        sig = compute_policy_hmac(new_policy, TEST_POLICY_SECRET)
        self.storage.save_policy(new_policy, sig, policy_secret_hex=TEST_POLICY_SECRET)
        if self.dns_proxy is not None:
            self.dns_proxy.reload_policy(new_policy)
        if self.app_controller is not None:
            self.app_controller.reload_policy(new_policy)
        if self.screentime is not None:
            self.screentime.reload_policy(new_policy)
        return {
            "ok": True,
            "synced": True,
            "hmac_valid": True,
            "policy_id": new_policy["policy_id"],
            "policy_version": self.next_policy_version,
            "policy": new_policy,
        }

    def flush_events(self, *, batch_limit: int = 200, max_batches: int = 20) -> dict[str, Any]:
        self.flush_calls += 1
        if self.offline:
            return {"ok": False, "offline": True, "batches_sent": 0, "events_sent": 0}
        return {"ok": True, "offline": False, "batches_sent": 1, "events_sent": 1}


# =============================================================================
# 1. KIỂM TRA DACL & CỜ CHẶN MẠNG LAN
# =============================================================================


def test_01_dacl_security_attributes_and_reject_remote_clients(tmp_path: Path) -> None:
    """
    Xác minh `build_pipe_security_attributes()` tạo đúng 3 ACE cho:
    - SYSTEM (`WinLocalSystemSid`): `GENERIC_ALL`
    - Administrators (`WinBuiltinAdministratorsSid`): `GENERIC_ALL`
    - Authenticated Users (`WinAuthenticatedUserSid`): chỉ `GENERIC_READ | GENERIC_WRITE`
    và chế độ ống dẫn bắt buộc bật cờ `PIPE_REJECT_REMOTE_CLIENTS`.
    """
    sa = build_pipe_security_attributes()
    assert not sa.bInheritHandle

    sd = sa.SECURITY_DESCRIPTOR
    dacl = sd.GetSecurityDescriptorDacl()
    assert dacl is not None
    assert dacl.GetAceCount() == 3

    expected_system = win32security.CreateWellKnownSid(
        win32security.WinLocalSystemSid, None
    )
    expected_admins = win32security.CreateWellKnownSid(
        win32security.WinBuiltinAdministratorsSid, None
    )
    expected_auth = win32security.CreateWellKnownSid(
        win32security.WinAuthenticatedUserSid, None
    )

    generic_all_u32 = win32con.GENERIC_ALL & 0xFFFFFFFF
    generic_rw_u32 = (win32con.GENERIC_READ | win32con.GENERIC_WRITE) & 0xFFFFFFFF

    ace_map: dict[str, tuple[int, int]] = {}
    for idx in range(dacl.GetAceCount()):
        (ace_type, _ace_flags), mask, sid = dacl.GetAce(idx)
        sid_str = win32security.ConvertSidToStringSid(sid)
        ace_map[sid_str] = (ace_type, mask & 0xFFFFFFFF)

    sys_sid_str = win32security.ConvertSidToStringSid(expected_system)
    adm_sid_str = win32security.ConvertSidToStringSid(expected_admins)
    auth_sid_str = win32security.ConvertSidToStringSid(expected_auth)

    assert ace_map[sys_sid_str] == (win32security.ACCESS_ALLOWED_ACE_TYPE, generic_all_u32)
    assert ace_map[adm_sid_str] == (win32security.ACCESS_ALLOWED_ACE_TYPE, generic_all_u32)
    assert ace_map[auth_sid_str] == (win32security.ACCESS_ALLOWED_ACE_TYPE, generic_rw_u32)
    assert ace_map[auth_sid_str][1] != generic_all_u32

    assert (DEFAULT_PIPE_MODE & PIPE_REJECT_REMOTE_CLIENTS) == PIPE_REJECT_REMOTE_CLIENTS
    server = IpcPipeServer(
        pipe_name=_make_unique_pipe_name(),
        storage=LocalStorage(db_path=tmp_path / "dacl_check.db"),
    )
    assert (server.pipe_mode & PIPE_REJECT_REMOTE_CLIENTS) == PIPE_REJECT_REMOTE_CLIENTS


# =============================================================================
# 2. ĐẤU DÂY THẬT END-TO-END QUA WINDOWS NAMED PIPE
# =============================================================================


def test_02_end_to_end_named_pipe_wired_with_storage_enforcers_and_sync(
    tmp_path: Path,
) -> None:
    """
    Khởi động `IpcPipeServer` đấu dây thật với `LocalStorage` + 3 Enforcer + `SyncClient`,
    gửi đầy đủ 4 lệnh Hợp đồng 2 (`ping`, `get_status`, `request_extra_time`, `force_sync`)
    và kiểm tra giới hạn tần suất (`RATE_LIMITED`), đẩy sự kiện (`event`), ủy quyền loa
    (`audio_mute`), đồng thời đảm bảo tuyệt đối không rò rỉ token/secret nào.
    """
    storage, screentime, app_controller, dns_proxy, coordinator = (
        _create_wired_components(tmp_path)
    )
    sync_client = _StubSyncClient(
        storage=storage,
        dns_proxy=dns_proxy,
        app_controller=app_controller,
        screentime=screentime,
        next_policy_version=12,
    )

    clock = [1000.0]
    pipe_name = _make_unique_pipe_name()

    with IpcPipeServer(
        pipe_name=pipe_name,
        storage=storage,
        screentime=screentime,
        app_controller=app_controller,
        dns_proxy=dns_proxy,
        sync_client=sync_client,
        coordinator=coordinator,
        monotonic_fn=lambda: clock[0],
        wall_time_fn=lambda: datetime(2026, 11, 27, 14, 30, 0, tzinfo=TZ_UTC7),
    ) as server:
        with NamedPipeTrayClient(pipe_name=pipe_name) as client:
            # 1) ping
            ping_resp, ping_ms = client.send_request("ping", {}, req_id="req-ping-1")
            assert ping_ms >= 0.0
            assert ping_resp == {
                "kind": "response",
                "id": "req-ping-1",
                "ok": True,
                "payload": {"status": "alive"},
            }

            # 2) get_status phản ánh đúng trạng thái thực tế trong Enforcers + SQLite
            st_resp, _ = client.send_request("get_status", {}, req_id="req-status-1")
            assert st_resp["kind"] == "response"
            assert st_resp["id"] == "req-status-1"
            assert st_resp["ok"] is True

            payload = st_resp["payload"]
            assert payload["quota_date"] == "2026-11-27"
            assert payload["daily_quota_sec"] == 5400  # 90 phút
            assert payload["quota_used_sec"] == 1200.0
            assert payload["quota_remaining_sec"] == 4200.0
            assert payload["is_counting"] is True
            assert payload["is_idle"] is False
            assert payload["is_locked_screen"] is False
            assert payload["fail_open_active"] is False
            assert payload["lock_active"] is False
            assert payload["lock_remaining_sec"] == 0.0
            assert payload["lock_reason"] == ""
            assert payload["next_allowed_time"] is None
            assert payload["group_usage"]["games"]["used_sec"] == 600.0
            assert payload["group_usage"]["games"]["limit_sec"] == 2700
            assert payload["group_usage"]["games"]["remaining_sec"] == 2100.0
            assert payload["group_usage"]["games"]["kill_on_lock"] is True
            assert payload["group_usage"]["creative"]["used_sec"] == 300.0
            assert payload["group_usage"]["creative"]["kill_on_lock"] is False
            assert payload["active_monitored_apps"] == ["Solitaire.exe", "mspaint.exe"]

            # Đảm bảo tuyệt đối không lộ secret nào qua Named Pipe
            raw_dump = json.dumps(st_resp, ensure_ascii=False)
            assert TEST_REFRESH_TOKEN not in raw_dump
            assert TEST_POLICY_SECRET not in raw_dump
            assert TEST_ACCESS_TOKEN not in raw_dump

            # Thay đổi trạng thái thực tế trên Enforcers (khóa + Fail-Open DNS) -> kiểm tra cập nhật tức thì
            screentime.lock_now(reason="quota_exceeded", safe_mode=True)
            dns_proxy.set_fail_open(True)
            st_locked, _ = client.send_request("get_status", {}, req_id="req-status-2")
            assert st_locked["payload"]["lock_active"] is True
            assert st_locked["payload"]["lock_reason"] == "quota_exceeded"
            assert st_locked["payload"]["next_allowed_time"] == "2026-11-28T00:00:00+07:00"
            assert st_locked["payload"]["fail_open_active"] is True

            # 3) request_extra_time -> ghi event_queue trong SQLite + gọi SyncClient + chống spam 60s
            ext_resp, _ = client.send_request(
                "request_extra_time",
                {
                    "requested_minutes": 15,
                    "reason": "Em cần nộp bài tập Tin học trên web trường",
                },
                req_id="req-ext-1",
            )
            assert ext_resp["ok"] is True
            assert ext_resp["payload"]["status"] == "pending"
            assert ext_resp["payload"]["request_id"].startswith("ext-")
            assert sync_client.flush_calls == 1

            batch = storage.get_unsynced_batch(limit=50)
            assert batch is not None
            _batch_key, events = batch
            unlock_reqs = [e for e in events if e["type"] == "unlock_request"]
            assert len(unlock_reqs) == 1
            assert unlock_reqs[0]["duration_sec"] == 900

            # Gửi lại sau 10s (< 60s) -> RATE_LIMITED
            clock[0] += 10.0
            ext_rl, _ = client.send_request(
                "request_extra_time",
                {"requested_minutes": 10, "reason": "Xin thêm"},
                req_id="req-ext-2",
            )
            assert ext_rl["ok"] is False
            assert ext_rl["error"]["code"] == ERR_RATE_LIMITED

            # Kiểm tra đầu vào không hợp lệ cho request_extra_time (phút ngoài 5..120)
            ext_bad, _ = client.send_request(
                "request_extra_time",
                {"requested_minutes": 3, "reason": "Quá ngắn"},
                req_id="req-ext-bad",
            )
            assert ext_bad["ok"] is False
            assert ext_bad["error"]["code"] == ERR_INVALID_JSON

            # 4) force_sync -> gọi SyncClient hot-reload policy v12 (120 phút) + chống spam 10s
            sync_resp, _ = client.send_request("force_sync", {}, req_id="req-sync-1")
            assert sync_resp["ok"] is True
            assert sync_resp["payload"]["synced"] is True
            assert sync_resp["payload"]["policy_version"] == 12
            assert sync_client.sync_calls == [True]
            assert screentime.daily_quota_sec == 7200  # Đã nạp nóng 120 phút

            # Gọi lại ngay sau 3s (< 10s) -> RATE_LIMITED
            clock[0] += 3.0
            sync_rl, _ = client.send_request("force_sync", {}, req_id="req-sync-2")
            assert sync_rl["ok"] is False
            assert sync_rl["error"]["code"] == ERR_RATE_LIMITED

            # Sau 11s và giả lập Server mất mạng -> SERVER_UNREACHABLE
            clock[0] += 11.0
            sync_client.offline = True
            sync_off, _ = client.send_request("force_sync", {}, req_id="req-sync-3")
            assert sync_off["ok"] is False
            assert sync_off["error"]["code"] == ERR_SERVER_UNREACHABLE

            # 5) Sự kiện đẩy chủ động từ Agent -> Tray UI (`event`)
            delivered = server.push_quota_warning(remaining_min=5)
            assert delivered == 1
            ev_msg = client.read_json()
            assert ev_msg["kind"] == "event"
            assert ev_msg["type"] == "quota_warning"
            assert ev_msg["payload"]["remaining_min"] == 5

            # 6) Lệnh ủy quyền âm thanh Agent -> Tray UI (`command` -> `response`) lưu vào SQLite
            cmd_result_holder: dict[str, Any] = {}

            def _send_audio_cmd() -> None:
                cmd_result_holder["resp"] = server.send_audio_mute(
                    send_media_stop=True, timeout=3.0
                )

            t = threading.Thread(target=_send_audio_cmd, daemon=True)
            t.start()

            cmd_msg = client.read_json()
            assert cmd_msg["kind"] == "command"
            assert cmd_msg["action"] == "audio_mute"
            assert cmd_msg["payload"] == {"send_media_stop": True}

            reply = {
                "kind": "response",
                "id": cmd_msg["id"],
                "ok": True,
                "payload": {"was_muted": True, "is_muted": True},
            }
            client.send_raw((json.dumps(reply) + "\n").encode("utf-8"))
            t.join(timeout=3.0)

            assert cmd_result_holder["resp"]["ok"] is True
            assert storage.get_sync_state()["was_muted_before_lock"] is True


# =============================================================================
# 3. RECONNECT NHIỀU LẦN & CLIENT NGẮT KẾT NỐI ĐỘT NGỘT
# =============================================================================


def test_03_abrupt_client_disconnect_and_repeated_reconnects(tmp_path: Path) -> None:
    """
    Client 1 kết nối, gửi dở dữ liệu rồi đóng handle đột ngột giữa chừng ->
    Client 2 và nhiều chu kỳ kết nối lại liên tiếp sau đó vẫn hoạt động ổn định.
    """
    storage = LocalStorage(db_path=tmp_path / "reconnect.db")
    pipe_name = _make_unique_pipe_name()

    with IpcPipeServer(pipe_name=pipe_name, storage=storage):
        # Client 1: mở kết nối, gửi 1 ping OK, gửi nửa gói JSON chưa có '\n' rồi ngắt ngang
        raw_handle = win32file.CreateFile(
            pipe_name,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0,
            None,
            win32file.OPEN_EXISTING,
            0,
            None,
        )
        win32file.WriteFile(
            raw_handle,
            b'{"kind":"request","id":"c1","action":"ping","payload":{}}\n',
        )
        _hr, first_reply = win32file.ReadFile(raw_handle, 4096)
        assert json.loads(first_reply.decode("utf-8"))["ok"] is True

        # Bơm dữ liệu dở dang rồi đóng đột ngột không đọc tiếp
        win32file.WriteFile(raw_handle, b'{"kind":"request","id":"broken"')
        win32file.CloseHandle(raw_handle)

        # Client 2..6: kết nối lại liên tục ngay sau đó vẫn nhận phản hồi đầy đủ
        for idx in range(5):
            with NamedPipeTrayClient(pipe_name=pipe_name) as client:
                resp, _ = client.send_request("ping", {}, req_id=f"reconn-{idx}")
                assert resp["ok"] is True
                assert resp["id"] == f"reconn-{idx}"
                assert resp["payload"]["status"] == "alive"


# =============================================================================
# 4. BẢO VỆ PAYLOAD LỖI, LỆNH LẠ, LỆNH CẤM & PAYLOAD QUÁ KHỔ (> 64 KB)
# =============================================================================


def test_04_malformed_json_forbidden_unknown_and_oversized_payload_protection(
    tmp_path: Path,
) -> None:
    """
    Kiểm tra chống JSON hỏng, lệnh bị cấm (`FORBIDDEN`), lệnh lạ (`UNKNOWN_ACTION`)
    và payload vượt quá 64 KB (trả lỗi chuẩn `INVALID_JSON`, đóng phiên vi phạm gọn,
    và server vẫn sống ổn định phục vụ phiên tiếp theo).
    """
    storage = LocalStorage(db_path=tmp_path / "malicious.db")
    pipe_name = _make_unique_pipe_name()

    with IpcPipeServer(pipe_name=pipe_name, storage=storage):
        with NamedPipeTrayClient(pipe_name=pipe_name) as client:
            # 1) JSON hỏng cú pháp
            resp_bad, _ = client.send_raw_text("{this is not valid json")
            assert resp_bad["kind"] == "response"
            assert resp_bad["ok"] is False
            assert resp_bad["error"]["code"] == ERR_INVALID_JSON

            # 2) Hành động đặc quyền bị cấm từ phía Tray UI -> FORBIDDEN
            resp_forbid, _ = client.send_request("unlock", {}, req_id="forbid-1")
            assert resp_forbid["ok"] is False
            assert resp_forbid["id"] == "forbid-1"
            assert resp_forbid["error"]["code"] == ERR_FORBIDDEN

            # 3) Giả mạo chiều bản tin `kind: "command"` từ Tray UI -> FORBIDDEN
            resp_spoof, _ = client.send_raw_text(
                json.dumps({
                    "kind": "command",
                    "id": "spoof-1",
                    "action": "audio_mute",
                    "payload": {},
                })
            )
            assert resp_spoof["ok"] is False
            assert resp_spoof["error"]["code"] == ERR_FORBIDDEN

            # 4) Hành động lạ không nằm trong Hợp đồng 2 -> UNKNOWN_ACTION
            resp_unk, _ = client.send_request("teleport_now", {}, req_id="unk-1")
            assert resp_unk["ok"] is False
            assert resp_unk["id"] == "unk-1"
            assert resp_unk["error"]["code"] == ERR_UNKNOWN_ACTION

            # 5) Payload vượt quá 64 KB (> 65536 bytes) -> trả INVALID_JSON và đóng phiên đó
            oversized_str = "A" * (MAX_MESSAGE_BYTES + 4096)
            oversized_frame = json.dumps({
                "kind": "request",
                "id": "big-1",
                "action": "ping",
                "payload": {"junk": oversized_str},
            })
            resp_big, _ = client.send_raw_text(oversized_frame)
            assert resp_big["kind"] == "response"
            assert resp_big["ok"] is False
            assert resp_big["error"]["code"] == ERR_INVALID_JSON

        # 6) Phiên mới kết nối ngay sau payload quá khổ vẫn hoạt động hoàn toàn bình thường
        with NamedPipeTrayClient(pipe_name=pipe_name) as healthy_client:
            resp_ok, _ = healthy_client.send_request("ping", {}, req_id="after-attack")
            assert resp_ok["ok"] is True
            assert resp_ok["payload"] == {"status": "alive"}


# =============================================================================
# 5. DỪNG SẠCH KHÔNG TREO (< 2s) & KHÔNG PHÁT SINH RuntimeWarning
# =============================================================================


def test_05_clean_stop_without_hang_and_cli_no_runtime_warning(tmp_path: Path) -> None:
    """
    Xác minh:
    - `server.stop()` kết thúc nhanh (< 2.0s) cả khi đang rảnh chờ `ConnectNamedPipe`
      lẫn khi vẫn đang có máy khách giữ kết nối mở.
    - Chạy `python -W error::RuntimeWarning -m agent.ipc.pipe_server --help` và
      `python -W error::RuntimeWarning -m agent.ipc.mock_tray_cli --help` thoát sạch với mã 0.
    - Package `agent.ipc` hỗ trợ lazy export chuẩn PEP 562.
    """
    storage = LocalStorage(db_path=tmp_path / "stop_fast.db")

    # Kịch bản A: stop() khi không có client nào (đang chờ ConnectNamedPipe)
    server_idle = IpcPipeServer(
        pipe_name=_make_unique_pipe_name(),
        storage=storage,
    )
    server_idle.start()
    assert server_idle.is_running is True
    t0 = time.monotonic()
    server_idle.stop(timeout=2.0)
    elapsed_idle = time.monotonic() - t0
    assert server_idle.is_running is False
    assert elapsed_idle < 2.0

    # Kịch bản B: stop() khi đang có client giữ kết nối mở (đang chờ ReadFile)
    pipe_name_busy = _make_unique_pipe_name()
    server_busy = IpcPipeServer(pipe_name=pipe_name_busy, storage=storage)
    server_busy.start()
    client = NamedPipeTrayClient(pipe_name=pipe_name_busy)
    client.connect()
    try:
        resp, _ = client.send_request("ping", {}, req_id="pre-stop")
        assert resp["ok"] is True

        t1 = time.monotonic()
        server_busy.stop(timeout=2.0)
        elapsed_busy = time.monotonic() - t1
        assert server_busy.is_running is False
        assert elapsed_busy < 2.0
    finally:
        client.close()

    # Kịch bản C: CLI chạy với `-W error::RuntimeWarning` không phát sinh cảnh báo
    repo_root = Path(__file__).resolve().parent.parent
    for mod in ("agent.ipc.pipe_server", "agent.ipc.mock_tray_cli"):
        proc = subprocess.run(
            [sys.executable, "-W", "error::RuntimeWarning", "-m", mod, "--help"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, (
            f"Module {mod} --help thất bại (rc={proc.returncode}): {proc.stderr}"
        )
        assert "RuntimeWarning" not in proc.stderr

    # Kiểm tra PEP 562 lazy import từ package agent.ipc
    assert ipc_pkg.IpcPipeServer is IpcPipeServer
    assert ipc_pkg.build_pipe_security_attributes is build_pipe_security_attributes
    assert ipc_pkg.NamedPipeTrayClient is NamedPipeTrayClient
    assert "IpcPipeServer" in dir(ipc_pkg)
    with pytest.raises(AttributeError):
        _ = getattr(ipc_pkg, "non_existent_ipc_symbol")


def test_06_dns_proxy_blocked_domain_pushes_ipc_event_with_dedup(
    tmp_path: Path,
) -> None:
    """
    Xác minh LocalDnsProxy nối callback `on_decision` qua `IpcPipeServer.attach_enforcer_callbacks()`
    tự động đẩy sự kiện `blocked_domain` (F1/F2 minh bạch) sang Tray UI kèm lọc trùng 5 giây.
    """
    from agent.enforcer.dns_proxy import LocalDnsProxy

    storage = LocalStorage(db_path=tmp_path / "dns_ipc.db")
    clock = {"mono": 100.0}
    dns_proxy = LocalDnsProxy(
        storage=storage,
        host="127.0.0.1",
        port=0,
        policy={
            "policy_id": 55,
            "dns_control": {
                "enforce_safesearch": True,
                "blocked_categories": ["social_media"],
                "blocked_domains": ["example-blocked.test"],
                "allowed_domains": [],
                "category_domains": {
                    "social_media": ["tiktok.com"],
                },
            },
        },
        monotonic_fn=lambda: clock["mono"],
    )

    pushed: list[tuple[str, dict[str, Any]]] = []
    srv = IpcPipeServer(
        pipe_name=_make_unique_pipe_name(),
        storage=storage,
        dns_proxy=dns_proxy,
        monotonic_fn=lambda: clock["mono"],
        auto_wire_enforcer_callbacks=True,
    )
    srv.broadcast_event = lambda ev_type, pl: (  # type: ignore[method-assign]
        pushed.append((ev_type, pl)) or 1
    )

    from dnslib import DNSRecord

    q_tiktok = DNSRecord.question("m.tiktok.com", "A").pack()
    dns_proxy.handle_raw_query(q_tiktok)
    assert len(pushed) == 1
    ev_type, ev_pl = pushed[0]
    assert ev_type == "blocked_domain"
    assert ev_pl["domain"] == "tiktok.com"
    assert ev_pl["reason"] == "blocked_category"
    assert ev_pl["category"] == "social_media"
    assert "Mạng xã hội" in ev_pl["message"]

    # Truy vấn lại trong cửa sổ 5 giây -> lọc trùng, không spam thêm sự kiện
    clock["mono"] += 2.0
    dns_proxy.handle_raw_query(q_tiktok)
    assert len(pushed) == 1

    # Qua 5 giây -> phát lại bình thường; đồng thời kiểm tra blocked_domains trực tiếp
    clock["mono"] += 4.0
    q_direct = DNSRecord.question("example-blocked.test", "A").pack()
    dns_proxy.handle_raw_query(q_direct)
    assert len(pushed) == 2
    assert pushed[1][0] == "blocked_domain"
    assert pushed[1][1]["domain"] == "example-blocked.test"
    assert pushed[1][1]["reason"] == "blocked_domain"
    assert pushed[1][1]["category"] is None
    storage.close()


def test_ipc_enroll_action_security_and_tcp_loopback(tmp_path: Path) -> None:
    """
    Xác minh lệnh IPC `enroll` (ủy quyền Agent ghi DPAPI + nạp nóng phiên, tuyệt đối không lộ token),
    các mã lỗi valid/invalid/unreachable, sự kiện `device_revoked`, và chế độ TCP loopback-only.
    """
    import socket as _socket

    from agent.network.auth_manager import AuthError

    # 1. Từ chối địa chỉ TCP ngoài loopback
    with pytest.raises(ValueError):
        IpcPipeServer(
            pipe_name=_make_unique_pipe_name(),
            tcp_address=("0.0.0.0", 0),
            auto_wire_enforcer_callbacks=False,
        )

    calls: list[tuple[str, str]] = []

    def fake_enroll(url: str, code: str) -> dict[str, Any]:
        calls.append((url, code))
        if code == "EXPD-0000":
            raise AuthError("Mã ghép đôi đã hết hạn hoặc không hợp lệ.")
        if code == "DOWN-0000":
            raise ConnectionError("Server không phản hồi.")
        # Giả lập callback trả kèm bí mật -> IPC Server phải lọc bỏ tuyệt đối!
        return {
            "device_id": "1-dev-ipc-enroll",
            "child_id": 3,
            "access_token": "SECRET_ACCESS_TOKEN_MUST_NOT_LEAK",
            "refresh_token": "SECRET_REFRESH_TOKEN_MUST_NOT_LEAK",
            "policy_secret": "SECRET_POLICY_KEY_MUST_NOT_LEAK",
        }

    clock = {"mono": 100.0}
    srv = IpcPipeServer(
        pipe_name=_make_unique_pipe_name(),
        on_enroll=fake_enroll,
        tcp_address=("127.0.0.1", 0),
        enroll_cooldown_sec=0.0,
        monotonic_fn=lambda: clock["mono"],
        auto_wire_enforcer_callbacks=False,
    )
    srv.start()
    try:
        assert srv.tcp_bound_port is not None and srv.tcp_bound_port > 0
        with _socket.create_connection(("127.0.0.1", srv.tcp_bound_port), timeout=2.0) as sock:
            sock.settimeout(2.0)

            def _rpc(action: str, payload: dict[str, Any]) -> dict[str, Any]:
                frame = {
                    "kind": "request",
                    "id": f"r-{uuid.uuid4().hex[:6]}",
                    "action": action,
                    "timestamp": "2026-12-15T00:00:00+07:00",
                    "payload": payload,
                }
                sock.sendall((json.dumps(frame) + "\n").encode("utf-8"))
                buf = b""
                while b"\n" not in buf:
                    buf += sock.recv(4096)
                return json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))

            # a) Mã sai / hết hạn -> FORBIDDEN
            r_bad = _rpc("enroll", {"server_url": "https://127.0.0.1:8443", "enroll_code": "EXPD0000"})
            assert r_bad["ok"] is False
            assert r_bad["error"]["code"] == "FORBIDDEN"

            # b) Mất kết nối Server -> SERVER_UNREACHABLE
            r_down = _rpc("enroll", {"server_url": "https://127.0.0.1:8443", "enroll_code": "DOWN-0000"})
            assert r_down["ok"] is False
            assert r_down["error"]["code"] == "SERVER_UNREACHABLE"

            # c) Mã hợp lệ -> thành công & KHÔNG rò rỉ token/policy_secret
            r_ok = _rpc("enroll", {"server_url": "https://127.0.0.1:8443/", "enroll_code": "a7k9m2p4"})
            assert r_ok["ok"] is True
            pl = r_ok["payload"]
            assert pl["enrolled"] is True
            assert pl["device_id"] == "1-dev-ipc-enroll"
            assert pl["child_id"] == 3
            assert pl["server_url"] == "https://127.0.0.1:8443"
            raw_json = json.dumps(r_ok)
            assert "SECRET_ACCESS_TOKEN" not in raw_json
            assert "SECRET_REFRESH_TOKEN" not in raw_json
            assert "SECRET_POLICY_KEY" not in raw_json
            assert calls[-1] == ("https://127.0.0.1:8443", "A7K9-M2P4")

            # d) Đẩy sự kiện device_revoked tới client TCP đang kết nối
            delivered = srv.push_device_revoked(reason="device_revoked")
            assert delivered == 1
            ev_buf = b""
            while b"\n" not in ev_buf:
                ev_buf += sock.recv(4096)
            ev = json.loads(ev_buf.split(b"\n", 1)[0].decode("utf-8"))
            assert ev["kind"] == "event"
            assert ev["type"] == "device_revoked"
            assert ev["payload"]["reason"] == "device_revoked"
    finally:
        srv.stop(timeout=2.0)
