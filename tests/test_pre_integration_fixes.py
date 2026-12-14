"""
Bộ kiểm thử tự động nghiệm thu 6 hạng mục vá lỗi tiền ghép nối Online Bước 1 (Bước 8.5):

1. [Blocker — C3a] `group_budgets` parser đọc đúng `"group_id"` (ưu tiên `group_id -> group -> group_name -> name -> id`)
   và xử lý `"daily_limit_min": null` là không giới hạn (`limit_sec=None`, không rơi về 3600s, không kill nhóm).
2. [Blocker — C3b] Chế độ `app_control.mode == "ALLOWLIST"` cho phép `allowed_apps` (tên & SHA-256)
   cùng System Whitelist, và chặn/kết thúc mọi ứng dụng ngoài danh sách (`reason="allowlist_not_permitted"`).
3. [Blocker — D4] `WIPE_LOCAL_DATA` (cả qua WebSocket lẫn Heartbeat `pending_commands`) chỉ xóa sự kiện
   và cache hoạt động cục bộ, GIỮ NGUYÊN DPAPI/token/`device_config` để gửi `ACK` (WS & REST) thành công
   mà không ném `ReEnrollmentRequiredError`.
4. [Non-blocker — D1] `sync_runner.py --enroll` lưu đầy đủ `device_id`, `child_id`, `policy_secret`
   vào `LocalStorage.device_config` giống `agent/main.py`.
5. [Non-blocker — B3] Tôn trọng header `Retry-After` khi gặp HTTP `429` (hợp lệ, vượt trần 300s, sai định dạng,
   không phân biệt hoa/thường, dừng sạch với `stop_event`, và tích hợp trong `AuthManager` + `SyncClient`).
6. [Non-blocker — D3 & E2]
   - `request_extra_time` có `reason` ghi đúng 7 trường chuẩn F3 (`subject` gọn, không xuống dòng, <= 120 ký tự).
   - Thực thi `ADD_TIME` qua `CommandDispatcher` đẩy sự kiện `extra_time_result` qua Named Pipe (`IpcPipeServer`)
     khớp 100% Hợp đồng 2 (Mục 4.2.E).
   - `WsClient` phản hồi phòng thủ `{"msg_type": "PONG", "ts": ...}` khi nhận khung JSON `{"msg_type": "PING"}`.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
import hashlib
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import threading
import time
from typing import Any
import uuid

import httpx
import pytest
import win32file
import win32pipe

from agent.enforcer.app_controller import (
    AppController,
    EnforcerCoordinator,
    _parse_group_budgets,
)
from agent.enforcer.screentime import ScreenTimeEnforcer
from agent.ipc.pipe_server import IpcPipeServer
from agent.network.auth_manager import (
    DEFAULT_RATE_LIMIT_BACKOFF_SEC,
    MAX_RETRY_AFTER_SEC,
    AuthManager,
    DeviceRevokedError,
    RateLimitedError,
    parse_retry_after,
)
from agent.network.command_dispatcher import CommandDispatcher
from agent.network.sync_client import SyncClient
from agent.network.sync_runner import main as sync_runner_main
from agent.network.ws_client import WsClient
from agent.storage.db import TZ_UTC7, LocalStorage
from tests.test_app_controller import FakeAppEnv, FakeProcess
from tests.test_sync_and_ws import (
    MockOgkServerController,
    _QuietThreadingHTTPSServer,
    _generate_test_pki,
)

F3_EVENT_KEYS: frozenset[str] = frozenset({
    "ts",
    "device_id",
    "child_id",
    "type",
    "subject",
    "duration_sec",
    "policy_id",
})


# ==============================================================================
# 1. [Blocker — C3a] group_budgets đọc "group_id" và "daily_limit_min": null
# ==============================================================================
def test_01_group_budgets_parses_group_id_and_unlimited_null_daily_limit_min(
    tmp_path: Path,
) -> None:
    storage = LocalStorage(db_path=tmp_path / "c3a.db")
    policy = {
        "policy_id": 201,
        "app_control": {
            "mode": "BLOCKLIST",
            "blocked_apps": [],
            "allowed_apps": [],
            "group_budgets": [
                {
                    "group_id": "study",
                    "daily_limit_min": None,
                    "apps": [{"name": "winword.exe"}],
                },
                {
                    "group_id": "games",
                    "daily_limit_min": 45,
                    "apps": [{"name": "robloxplayerbeta.exe"}],
                },
                {
                    "group": "legacy_default",
                    "apps": [{"name": "legacy.exe"}],
                },
                {
                    "group_id": "priority_id",
                    "group": "secondary_group",
                    "daily_limit_min": 10,
                    "apps": [{"name": "prio.exe"}],
                },
            ],
        },
    }

    parsed = _parse_group_budgets(policy)
    assert set(parsed.keys()) == {"study", "games", "legacy_default", "priority_id"}
    assert parsed["study"].limit_sec is None
    assert parsed["games"].limit_sec == 45 * 60
    assert parsed["legacy_default"].limit_sec == 3600
    assert parsed["priority_id"].limit_sec == 10 * 60

    env = FakeAppEnv(start_mono=100.0)
    study_proc = FakeProcess(pid=3001, name="winword.exe")
    env.processes = [study_proc]

    controller = AppController(
        storage=storage,
        policy_dict=policy,
        scan_interval_sec=0.0,
        process_iter_fn=env.list_running_processes,
        monotonic_fn=lambda: env.mono,
        wall_time_fn=lambda: env.wall,
        on_block=env.on_block,
        on_group_warning=env.on_group_warning,
    )

    assert controller.get_group_remaining_sec("study") is None
    assert controller.get_group_remaining_sec("games") == 2700

    # Chạy nhóm "study" vượt quá 3600 giây (4000s) -> không được cảnh báo, không bị khóa/kill
    for _ in range(400):
        env.advance(10.0)
        snap = controller.tick(
            now_mono=env.mono,
            delta=10.0,
            is_counting=True,
            fail_open=False,
            today_str=env.today_str,
        )

    assert study_proc.alive is True
    assert study_proc.terminate_called == 0
    assert study_proc.kill_called == 0
    assert controller.get_group_used_sec("study") >= 4000
    assert controller.get_group_remaining_sec("study") is None
    assert snap["group_status"]["study"]["limit_sec"] is None
    assert snap["group_status"]["study"]["remaining_sec"] is None
    assert snap["group_status"]["study"]["exceeded"] is False
    assert snap["group_status"]["study"]["exhausted"] is False
    assert len(env.group_warnings) == 0
    assert len(env.blocked_events) == 0

    # Kiểm tra EnforcerCoordinator.get_status_snapshot và IpcPipeServer._resolve_live_status_payload
    # đều xử lý an toàn limit_sec=None (không ném TypeError)
    screentime = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=policy,
        dry_run=True,
        monotonic_fn=lambda: env.mono,
        wall_time_fn=lambda: env.wall,
    )
    coordinator = EnforcerCoordinator(
        storage=storage,
        screentime=screentime,
        app_controller=controller,
    )
    status_snap = coordinator.get_status_snapshot()
    assert status_snap["group_usage"]["study"]["limit_sec"] is None
    assert status_snap["group_usage"]["study"]["remaining_sec"] is None
    assert status_snap["group_usage"]["study"]["exceeded"] is False
    assert status_snap["group_usage"]["games"]["limit_sec"] == 2700

    ipc_srv = IpcPipeServer(
        pipe_name=rf"\\.\pipe\FamilioTestNullLimit-{uuid.uuid4().hex[:8]}",
        storage=storage,
        screentime=screentime,
        app_controller=controller,
        coordinator=coordinator,
        auto_wire_enforcer_callbacks=False,
    )
    ipc_payload = ipc_srv._resolve_live_status_payload()
    assert ipc_payload["group_usage"]["study"]["limit_sec"] is None
    assert ipc_payload["group_usage"]["study"]["remaining_sec"] is None
    assert ipc_payload["group_usage"]["study"]["exceeded"] is False


# ==============================================================================
# 2. [Blocker — C3b] Chế độ app_control.mode == "ALLOWLIST"
# ==============================================================================
def test_02_app_control_allowlist_mode_allows_permitted_and_system_blocks_others(
    tmp_path: Path,
) -> None:
    storage = LocalStorage(db_path=tmp_path / "c3b.db")
    allowed_bin = tmp_path / "custom_study_tool.exe"
    allowed_bytes = b"MZ_ALLOWED_STUDY_TOOL_BINARY"
    allowed_bin.write_bytes(allowed_bytes)
    allowed_sha256 = hashlib.sha256(allowed_bytes).hexdigest().lower()

    policy = {
        "policy_id": 202,
        "app_control": {
            "mode": "ALLOWLIST",
            "blocked_apps": [],
            "allowed_apps": [
                {"name": "winword.exe"},
                {"name": "study_tool", "sha256": allowed_sha256},
            ],
            "group_budgets": [
                {
                    "group_id": "study",
                    "daily_limit_min": None,
                    "apps": [{"name": "winword.exe"}],
                }
            ],
        },
    }

    env = FakeAppEnv(start_mono=200.0)
    # 1. Các tiến trình hệ thống / Agent / Tray UI / Python -> bảo vệ tuyệt đối
    proc_sys = FakeProcess(pid=4001, name="explorer.exe")
    proc_python = FakeProcess(pid=4002, name="python.exe")
    proc_tray = FakeProcess(pid=4003, name="familio_tray.exe")
    # 2. Ứng dụng nằm trong allowed_apps (theo tên và theo SHA-256 kể cả đổi tên)
    proc_word = FakeProcess(pid=4004, name="winword.exe")
    proc_renamed_allowed = FakeProcess(
        pid=4005,
        name="renamed_study.exe",
        exe_path=str(allowed_bin),
    )
    # 3. Ứng dụng ngoài danh sách cho phép -> phải bị đóng và ghi sự kiện blocked_app
    proc_unauthorized = FakeProcess(pid=4006, name="unauthorized_game.exe")

    env.processes = [
        proc_sys,
        proc_python,
        proc_tray,
        proc_word,
        proc_renamed_allowed,
        proc_unauthorized,
    ]

    pushed_tray_events: list[tuple[str, dict[str, Any]]] = []
    controller = AppController(
        storage=storage,
        policy_dict=policy,
        scan_interval_sec=0.0,
        process_iter_fn=env.list_running_processes,
        monotonic_fn=lambda: env.mono,
        wall_time_fn=lambda: env.wall,
        on_block=env.on_block,
    )

    ipc_srv = IpcPipeServer(
        pipe_name=rf"\\.\pipe\FamilioTestAllowlist-{uuid.uuid4().hex[:8]}",
        storage=storage,
        app_controller=controller,
        auto_wire_enforcer_callbacks=True,
    )
    ipc_srv.broadcast_event = lambda ev_type, pl: (  # type: ignore[method-assign]
        pushed_tray_events.append((ev_type, pl)) or 1
    )

    assert controller.app_control_mode == "ALLOWLIST"
    env.advance(1.0)
    snap = controller.tick(
        now_mono=env.mono,
        delta=1.0,
        is_counting=True,
        fail_open=False,
        today_str=env.today_str,
    )

    # Tiến trình hệ thống + allowed_apps vẫn sống nguyên vẹn
    assert proc_sys.alive is True
    assert proc_python.alive is True
    assert proc_tray.alive is True
    assert proc_word.alive is True
    assert proc_renamed_allowed.alive is True

    # Tiến trình ngoài danh sách đã bị đóng
    assert proc_unauthorized.alive is False
    assert proc_unauthorized.terminate_called == 1
    assert len(snap["blocked_apps"]) == 1
    blk = snap["blocked_apps"][0]
    assert blk["app_name"] == "unauthorized_game.exe"
    assert blk["reason"] == "allowlist_not_permitted"

    # Đã ghi sự kiện blocked_app vào LocalStorage và đẩy app_blocked sang Tray UI
    batch = storage.get_unsynced_batch()
    assert batch is not None
    _key, events = batch
    blocked_db = [e for e in events if e["type"] == "blocked_app"]
    assert len(blocked_db) == 1
    assert blocked_db[0]["subject"] == "unauthorized_game.exe"

    assert len(pushed_tray_events) == 1
    ev_type, ev_pl = pushed_tray_events[0]
    assert ev_type == "app_blocked"
    assert ev_pl["app_name"] == "unauthorized_game.exe"
    assert ev_pl["reason"] == "allowlist_not_permitted"


# ==============================================================================
# 3. [Blocker — D4] WIPE_LOCAL_DATA giữ DPAPI/token & gửi ACK thành công (WS + Heartbeat)
# ==============================================================================
def test_03_wipe_local_data_preserves_dpapi_and_acks_via_ws_and_heartbeat(
    tmp_path: Path,
) -> None:
    pki = _generate_test_pki(tmp_path / "pki")
    server = MockOgkServerController(
        server_cert_path=Path(pki["server_cert_path"]),
        server_key_path=Path(pki["server_key_path"]),
    )
    server.start()

    db_path = tmp_path / "d4.db"
    dpapi_path = tmp_path / "d4.dpapi"
    storage = LocalStorage(db_path=db_path)
    clock = {"wall": 1795538000.0, "mono": 1000.0}

    auth_mgr = AuthManager(
        server_url=server.base_url,
        dpapi_path=dpapi_path,
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
    )
    try:
        auth_mgr.enroll(server_url=server.base_url, enroll_code="A7K9-M2P4")
        storage.save_device_config(
            device_id=server.device_id,
            child_id=server.child_id,
            refresh_token=server.current_refresh_token,
            policy_secret=server.policy_secret,
            enrolled_at=int(clock["wall"]),
        )
        dispatcher = CommandDispatcher(
            storage=storage,
            auth_manager=auth_mgr,
            safe_mode=True,
            now_fn=lambda: int(clock["wall"]),
        )
        sync_client = SyncClient(
            auth_manager=auth_mgr,
            storage=storage,
            command_dispatcher=dispatcher,
            safe_mode=True,
            wall_time_fn=lambda: clock["wall"],
            monotonic_fn=lambda: clock["mono"],
        )

        # --- Phần A: WIPE_LOCAL_DATA qua Heartbeat pending_commands (tôn trọng wipe_before_ts) ---
        storage.enqueue_event(
            ts=1795537000,
            device_id=server.device_id,
            child_id=server.child_id,
            event_type="app_start",
            subject="old_app.exe",
            duration_sec=0,
            policy_id=105,
        )
        storage.enqueue_event(
            ts=1795538500,
            device_id=server.device_id,
            child_id=server.child_id,
            event_type="app_start",
            subject="newer_app.exe",
            duration_sec=0,
            policy_id=105,
        )

        server.pending_commands.append({
            "command_id": 9101,
            "type": "WIPE_LOCAL_DATA",
            "payload": {"wipe_before_ts": 1795538000},
            "issued_at": 1795538000,
        })

        # Không ném ReEnrollmentRequiredError khi gọi ack_command_rest sau WIPE_LOCAL_DATA!
        hb_res = sync_client.send_heartbeat()
        assert hb_res["ok"] is True
        assert len(hb_res["pending_commands"]) == 1
        cmd_rep = hb_res["pending_commands"][0]
        assert cmd_rep["command_id"] == 9101
        assert cmd_rep["status"] == "EXECUTED"
        assert cmd_rep["ack_sent"] is True
        assert any(a["command_id"] == 9101 and a["status"] == "EXECUTED" for a in server.rest_command_acks)

        # DPAPI, token trên RAM và device_config vẫn nguyên vẹn
        assert dpapi_path.is_file()
        assert auth_mgr.access_token == server.current_access_token
        assert auth_mgr.is_enrolled is True
        assert storage.get_device_config() is not None

        # Chỉ sự kiện <= wipe_before_ts bị xóa; sự kiện mới hơn vẫn còn
        rem_batch = storage.get_unsynced_batch()
        assert rem_batch is not None
        assert len(rem_batch[1]) == 1
        assert rem_batch[1][0]["subject"] == "newer_app.exe"

        # --- Phần B: WIPE_LOCAL_DATA qua WebSocket (không truyền wipe_before_ts -> xóa toàn bộ) ---
        ws_client = WsClient(
            auth_manager=auth_mgr,
            command_dispatcher=dispatcher,
            ws_url=server.ws_url,
            cert_path=Path(pki["ca_cert_path"]),
            pin_path=Path(pki["ca_pin_path"]),
        )

        async def _run_ws_wipe() -> None:
            ws_task = asyncio.create_task(ws_client.run_forever())
            try:
                connected = await asyncio.to_thread(
                    server.ws_client_connected_event.wait, 3.0
                )
                assert connected is True
                server.ws_ack_event.clear()
                await asyncio.to_thread(
                    server.send_ws_command,
                    {
                        "msg_type": "COMMAND",
                        "command_id": 9102,
                        "type": "WIPE_LOCAL_DATA",
                        "payload": {},
                        "issued_at": 1795538600,
                    },
                )
                got_ack = await asyncio.to_thread(server.ws_ack_event.wait, 2.0)
                assert got_ack is True
            finally:
                await ws_client.stop()
                await asyncio.wait_for(ws_task, timeout=3.0)

        asyncio.run(_run_ws_wipe())

        assert any(a["command_id"] == 9102 and a["status"] == "EXECUTED" for a in server.ws_acks_received)
        assert storage.get_unsynced_batch() is None
        assert dpapi_path.is_file()
        assert auth_mgr.access_token is not None

        # Sau WIPE_LOCAL_DATA, Agent vẫn tiếp tục đồng bộ Heartbeat bình thường
        hb_after = sync_client.send_heartbeat()
        assert hb_after["ok"] is True

        # --- Phần C: Thiết bị bị thu hồi thật (HTTP 403 REVOKED) VẪN phải xóa sạch DPAPI ---
        server.revoked_403 = True
        with pytest.raises(DeviceRevokedError):
            sync_client.send_heartbeat()
        assert not dpapi_path.exists()
        assert auth_mgr.access_token is None
    finally:
        auth_mgr.close()
        server.stop()


# ==============================================================================
# 4. [Non-blocker — D1] sync_runner.py --enroll lưu device_config vào LocalStorage
# ==============================================================================
def test_04_sync_runner_enroll_persists_device_config_in_local_storage(
    tmp_path: Path,
) -> None:
    pki = _generate_test_pki(tmp_path / "pki")
    server = MockOgkServerController(
        server_cert_path=Path(pki["server_cert_path"]),
        server_key_path=Path(pki["server_key_path"]),
    )
    server.start()
    db_path = tmp_path / "d1.db"
    dpapi_path = tmp_path / "d1.dpapi"

    try:
        rc = sync_runner_main([
            "--server",
            server.base_url,
            "--enroll",
            "A7K9-M2P4",
            "--once",
            "--safe-mode",
            "--dpapi-path",
            str(dpapi_path),
            "--db-path",
            str(db_path),
            "--cert-path",
            str(pki["ca_cert_path"]),
            "--pin-path",
            str(pki["ca_pin_path"]),
        ])
        assert rc == 0

        storage = LocalStorage(db_path=db_path)
        cfg = storage.get_device_config()
        assert cfg is not None
        assert cfg["device_id"] == server.device_id
        assert cfg["child_id"] == server.child_id
        assert cfg["policy_secret"] == server.policy_secret
    finally:
        server.stop()


# ==============================================================================
# 5. [Non-blocker — B3] Tôn trọng header Retry-After khi gặp HTTP 429
# ==============================================================================
def test_05_http_429_retry_after_parsing_cap_fallback_and_sync_client(
    tmp_path: Path,
) -> None:
    # 5.1. Kiểm tra parse_retry_after: hợp lệ, không phân biệt hoa thường, trần 300s, sai định dạng
    assert parse_retry_after({"Retry-After": "12"}) == 12.0
    assert parse_retry_after({"retry-after": "2.5"}) == 2.5
    assert parse_retry_after({"RETRY-AFTER": "9999"}) == MAX_RETRY_AFTER_SEC
    assert parse_retry_after({"Retry-After": "300.0"}) == 300.0
    assert parse_retry_after({"Retry-After": "invalid-text"}, default_sec=7.0) == 7.0
    assert parse_retry_after({"Retry-After": "-10"}, default_sec=7.0) == 7.0
    assert parse_retry_after({"Retry-After": "0"}, default_sec=7.0) == 7.0
    assert parse_retry_after({"Retry-After": "nan"}, default_sec=7.0) == 7.0
    assert parse_retry_after({}, default_sec=7.0) == 7.0
    assert parse_retry_after(None) == DEFAULT_RATE_LIMIT_BACKOFF_SEC

    # 5.2. Dựng HTTPS server mini trả về 429 với các header Retry-After khác nhau
    pki = _generate_test_pki(tmp_path / "pki_429")
    state: dict[str, Any] = {
        "mode": "429_then_200",
        "retry_after_header": "17",
        "heartbeat_calls": 0,
        "events_calls": 0,
        "policy_calls": 0,
    }

    class RateLimitHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _send(
            self,
            status: int,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(length) if length > 0 else b"{}"

            if self.path == "/api/v1/enroll":
                self._send(
                    200,
                    {
                        "device_id": "12-550e8400-e29b-41d4-a716-446655440000",
                        "child_id": 3,
                        "access_token": "tok-429-test",
                        "access_expires_at": 1795538900,
                        "refresh_token": "ref-429-test",
                        "refresh_expires_at": 1796142800,
                        "policy_secret": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                        "server_time": 1795538000,
                    },
                )
                return

            if self.path == "/api/v1/heartbeat":
                state["heartbeat_calls"] += 1
                hdrs = (
                    {"retry-after": state["retry_after_header"]}
                    if state["retry_after_header"] is not None
                    else {}
                )
                if state["mode"] == "always_429" or (
                    state["mode"] == "429_then_200" and state["heartbeat_calls"] == 1
                ):
                    self._send(
                        429,
                        {"error_code": "RATE_LIMITED", "message": "Too many requests"},
                        extra_headers=hdrs,
                    )
                    return
                self._send(
                    200,
                    {
                        "server_time": 1795538000,
                        "latest_policy_version": 1,
                        "pending_commands": [],
                    },
                )
                return

            if self.path == "/api/v1/events/batch":
                state["events_calls"] += 1
                hdrs = (
                    {"Retry-After": state["retry_after_header"]}
                    if state["retry_after_header"] is not None
                    else {}
                )
                self._send(
                    429,
                    {"error_code": "RATE_LIMITED", "message": "Slow down"},
                    extra_headers=hdrs,
                )
                return

            self._send(404, {"error_code": "NOT_FOUND", "message": self.path})

    import ssl

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_ctx.load_cert_chain(
        certfile=str(pki["server_cert_path"]),
        keyfile=str(pki["server_key_path"]),
    )
    httpd = _QuietThreadingHTTPSServer(("127.0.0.1", 0), RateLimitHandler)
    httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)
    port = int(httpd.server_address[1])
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    sleeps_recorded: list[float] = []
    stop_ev = threading.Event()
    auth_mgr = AuthManager(
        server_url=f"https://127.0.0.1:{port}",
        dpapi_path=tmp_path / "b3.dpapi",
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
        rate_limit_default_sec=9.0,
        sleep_fn=lambda s: sleeps_recorded.append(s),
        stop_event=stop_ev,
    )
    storage = LocalStorage(db_path=tmp_path / "b3.db")

    try:
        auth_mgr.enroll(server_url=f"https://127.0.0.1:{port}", enroll_code="A7K9-M2P4")

        # (a) AuthManager.request(retry_on_429=True) chờ đúng 17s rồi thử lại thành công (200)
        resp = auth_mgr.request(
            "POST", "/api/v1/heartbeat", json={}, retry_on_429=True
        )
        assert resp.status_code == 200
        assert sleeps_recorded == [17.0]

        # (b) Retry-After vượt trần 300s -> bị kẹp xuống 300.0s trong SyncClient.sync_once()
        state["mode"] = "always_429"
        state["retry_after_header"] = "999"
        sync_client = SyncClient(
            auth_manager=auth_mgr,
            storage=storage,
            rate_limit_default_sec=9.0,
        )
        sync_res = sync_client.sync_once()
        assert sync_res["rate_limited"] is True
        assert sync_res["retry_after_sec"] == 300.0
        assert sync_res["heartbeat"]["status_code"] == 429
        assert sync_client.last_retry_after_sec == 300.0
        # Không gửi tiếp events khi heartbeat đã bị 429
        assert state["events_calls"] == 0

        # (c) Retry-After sai định dạng -> rơi về default_sec (9.0s) và bảo toàn event_queue
        storage.enqueue_event(
            ts=1795538001,
            device_id="12-550e8400-e29b-41d4-a716-446655440000",
            child_id=3,
            event_type="app_start",
            subject="word.exe",
            duration_sec=0,
            policy_id=1,
        )
        state["retry_after_header"] = "not-a-number"
        ev_res = sync_client.flush_events()
        assert ev_res["ok"] is False
        assert ev_res["rate_limited"] is True
        assert ev_res["status_code"] == 429
        assert ev_res["retry_after_sec"] == 9.0
        assert storage.get_unsynced_batch() is not None  # Không đánh dấu đã gửi

        # (d) Khi stop_event đã bật, retry_on_429 dừng sạch ngay lập tức không ngủ và không gửi lại
        sleeps_recorded.clear()
        calls_before = state["heartbeat_calls"]
        stop_ev.set()
        resp_stopped = auth_mgr.request(
            "POST", "/api/v1/heartbeat", json={}, retry_on_429=True
        )
        assert resp_stopped.status_code == 429
        assert sleeps_recorded == []
        assert state["heartbeat_calls"] == calls_before + 1
    finally:
        auth_mgr.close()
        httpd.shutdown()
        httpd.server_close()
        srv_thread.join(timeout=3.0)


# ==============================================================================
# 6. [Non-blocker — D3 & E2] reason 7 trường F3, ADD_TIME -> extra_time_result, WS PING -> PONG
# ==============================================================================
def _read_pipe_line(pipe_handle: Any, timeout_sec: float = 3.0) -> dict[str, Any]:
    """Đọc 1 dòng NDJSON từ Windows Named Pipe phía client (dùng PeekNamedPipe tránh treo)."""
    deadline = time.monotonic() + timeout_sec
    buf = bytearray()
    while time.monotonic() < deadline:
        _data, avail, _left = win32pipe.PeekNamedPipe(pipe_handle, 0)
        if avail > 0:
            _rc, chunk = win32file.ReadFile(pipe_handle, min(avail, 4096))
            buf.extend(chunk)
            nl = buf.find(b"\n")
            if nl != -1:
                return json.loads(bytes(buf[:nl]).decode("utf-8"))
        else:
            time.sleep(0.02)
    raise TimeoutError("Hết thời gian chờ đọc bản tin NDJSON từ Named Pipe.")


def test_06_extra_time_reason_f3_add_time_pipe_event_and_ws_json_ping_pong(
    tmp_path: Path,
) -> None:
    storage = LocalStorage(db_path=tmp_path / "d3_e2.db")
    storage.save_device_config(
        device_id="12-550e8400-e29b-41d4-a716-446655440000",
        child_id=3,
        refresh_token="ref-tok",
        policy_secret="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    )
    screentime = ScreenTimeEnforcer(
        storage=storage,
        policy_dict={"policy_id": 105, "daily_quota_min": 60},
        dry_run=True,
    )

    pipe_name = rf"\\.\pipe\FamilioTestPreInt-{uuid.uuid4().hex[:8]}"
    ipc_server = IpcPipeServer(
        pipe_name=pipe_name,
        storage=storage,
        screentime=screentime,
        auto_wire_enforcer_callbacks=False,
    )
    dispatcher = CommandDispatcher(
        storage=storage,
        screentime=screentime,
        safe_mode=True,
        pipe_server=ipc_server,
    )

    # --- Phần A: request_extra_time có reason -> giữ đúng 7 trường chuẩn F3 ---
    long_reason = (
        "Em cần nộp bài tập Tin học\ntrên cổng học tập https://school.edu.vn "
        + ("rất gấp " * 20)
    )
    req_resp = ipc_server.handle_message_dict({
        "kind": "request",
        "id": "req-extra-1",
        "action": "request_extra_time",
        "timestamp": "2026-12-13T12:00:00+07:00",
        "payload": {
            "requested_minutes": 15,
            "reason": long_reason[:200],
        },
    })
    assert req_resp is not None and req_resp["ok"] is True
    req_id = req_resp["payload"]["request_id"]
    assert req_id.startswith("ext-")

    batch = storage.get_unsynced_batch()
    assert batch is not None
    _key, events = batch
    assert len(events) == 1
    ev = events[0]
    assert set(ev.keys()) == F3_EVENT_KEYS
    assert ev["type"] == "unlock_request"
    assert ev["duration_sec"] == 15 * 60
    assert ev["subject"].startswith(f"{req_id}:15m:")
    assert "Em cần nộp bài tập Tin học" in ev["subject"]
    assert "\n" not in ev["subject"]
    assert "\r" not in ev["subject"]
    assert "://" not in ev["subject"]
    assert len(ev["subject"]) <= 120

    # Sanitize qua SyncClient cũng giữ nguyên đúng 7 trường chuẩn F3
    sanitized = SyncClient._sanitize_batch_events(events)
    assert len(sanitized) == 1
    assert set(sanitized[0].keys()) == F3_EVENT_KEYS

    # --- Phần B: CommandDispatcher thực thi ADD_TIME đẩy sự kiện extra_time_result qua Named Pipe ---
    ipc_server.start()
    client_handle = None
    try:
        client_handle = win32file.CreateFile(
            pipe_name,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0,
            None,
            win32file.OPEN_EXISTING,
            0,
            None,
        )
        # Chờ server đăng ký phiên client
        deadline = time.monotonic() + 2.0
        while ipc_server.active_client_count < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ipc_server.active_client_count == 1

        add_res = dispatcher.dispatch({
            "command_id": 9201,
            "type": "ADD_TIME",
            "payload": {"minutes": 15},
        })
        assert add_res.status == "EXECUTED"

        pushed = _read_pipe_line(client_handle, timeout_sec=3.0)
        assert pushed["kind"] == "event"
        assert pushed["type"] == "extra_time_result"
        assert "timestamp" in pushed
        pl = pushed["payload"]
        assert pl["request_id"] == req_id
        assert pl["approved"] is True
        assert pl["granted_minutes"] == 15
        assert "15" in pl["message"]
    finally:
        if client_handle is not None:
            try:
                win32file.CloseHandle(client_handle)
            except Exception:
                pass
        ipc_server.stop()

    # --- Phần C: WsClient phản hồi phòng thủ {"msg_type": "PONG", "ts": ...} khi gặp JSON PING ---
    sent_frames: list[dict[str, Any]] = []

    class FakeWs:
        async def send(self, data: str) -> None:
            sent_frames.append(json.loads(data))

    pki = _generate_test_pki(tmp_path / "pki_ws")
    auth_mgr = AuthManager(
        server_url="https://127.0.0.1:8443",
        dpapi_path=tmp_path / "ws_ping.dpapi",
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
    )
    try:
        ws_client = WsClient(
            auth_manager=auth_mgr,
            command_dispatcher=dispatcher,
            ws_url="wss://127.0.0.1:8443/api/v1/ws/agent",
            cert_path=Path(pki["ca_cert_path"]),
            pin_path=Path(pki["ca_pin_path"]),
        )
        # Xác nhận vẫn giữ nguyên tham số RFC 6455 ping_interval=30, ping_timeout=10
        assert ws_client.ping_interval_sec == 30.0
        assert ws_client.ping_timeout_sec == 10.0

        fake_ws = FakeWs()
        res = asyncio.run(
            ws_client._handle_incoming_message(
                fake_ws,
                json.dumps({"msg_type": "PING", "ts": 1795538000}),
            )
        )
        assert res is None
        assert ws_client.json_pongs_sent == 1
        assert len(sent_frames) == 1
        assert sent_frames[0]["msg_type"] == "PONG"
        assert isinstance(sent_frames[0]["ts"], int)
        assert sent_frames[0]["ts"] > 0
    finally:
        auth_mgr.close()


# ==============================================================================
# 8. [Phase 2 — 1.2] Thống nhất app_control.mode = BLOCKLIST / ALLOWLIST (+ alias BLACKLIST)
# ==============================================================================
def test_08_app_control_mode_blocklist_allowlist_unification(tmp_path: Path) -> None:
    storage = LocalStorage(db_path=tmp_path / "mode_unify.db")
    env = FakeAppEnv(start_mono=300.0)

    # 1. Mặc định & chuẩn BLOCKLIST
    ctrl_default = AppController(storage=storage, policy_dict={}, dry_run=True)
    assert ctrl_default.app_control_mode == "BLOCKLIST"

    ctrl_block = AppController(
        storage=storage,
        policy_dict={
            "app_control": {
                "mode": "BLOCKLIST",
                "blocked_apps": ["blocked_game.exe"],
                "allowed_apps": [],
            }
        },
        scan_interval_sec=0.0,
        process_iter_fn=env.list_running_processes,
        monotonic_fn=lambda: env.mono,
        wall_time_fn=lambda: env.wall,
        on_block=env.on_block,
    )
    assert ctrl_block.app_control_mode == "BLOCKLIST"

    # 2. Tương thích ngược khóa cũ "BLACKLIST" -> chuẩn hóa "BLOCKLIST"
    ctrl_legacy = AppController(
        storage=storage,
        policy_dict={
            "app_control": {
                "mode": "BLACKLIST",
                "blocked_apps": ["blocked_game.exe"],
            }
        },
        scan_interval_sec=0.0,
        process_iter_fn=env.list_running_processes,
        monotonic_fn=lambda: env.mono,
        wall_time_fn=lambda: env.wall,
        on_block=env.on_block,
    )
    assert ctrl_legacy.app_control_mode == "BLOCKLIST"

    p_bad = FakeProcess(pid=3001, name="blocked_game.exe", exe_path=r"C:\Games\blocked_game.exe")
    p_ok = FakeProcess(pid=3002, name="notes.exe", exe_path=r"C:\Apps\notes.exe")
    env.processes = [p_bad, p_ok]
    env.advance(1.0)
    snap = ctrl_block.tick(
        now_mono=env.mono,
        delta=1.0,
        is_counting=True,
        fail_open=False,
        today_str=env.today_str,
    )
    assert p_bad.alive is False
    assert p_ok.alive is True
    assert len(snap["blocked_apps"]) == 1
    assert snap["blocked_apps"][0]["app_name"] == "blocked_game.exe"

    # 3. Nạp nóng chuyển sang ALLOWLIST -> giữ notes.exe, chặn other_app.exe
    ctrl_block.reload_policy(
        {
            "app_control": {
                "mode": "ALLOWLIST",
                "allowed_apps": ["notes.exe"],
                "blocked_apps": [],
            }
        }
    )
    assert ctrl_block.app_control_mode == "ALLOWLIST"
    p_other = FakeProcess(pid=3003, name="other_app.exe", exe_path=r"C:\Apps\other_app.exe")
    env.processes = [p_ok, p_other]
    env.advance(1.0)
    snap2 = ctrl_block.tick(
        now_mono=env.mono,
        delta=1.0,
        is_counting=True,
        fail_open=False,
        today_str=env.today_str,
    )
    assert p_ok.alive is True
    assert p_other.alive is False
    assert len(snap2["blocked_apps"]) == 1
    assert snap2["blocked_apps"][0]["reason"] == "allowlist_not_permitted"


# ==============================================================================
# 9. [Phase 2 — Live Bug Fix] Lệnh LOCK khẩn cấp từ phụ huynh không bị tick()/reload_policy() tự gỡ
# ==============================================================================
def test_09_manual_parent_lock_persists_across_ticks_until_unlock(tmp_path: Path) -> None:
    storage = LocalStorage(db_path=tmp_path / "manual_lock.db")
    clock = {"mono": 500.0, "wall": 1795514400.0}  # Giờ ban ngày trong khung lịch mở
    policy = {
        "policy_id": 901,
        "daily_quota_min": {"weekday": 120, "weekend": 120},
        "weekly_schedule": [[1] * 48 for _ in range(7)],
    }
    st = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=policy,
        dry_run=True,
        monotonic_fn=lambda: clock["mono"],
        wall_time_fn=lambda: clock["wall"],
        is_locked_fn=lambda: False,
        idle_sec_fn=lambda: 0.0,
    )

    # Phụ huynh gửi LOCK khẩn khi trẻ vẫn còn quota & trong khung giờ cho phép
    st.lock_now(reason="Phụ huynh yêu cầu tạm nghỉ", safe_mode=True)
    assert st.lock_active is True

    # Các nhịp tick() kế tiếp và reload_policy() KHÔNG được tự động mở khóa
    for _ in range(3):
        clock["mono"] += 1.0
        clock["wall"] += 1.0
        snap = st.tick()
        assert snap["lock_active"] is True
        assert st.lock_active is True

    st.reload_policy(policy)
    assert st.lock_active is True

    # Chỉ khi phụ huynh gửi UNLOCK mới gỡ khóa
    st.unlock_now(reason="parent_unlock", safe_mode=True)
    assert st.lock_active is False
    clock["mono"] += 1.0
    clock["wall"] += 1.0
    snap_after = st.tick()
    assert snap_after["lock_active"] is False
    storage.close()
