"""Unit tests for Familio Agent F3 Schema, F4 HMAC Integrity, and F5 IPC & Anti-Hidden Watchdog."""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agent.enforcer.dns_proxy import extract_second_level_domain
from agent.ipc.pipe_server import IpcPipeServer
from agent.main import FamilioAgentDaemon
from agent.storage.crypto import compute_policy_hmac, verify_policy_hmac
from agent.storage.db import LocalStorage, VALID_EVENT_TYPES


def _send_tcp_ndjson(port: int, frame: dict[str, Any], timeout: float = 4.0) -> dict[str, Any]:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((json.dumps(frame, ensure_ascii=False) + "\n").encode("utf-8"))
        buf = bytearray()
        while b"\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        line = bytes(buf).split(b"\n", 1)[0].decode("utf-8")
        return json.loads(line)


def test_01_f3_event_schema_7_fields_9_types_and_sld_only(tmp_path: Path) -> None:
    """Events strictly match the 7-field / 9-type F3 schema and domain subjects reduce to SLD."""
    storage = LocalStorage(tmp_path / "f3.db")
    storage.init_db()
    storage.save_device_config("dev-f3", 3, "rt", "ps")

    expected_types = {
        "app_start",
        "app_stop",
        "domain_query",
        "blocked_domain",
        "blocked_app",
        "quota_warning",
        "locked",
        "unlock_request",
        "override_granted",
    }
    assert set(VALID_EVENT_TYPES) == expected_types

    # SLD extraction handles multi-part TLDs and subdomains without full URLs
    assert extract_second_level_domain("www.fit.hcmus.edu.vn.") == "hcmus.edu.vn"
    assert extract_second_level_domain("learn.khanacademy.org") == "khanacademy.org"
    assert extract_second_level_domain("m.tiktok.com") == "tiktok.com"

    storage.enqueue_event(
        ts=int(time.time()),
        device_id="dev-f3",
        child_id=3,
        event_type="domain_query",
        subject=extract_second_level_domain("www.fit.hcmus.edu.vn"),
        duration_sec=0,
        policy_id=2,
    )
    batch_key, events = storage.get_unsynced_batch(limit=10)
    assert batch_key
    assert len(events) == 1
    ev = events[0]
    assert set(ev.keys()) == {
        "ts",
        "device_id",
        "child_id",
        "type",
        "subject",
        "duration_sec",
        "policy_id",
    }
    assert ev["subject"] == "hcmus.edu.vn"
    storage.close()


def test_02_f4_policy_hmac_rejects_tampered_policy() -> None:
    """HMAC-SHA256 accepts genuine Vietnamese Canonical JSON policy and rejects any modification."""
    secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    policy = {
        "policy_version": 5,
        "daily_quota_min": {"weekday": 90, "weekend": 120},
        "note": "Chính sách học tập tiếng Việt có dấu",
    }
    sig = compute_policy_hmac(policy, secret)
    assert verify_policy_hmac(policy, secret, sig) is True

    tampered = dict(policy)
    tampered["daily_quota_min"] = {"weekday": 999, "weekend": 120}
    assert verify_policy_hmac(tampered, secret, sig) is False
    assert verify_policy_hmac(policy, secret, sig[:-1] + ("0" if sig[-1] != "0" else "1")) is False


def test_03_f5_ipc_strips_tokens_and_handles_enroll_and_device_revoked(tmp_path: Path) -> None:
    """IPC strips secrets from enroll responses, rejects non-loopback TCP, and pushes revoked/domain events."""
    with pytest.raises(ValueError):
        IpcPipeServer(tcp_address=("0.0.0.0", 0))

    storage = LocalStorage(tmp_path / "ipc.db")
    storage.init_db()

    def _fake_enroll(server_url: str, code: str) -> dict[str, Any]:
        return {
            "device_id": "dev-new-01",
            "child_id": 3,
            "server_url": server_url,
            "access_token": "MUST_BE_STRIPPED_JWT",
            "refresh_token": "MUST_BE_STRIPPED_REFRESH",
            "policy_secret": "MUST_BE_STRIPPED_SECRET",
        }

    ipc = IpcPipeServer(
        storage=storage,
        tcp_address=("127.0.0.1", 0),
        on_enroll=_fake_enroll,
        enroll_cooldown_sec=0.0,
    )
    ipc.start()
    try:
        port = ipc.tcp_bound_port
        assert port is not None and port > 0

        # Enroll response must strip all secrets
        resp = _send_tcp_ndjson(
            port,
            {
                "kind": "request",
                "id": "req-enroll-1",
                "action": "enroll",
                "payload": {"server_url": "https://127.0.0.1:8443", "enroll_code": "AB12-CD34"},
            },
        )
        assert resp["ok"] is True
        payload = resp["payload"]
        assert payload["device_id"] == "dev-new-01"
        assert "access_token" not in payload
        assert "refresh_token" not in payload
        assert "policy_secret" not in payload

        # Connect persistent listener and verify blocked_domain + device_revoked push events
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall((json.dumps({"kind": "request", "id": "p1", "action": "ping", "payload": {}}) + "\n").encode())
            first = sock.recv(4096).decode("utf-8")
            assert '"alive"' in first

            ipc.push_domain_blocked(domain="tiktok.com", reason="social_media")
            ipc.push_device_revoked(reason="device_revoked")

            received = ""
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and (
                '"blocked_domain"' not in received or '"device_revoked"' not in received
            ):
                received += sock.recv(4096).decode("utf-8")
            assert '"blocked_domain"' in received
            assert '"device_revoked"' in received
    finally:
        ipc.stop()
        storage.close()


def test_04_f5_ipc_get_today_activity_audit_logs_and_verify_parent(tmp_path: Path) -> None:
    """IPC serves real get_today_activity, get_audit_logs, and verify_parent_password actions."""
    storage = LocalStorage(tmp_path / "ipc_real.db")
    storage.init_db()
    storage.save_device_config("dev-ipc-real", 3, "rt", "ps")
    now_ts = int(time.time())
    storage.enqueue_event(now_ts, "dev-ipc-real", 3, "app_stop", "mspaint.exe", 300, 1)
    storage.enqueue_event(now_ts, "dev-ipc-real", 3, "domain_query", "khanacademy.org", 0, 1)

    verify_calls: list[tuple[str, str, bool]] = []

    def _on_verify(password: str, action: str, confirmed: bool) -> dict[str, Any]:
        verify_calls.append((password, action, confirmed))
        if password == "Familio@2026!":
            return {"ok": True, "verified": True, "action": action, "message": "Xác thực thành công"}
        return {"ok": False, "verified": False, "attempts_left": 4, "message": "Mật khẩu không đúng"}

    def _on_audit(limit: int) -> list[dict[str, Any]]:
        return [{"action": "UPDATE_POLICY", "actor": "Phụ huynh", "created_at": int(time.time())}]

    ipc = IpcPipeServer(
        storage=storage,
        tcp_address=("127.0.0.1", 0),
        on_verify_parent=_on_verify,
        on_get_audit_logs=_on_audit,
    )
    ipc.start()
    try:
        port = ipc.tcp_bound_port
        assert port is not None

        act = _send_tcp_ndjson(
            port,
            {"kind": "request", "id": "r-act", "action": "get_today_activity", "payload": {}},
        )
        assert act["ok"] is True
        apps = act["payload"].get("apps", [])
        domains = act["payload"].get("domains", [])
        assert any(
            (a.get("subject") or a.get("name")) == "mspaint.exe"
            and (a.get("duration_sec") or a.get("seconds") or 0) >= 300
            for a in apps
        )
        assert any((d.get("subject") or d.get("domain") or d.get("name")) == "khanacademy.org" for d in domains)

        aud = _send_tcp_ndjson(
            port,
            {"kind": "request", "id": "r-aud", "action": "get_audit_logs", "payload": {"limit": 20}},
        )
        assert aud["ok"] is True
        aud_items = aud["payload"].get("logs") or aud["payload"].get("audit_logs") or aud["payload"].get("items") or []
        assert aud_items and aud_items[0]["action"] == "UPDATE_POLICY"

        ver = _send_tcp_ndjson(
            port,
            {
                "kind": "request",
                "id": "r-ver",
                "action": "verify_parent_password",
                "payload": {"password": "Familio@2026!", "purpose": "manage", "confirm_uninstall": False},
            },
        )
        assert ver["ok"] is True
        assert ver["payload"]["verified"] is True
        assert len(verify_calls) == 1
    finally:
        ipc.stop()
        storage.close()


def test_05_f5_anti_hidden_tray_watchdog_stops_cleanly(tmp_path: Path) -> None:
    """F5 Tray Watchdog stops Agent cleanly when interactive user is unlocked with no Tray connected."""
    stop_reasons: list[str] = []
    done = threading.Event()

    def _on_internal_stop(reason: str) -> None:
        stop_reasons.append(reason)
        done.set()

    daemon = FamilioAgentDaemon(
        offline=True,
        safe_mode=True,
        ipc_mode="tcp",
        ipc_port=0,
        dns_port=0,
        tick_interval_sec=0.1,
        db_path=tmp_path / "watchdog.db",
        dpapi_path=tmp_path / "watchdog.dpapi",
        cert_path=tmp_path / "missing_ca.crt",
        require_tray=True,
        tray_grace_sec=1.0,
        interactive_user_check_fn=lambda: True,
        on_internal_stop=_on_internal_stop,
        process_iter_fn=lambda: [],
    )
    daemon.start()
    try:
        assert done.wait(timeout=5.0), "Anti-hidden watchdog did not trigger within timeout"
        assert stop_reasons == ["anti_hidden_missing_tray"]
        assert daemon.stop_reason == "anti_hidden_missing_tray"
    finally:
        daemon.stop()


def test_06_pause_resume_reward_add_time_and_child_name_ipc(tmp_path: Path) -> None:
    """CommandDispatcher handles PAUSE/RESUME/ADD_TIME (reward_task) and IPC get_status exposes child_name & pause."""
    from agent.enforcer.screentime import ScreenTimeEnforcer
    from agent.network.command_dispatcher import CommandDispatcher

    storage = LocalStorage(tmp_path / "ipc_phase4.db")
    storage.init_db()
    storage.save_device_config("dev-p4", 10, "rt", "ps")
    storage.update_sync_state(child_name="Bé An", device_display_name="Laptop Học Tập")

    st = ScreenTimeEnforcer(storage=storage, dry_run=True)
    ipc = IpcPipeServer(storage=storage, screentime=st, tcp_address=("127.0.0.1", 0))
    dispatcher = CommandDispatcher(
        storage=storage,
        screentime=st,
        pipe_server=ipc,
        safe_mode=True,
    )
    ipc.start()
    try:
        port = ipc.tcp_bound_port
        assert port is not None

        # Open persistent listener to capture IPC push events
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall((json.dumps({"kind": "request", "id": "p0", "action": "ping", "payload": {}}) + "\n").encode())
            assert '"alive"' in sock.recv(4096).decode("utf-8")

            # 1. Dispatch PAUSE for 120 minutes
            future_ts = int(time.time()) + 7200
            res_pause = dispatcher.dispatch(
                {"command_id": 101, "type": "PAUSE", "payload": {"duration_min": 120, "pause_until": future_ts}}
            )
            assert res_pause.status == "EXECUTED"
            assert st.is_paused() is True

            status_paused = _send_tcp_ndjson(
                port,
                {"kind": "request", "id": "st-1", "action": "get_status", "payload": {}},
            )["payload"]
            assert status_paused["child_name"] == "Bé An"
            assert status_paused["device_display_name"] == "Laptop Học Tập"
            assert status_paused["pause_active"] is True
            assert status_paused["pause_until"] == future_ts
            assert status_paused["pause_remaining_sec"] > 7000

            # 2. Dispatch ADD_TIME from reward_task
            res_add = dispatcher.dispatch(
                {
                    "command_id": 102,
                    "type": "ADD_TIME",
                    "payload": {
                        "minutes": 15,
                        "reason": "reward_task",
                        "task_title": "Hoàn thành bài tập Toán",
                    },
                }
            )
            assert res_add.status == "EXECUTED"

            # 3. Dispatch RESUME
            res_resume = dispatcher.dispatch({"command_id": 103, "type": "RESUME", "payload": {}})
            assert res_resume.status == "EXECUTED"
            assert st.is_paused() is False

            status_resumed = _send_tcp_ndjson(
                port,
                {"kind": "request", "id": "st-2", "action": "get_status", "payload": {}},
            )["payload"]
            assert status_resumed["pause_active"] is False
            assert status_resumed["pause_until"] == 0

            # Verify pause_updated & extra_time_result events arrived on IPC stream
            received = ""
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and (
                '"pause_updated"' not in received or '"extra_time_result"' not in received
            ):
                received += sock.recv(4096).decode("utf-8")
            assert '"pause_updated"' in received
            assert '"extra_time_result"' in received
            assert "Hoàn thành bài tập Toán" in received
    finally:
        ipc.stop()
        storage.close()


def test_07_local_storage_auto_creates_nested_parent_dirs_and_runtime_default(tmp_path: Path) -> None:
    """LocalStorage auto-creates deeply nested parent directories and agent.config defaults into .runtime/agent."""
    from agent import config as agent_config

    nested_db = tmp_path / "deep" / "nested" / "agent_data" / "ogk_agent.db"
    assert not nested_db.parent.exists()
    storage = LocalStorage(db_path=nested_db)
    try:
        assert nested_db.is_file()
        assert storage.get_sync_state() is not None
    finally:
        storage.close()

    # Default DATA_DIR (when FAMILIO_DATA_DIR is not overridden) lives inside repo .runtime/agent
    expected_runtime_agent = (Path(__file__).resolve().parents[2] / ".runtime" / "agent").resolve()
    assert agent_config.DATA_DIR.resolve() == expected_runtime_agent


def test_08_ipc_get_status_unpaired_returns_zero_quota(tmp_path: Path) -> None:
    """Before enrollment (no device_config), IPC get_status returns paired=False and 0 quota (never default 7200s)."""
    from agent.enforcer.screentime import ScreenTimeEnforcer

    storage = LocalStorage(tmp_path / "unpaired_agent.db")
    storage.init_db()
    st = ScreenTimeEnforcer(storage=storage, dry_run=True)
    ipc = IpcPipeServer(storage=storage, screentime=st, tcp_address=("127.0.0.1", 0))
    ipc.start()
    try:
        port = ipc.tcp_bound_port
        assert port is not None
        resp = _send_tcp_ndjson(
            port,
            {"kind": "request", "id": "st-unpaired", "action": "get_status", "payload": {}},
        )
        assert resp["ok"] is True
        p = resp["payload"]
        assert p["paired"] is False
        assert p["has_policy"] is False
        assert p["daily_quota_sec"] == 0
        assert p["quota_used_sec"] == 0
        assert p["quota_remaining_sec"] == 0
        assert p["child_name"] == ""
        assert p["is_counting"] is False
    finally:
        ipc.stop()
        storage.close()


def test_09_ipc_pending_event_buffer_replays_device_unlocked_on_reconnect(tmp_path: Path) -> None:
    """IpcPipeServer buffers critical events (device_unlocked) while disconnected and replays them on reconnect."""
    storage = LocalStorage(tmp_path / "ipc_buffer.db")
    storage.init_db()
    ipc = IpcPipeServer(storage=storage, tcp_address=("127.0.0.1", 0))
    ipc.start()
    try:
        port = ipc.tcp_bound_port
        assert port is not None
        assert ipc.active_client_count == 0

        # Push device_unlocked while 0 clients are connected -> buffered
        delivered = ipc.push_device_unlocked(reason="parent_unlock")
        assert delivered == 0

        # Client connects afterwards -> receives buffered device_unlocked frame automatically
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            received = ""
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and '"device_unlocked"' not in received:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                received += chunk.decode("utf-8")
            assert '"device_unlocked"' in received
            assert "parent_unlock" in received
    finally:
        ipc.stop()
        storage.close()


def test_10_ipc_request_extra_time_nonblocking_rate_limit_prevents_duplicates(tmp_path: Path) -> None:
    """request_extra_time responds immediately without blocking IPC, enforces rate-limit, and prevents duplicate events."""
    storage = LocalStorage(tmp_path / "ipc_extra.db")
    storage.init_db()
    storage.save_device_config(
        device_id="dev-extra-1",
        child_id=1,
        refresh_token="rt-extra",
        policy_secret="a" * 64,
    )

    flush_called = threading.Event()

    class _SlowSyncClient:
        def flush_events(self, max_batches: int = 1) -> dict[str, Any]:
            flush_called.set()
            time.sleep(0.3)
            return {"ok": True, "batches_sent": 0, "events_sent": 0}

    ipc = IpcPipeServer(
        storage=storage,
        sync_client=_SlowSyncClient(),
        extra_time_cooldown_sec=60.0,
        tcp_address=("127.0.0.1", 0),
    )
    ipc.start()
    try:
        port = ipc.tcp_bound_port
        assert port is not None

        t0 = time.monotonic()
        resp1 = _send_tcp_ndjson(
            port,
            {
                "kind": "request",
                "id": "ext-1",
                "action": "request_extra_time",
                "payload": {"requested_minutes": 15, "reason": "Con làm bài tập"},
            },
        )
        elapsed = time.monotonic() - t0
        assert resp1["ok"] is True
        assert elapsed < 0.25, f"request_extra_time blocked IPC for {elapsed:.2f}s"

        # Immediate second request MUST be rate-limited -> no duplicate unlock_request in SQLite
        resp2 = _send_tcp_ndjson(
            port,
            {
                "kind": "request",
                "id": "ext-2",
                "action": "request_extra_time",
                "payload": {"requested_minutes": 15, "reason": "Con làm bài tập"},
            },
        )
        assert resp2["ok"] is False
        assert resp2["error"]["code"] == "RATE_LIMITED"
        assert flush_called.wait(timeout=2.0)

        batch = storage.get_unsynced_batch(limit=50)
        assert batch is not None
        unlock_reqs = [ev for ev in batch[1] if ev["type"] == "unlock_request"]
        assert len(unlock_reqs) == 1
    finally:
        ipc.stop()
        storage.close()


def test_11_c8_refresh_status_async_no_recursion_audio_payload_and_redactor(tmp_path: Path) -> None:
    """C8: REFRESH_STATUS runs asynchronously after recording processed_commands (no recursion); audio_mute sends send_media_stop=True; SecretRedactingFilter fails closed."""
    import logging
    from agent.enforcer.screentime import IpcDelegatedAudioController
    from agent.network.command_dispatcher import CommandDispatcher
    from agent.service.logging_setup import SecretRedactingFilter

    storage = LocalStorage(tmp_path / "c8_refresh.db")
    storage.init_db()
    try:
        callback_done = threading.Event()
        reentry_flags: list[bool] = []
        calls = [0]

        def _reentrant_refresh() -> None:
            calls[0] += 1
            # Simulates send_heartbeat() receiving the same un-ACKed REFRESH_STATUS command_id
            dup_res = disp.dispatch({"command_id": 777, "type": "REFRESH_STATUS", "payload": {}})
            reentry_flags.append(bool(dup_res.already_processed))
            callback_done.set()

        disp = CommandDispatcher(
            storage=storage,
            safe_mode=True,
            on_refresh_status=_reentrant_refresh,
        )
        res = disp.dispatch({"command_id": 777, "type": "REFRESH_STATUS", "payload": {}})
        assert res.status == "EXECUTED"
        assert res.already_processed is False
        assert callback_done.wait(timeout=2.0)
        assert reentry_flags == [True]
        assert calls[0] == 1
    finally:
        storage.close()

    # Audio mute IPC payload includes required boolean send_media_stop=True
    sent_frames: list[tuple[str, dict[str, Any]]] = []

    class _FakeIpc:
        def send_command(self, action: str, payload: dict[str, Any], timeout: float = 2.0) -> dict[str, Any]:
            sent_frames.append((action, dict(payload)))
            return {"ok": True, "payload": {"was_muted": False}}

    audio = IpcDelegatedAudioController(ipc_server=_FakeIpc(), session_zero_fn=lambda: True)
    audio.on_lock_enter()
    assert len(sent_frames) == 1
    assert sent_frames[0][0] == "audio_mute"
    assert sent_frames[0][1].get("send_media_stop") is True

    # SecretRedactingFilter fails closed if formatting raises
    filt = SecretRedactingFilter()

    class _BadMsg:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    rec = logging.LogRecord("test", logging.INFO, __file__, 1, _BadMsg(), (), None)
    assert filt.filter(rec) is True
    assert rec.msg == "[LOG_REDACTION_ERROR]"


def test_12_c7_run_familio_quotes_spaced_paths_and_no_hardcoded_jwt() -> None:
    """C7 & C1: run_familio.ps1 quotes spaced path args via Format-ProcessArg, sets UTF-8 env, and has no hardcoded OGK_JWT_SECRET."""
    import base64
    import os
    import subprocess

    repo_root = Path(__file__).resolve().parents[2]
    run_ps1 = (repo_root / "run_familio.ps1").read_text(encoding="utf-8")
    setup_ps1 = (repo_root / "setup.ps1").read_text(encoding="utf-8")

    assert "familio_runtime_jwt_secret_key_min_32_bytes_2026" not in run_ps1
    assert '$env:PYTHONUTF8 = "1"' in run_ps1
    assert '$env:PYTHONUTF8 = "1"' in setup_ps1
    assert "function Format-ProcessArg" in run_ps1
    for expected in (
        '"--ssl-certfile", (Format-ProcessArg $ServerCert)',
        '"--ssl-keyfile", (Format-ProcessArg $ServerKey)',
        '"--db-path", (Format-ProcessArg $AgentDb)',
        '"--dpapi-path", (Format-ProcessArg $DpapiPath)',
        '"--cert-path", (Format-ProcessArg $TargetCertPath)',
        '"--pin-path", (Format-ProcessArg $TargetPinPath)',
        '"--dns-backup-path", (Format-ProcessArg $DnsBackupPath)',
        '"--ca-cert", (Format-ProcessArg $RootCaCert)',
    ):
        assert expected in run_ps1, f"Missing quoted Start-Process arg: {expected}"

    # Verify Format-ProcessArg behavior directly in Windows PowerShell using UTF-16LE -EncodedCommand
    # and forced UTF-8 Console output so clean Windows PCs with OEM codepages (cp437/cp1252) pass reliably.
    ps_probe = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$code = (Get-Content -LiteralPath 'run_familio.ps1' -Raw -Encoding UTF8); "
        "$m = [regex]::Match($code, 'function Format-ProcessArg \\{[\\s\\S]*?\\n\\}'); "
        "Invoke-Expression $m.Value; "
        "Write-Output (Format-ProcessArg 'D:\\Dự án Familio\\My Certs\\server.crt'); "
        "Write-Output (Format-ProcessArg 'D:\\NoSpace\\server.crt')"
    )
    encoded_probe = base64.b64encode(ps_probe.encode("utf-16-le")).decode("ascii")
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-EncodedCommand", encoded_probe],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    assert lines[0] == '"D:\\Dự án Familio\\My Certs\\server.crt"'
    assert lines[1] == "D:\\NoSpace\\server.crt"


