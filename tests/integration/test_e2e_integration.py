"""End-to-End Integration Test Suite (5 Live Scenarios) for Familio.

Runs a real temporary HTTPS/WSS OGK-Server (.server-venv Uvicorn + temp certs + temp DB)
and a real FamilioAgentDaemon (--safe-mode, TCP loopback IPC, ephemeral DNS port) inside tmp_path.
Never locks the real workstation, never alters real Windows DNS, and cleans up all subprocesses.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import websockets

from agent.main import FamilioAgentDaemon

REPO_ROOT = Path(__file__).resolve().parents[2]
VENV_PYTHON = REPO_ROOT / ".venv" / "Scripts" / "python.exe"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _ipc_request(port: int, action: str, payload: dict[str, Any] | None = None, timeout: float = 10.0) -> dict[str, Any]:
    frame = {
        "kind": "request",
        "id": f"int-{action}-{int(time.time() * 1000)}",
        "action": action,
        "payload": payload or {},
    }
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((json.dumps(frame, ensure_ascii=False) + "\n").encode("utf-8"))
        buf = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            while b"\n" in buf:
                line, rest = buf.split(b"\n", 1)
                buf = bytearray(rest)
                msg = json.loads(line.decode("utf-8"))
                if msg.get("kind") == "response" and msg.get("id") == frame["id"]:
                    return msg
    raise RuntimeError(f"No IPC response received for action={action}")


def _safe_get_status(ipc_port: int) -> dict[str, Any]:
    """Poll IPC get_status safely, returning {} on transient socket/timing errors."""
    try:
        resp = _ipc_request(ipc_port, "get_status", timeout=5.0)
        if resp.get("ok") and isinstance(resp.get("payload"), dict):
            return resp["payload"]
    except Exception:
        pass
    return {}


def _open_ipc_listener(ipc_port: int, timeout: float = 5.0) -> socket.socket:
    """Open a persistent TCP IPC listener and complete a ping handshake so IpcPipeServer has registered the session."""
    sock = socket.create_connection(("127.0.0.1", ipc_port), timeout=timeout)
    sock.settimeout(timeout)
    ping_id = f"int-listener-ping-{int(time.time() * 1000)}"
    frame = {"kind": "request", "id": ping_id, "action": "ping", "payload": {}}
    sock.sendall((json.dumps(frame, ensure_ascii=False) + "\n").encode("utf-8"))
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        while b"\n" in buf:
            line, rest = buf.split(b"\n", 1)
            buf = bytearray(rest)
            msg = json.loads(line.decode("utf-8"))
            if msg.get("kind") == "response" and msg.get("id") == ping_id:
                sock.settimeout(0.5)
                return sock
    sock.close()
    raise RuntimeError("IPC listener ping handshake failed")


def _wait_until(predicate, timeout: float = 10.0, interval: float = 0.15, desc: str = "") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError(f"Timed out waiting for condition: {desc}")


@pytest.fixture(scope="module")
def live_stack(tmp_path_factory: pytest.TempPathFactory):
    """Spin up temporary HTTPS Uvicorn Server + live FamilioAgentDaemon (--safe-mode)."""
    base_dir = tmp_path_factory.mktemp("familio_e2e")
    certs_dir = base_dir / "certs"
    agent_dir = base_dir / "agent"
    certs_dir.mkdir(parents=True, exist_ok=True)
    agent_dir.mkdir(parents=True, exist_ok=True)

    server_py = str(VENV_PYTHON if VENV_PYTHON.exists() else Path(sys.executable))
    db_path = base_dir / "server.db"
    port = _find_free_port()
    base_url = f"https://127.0.0.1:{port}"

    env = dict(os.environ)
    env["OGK_DB_PATH"] = str(db_path)
    env["OGK_JWT_SECRET"] = "integration_test_jwt_secret_key_32bytes_min"
    env["OGK_COOKIE_SECURE"] = "true"
    env["OGK_CLEANUP_INTERVAL_SEC"] = "3600"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    # 1. Generate RFC 5280 TLS certs for 127.0.0.1
    gen_cmd = [
        server_py,
        "-c",
        (
            "import sys; from pathlib import Path; sys.path.insert(0, 'server'); "
            "from gen_certs import generate_certs; generate_certs('127.0.0.1', Path(sys.argv[1]))"
        ),
        str(certs_dir),
    ]
    subprocess.run(
        gen_cmd,
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    # 2. Seed demo SQLite DB (--demo)
    subprocess.run(
        [server_py, "server/seed.py", "--demo"],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    # 3. Start Uvicorn HTTPS server
    root_ca = certs_dir / "root_ca.crt"
    root_pin = certs_dir / "root_ca_sha256.txt"
    server_crt = certs_dir / "server.crt"
    server_key = certs_dir / "server.key"

    uvicorn_proc = subprocess.Popen(
        [
            server_py,
            "-m",
            "uvicorn",
            "main:app",
            "--app-dir",
            "server",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--ssl-certfile",
            str(server_crt),
            "--ssl-keyfile",
            str(server_key),
            "--ws-ping-interval",
            "30",
            "--ws-ping-timeout",
            "10",
            "--log-level",
            "warning",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    ssl_ctx = ssl.create_default_context(cafile=str(root_ca))
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    parent_http = httpx.Client(base_url=base_url, verify=ssl_ctx, timeout=10.0)

    daemon: FamilioAgentDaemon | None = None
    try:
        # Wait for /health -> 200
        def _server_ready() -> bool:
            if uvicorn_proc.poll() is not None:
                raise RuntimeError(f"Uvicorn exited early: {uvicorn_proc.stderr.read().decode(errors='replace')}")
            try:
                r = parent_http.get("/health")
                return r.status_code == 200
            except Exception:
                return False

        _wait_until(_server_ready, timeout=25.0, interval=0.2, desc="HTTPS Server /health 200")

        # 4. Start live Agent daemon (--safe-mode, TCP loopback IPC, ephemeral DNS port)
        daemon = FamilioAgentDaemon(
            server_url=base_url,
            offline=False,
            safe_mode=True,
            ipc_mode="tcp",
            ipc_port=0,
            dns_port=0,
            interval_sec=3.0,
            tick_interval_sec=0.2,
            db_path=agent_dir / "agent.db",
            dpapi_path=agent_dir / "creds.dpapi",
            cert_path=root_ca,
            pin_path=root_pin,
            ws_backoff_base_sec=0.2,
            ws_backoff_max_sec=2.0,
            process_iter_fn=lambda: [],
        )
        daemon.start()
        assert daemon.ipc_server is not None and daemon.ipc_server.tcp_bound_port is not None

        # Parent login once for the session
        login_resp = parent_http.post(
            "/api/v1/web/auth/login",
            json={"email": "parent@familio.local", "password": "Familio@2026!"},
        )
        assert login_resp.status_code == 200, login_resp.text
        csrf = login_resp.json()["csrf_token"]
        session_cookie = parent_http.cookies.get("ogk_session")
        assert session_cookie

        yield {
            "base_url": base_url,
            "ws_parent_url": f"wss://127.0.0.1:{port}/api/v1/ws/parent",
            "ssl_ctx": ssl_ctx,
            "parent_http": parent_http,
            "csrf": csrf,
            "session_cookie": session_cookie,
            "daemon": daemon,
            "ipc_port": daemon.ipc_server.tcp_bound_port,
            "dpapi_path": agent_dir / "creds.dpapi",
        }
    finally:
        if daemon is not None:
            daemon.stop()
        parent_http.close()
        if uvicorn_proc.poll() is None:
            uvicorn_proc.terminate()
            try:
                uvicorn_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                uvicorn_proc.kill()
                uvicorn_proc.wait(timeout=5)


def test_01_scenario_enrollment_and_identity(live_stack: dict[str, Any]) -> None:
    """Scenario 1: Empty initial children -> inline child+device enroll code -> IPC enroll -> child_name & display_name synced."""
    http: httpx.Client = live_stack["parent_http"]
    csrf: str = live_stack["csrf"]
    ipc_port: int = live_stack["ipc_port"]

    # Demo seed (--demo) includes "Bé Minh"
    init_children = http.get("/api/v1/web/children").json()["children"]
    assert any(c["name"] == "Bé Minh" for c in init_children)

    # Create child inline during enroll-code generation with friendly device display_name
    code_resp = http.post(
        "/api/v1/web/enroll-code",
        json={"child_name": "Bé An", "device_display_name": "Laptop Học Tập"},
        headers={"X-CSRF-Token": csrf},
    )
    assert code_resp.status_code == 200, code_resp.text
    code_data = code_resp.json()
    enroll_code = code_data.get("code") or code_data["enroll_code"]
    child_id = int(code_data["child_id"])
    assert code_data["created_child"] is True
    live_stack["child_id"] = child_id

    ipc_resp = _ipc_request(
        ipc_port,
        "enroll",
        {"server_url": live_stack["base_url"], "enroll_code": enroll_code},
        timeout=15.0,
    )
    assert ipc_resp["ok"] is True, ipc_resp
    payload = ipc_resp["payload"]
    device_id = payload["device_id"]
    assert device_id
    assert "access_token" not in payload
    assert "refresh_token" not in payload
    assert "policy_secret" not in payload
    assert live_stack["dpapi_path"].exists()

    # Agent IPC get_status exposes synced child_name & device_display_name
    status = _ipc_request(ipc_port, "get_status")["payload"]
    assert status["child_name"] == "Bé An"
    assert status["device_display_name"] == "Laptop Học Tập"

    # Parent sees device ACTIVE with friendly name
    devs = http.get(f"/api/v1/web/children/{child_id}/devices").json()["devices"]
    matched = [d for d in devs if d["device_id"] == device_id]
    assert len(matched) == 1
    assert matched[0]["status"] == "ACTIVE"
    assert matched[0]["device_name"] == "Laptop Học Tập"
    live_stack["device_id"] = device_id

    # Wait for Agent WS connection to establish
    daemon: FamilioAgentDaemon = live_stack["daemon"]
    _wait_until(
        lambda: daemon.ws_client is not None and daemon.ws_client.is_connected,
        timeout=10.0,
        desc="Agent WS connected after enroll",
    )


def test_02_scenario_policy_sync_and_conflict(live_stack: dict[str, Any]) -> None:
    """Scenario 2: Stale version returns 409 -> valid PUT pushes WS SYNC_POLICY -> Agent HMAC hot-reload."""
    http: httpx.Client = live_stack["parent_http"]
    csrf: str = live_stack["csrf"]
    ipc_port: int = live_stack["ipc_port"]
    child_id: int = live_stack["child_id"]
    daemon: FamilioAgentDaemon = live_stack["daemon"]

    _wait_until(
        lambda: daemon.ws_client is not None and daemon.ws_client.is_connected,
        timeout=15.0,
        interval=0.2,
        desc="Agent WS connected before policy PUT",
    )

    cur = http.get(f"/api/v1/web/children/{child_id}/policy").json()
    cur_ver = cur["policy_version"]

    # Stale expected_version -> 409 conflict
    stale = http.put(
        f"/api/v1/web/children/{child_id}/policy",
        json={"expected_version": cur_ver + 50, "daily_quota_min": {"weekday": 75, "weekend": 100}},
        headers={"X-CSRF-Token": csrf},
    )
    assert stale.status_code == 409

    # Valid update -> pushes SYNC_POLICY over WS to Agent
    put_resp = http.put(
        f"/api/v1/web/children/{child_id}/policy",
        json={
            "expected_version": cur_ver,
            "daily_quota_min": {"weekday": 80, "weekend": 80},
            "weekly_schedule": [[1] * 48 for _ in range(7)],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert put_resp.status_code == 200, put_resp.text

    # Agent verifies HMAC and hot-reloads new quota (80 * 60 = 4800s)
    _wait_until(
        lambda: _safe_get_status(ipc_port).get("daily_quota_sec") == 4800,
        timeout=20.0,
        interval=0.25,
        desc="Agent hot-reloaded daily_quota_sec=4800 via WS SYNC_POLICY",
    )


def test_03_scenario_events_idempotency_and_2way_realtime(live_stack: dict[str, Any]) -> None:
    """Scenario 3: unlock_request (Vietnamese reason) -> dedup -> /ws/parent instant push -> ADD_TIME -> extra_time_result."""
    http: httpx.Client = live_stack["parent_http"]
    csrf: str = live_stack["csrf"]
    ipc_port: int = live_stack["ipc_port"]
    child_id: int = live_stack["child_id"]
    daemon: FamilioAgentDaemon = live_stack["daemon"]
    reason_vi = "Con cần thêm 15 phút làm nốt bài tập Toán"

    # Open persistent IPC listener to capture `extra_time_result` event pushed back to Child UI
    ipc_events: list[dict[str, Any]] = []
    ipc_sock = _open_ipc_listener(ipc_port, timeout=5.0)

    async def _run_ws_flow() -> dict[str, Any]:
        ws_headers = {"Cookie": f"ogk_session={live_stack['session_cookie']}"}
        async with websockets.connect(
            live_stack["ws_parent_url"],
            ssl=live_stack["ssl_ctx"],
            additional_headers=ws_headers,
            open_timeout=5.0,
        ) as parent_ws:
            # Child requests extra time via IPC
            req_resp = _ipc_request(
                ipc_port,
                "request_extra_time",
                {"requested_minutes": 15, "reason": reason_vi},
            )
            assert req_resp["ok"] is True

            # Flush immediately so Server receives unlock_request and pushes to /ws/parent
            assert daemon.sync_client is not None
            daemon.sync_client.flush_events()

            # Receive instant push on /api/v1/ws/parent
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                raw = await asyncio.wait_for(parent_ws.recv(), timeout=max(0.5, deadline - time.monotonic()))
                msg = json.loads(raw)
                if msg.get("event") == "unlock_request" or msg.get("type") == "unlock_request":
                    return msg
            raise AssertionError("Parent WS did not receive unlock_request push")

    try:
        pushed = asyncio.run(_run_ws_flow())
        assert pushed is not None

        # Verify idempotency_key deduplication on /api/v1/events/batch directly
        assert daemon.auth_manager is not None
        token = daemon.auth_manager.ensure_access_token()
        idem_body = {
            "idempotency_key": "e2e-dup-key-001",
            "events": [
                {
                    "ts": int(time.time()),
                    "device_id": live_stack["device_id"],
                    "child_id": child_id,
                    "type": "domain_query",
                    "subject": "khanacademy.org",
                    "duration_sec": 0,
                    "policy_id": 1,
                }
            ],
        }
        r1 = http.post("/api/v1/events/batch", json=idem_body, headers={"Authorization": f"Bearer {token}"})
        r2 = http.post("/api/v1/events/batch", json=idem_body, headers={"Authorization": f"Bearer {token}"})
        assert r1.status_code == 200 and r1.json()["accepted"] == 1
        assert r2.status_code == 200 and r2.json()["duplicate"] is True

        # Parent approves the unlock request -> Server dispatches ADD_TIME -> Agent pushes extra_time_result
        req_data = http.get(f"/api/v1/web/children/{child_id}/unlock-requests").json()
        reqs = req_data.get("unlock_requests") or req_data.get("items") or []
        target = next(r for r in reqs if r["status"] == "PENDING" and reason_vi in (r.get("reason") or ""))
        dec = http.post(
            f"/api/v1/web/unlock-requests/{target['request_id']}/decision",
            json={"approve": True, "granted_minutes": 15},
            headers={"X-CSRF-Token": csrf},
        )
        assert dec.status_code == 200, dec.text

        # Read IPC stream until extra_time_result arrives
        buf = bytearray()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                chunk = ipc_sock.recv(4096)
                if chunk:
                    buf.extend(chunk)
                    while b"\n" in buf:
                        line, rest = buf.split(b"\n", 1)
                        buf = bytearray(rest)
                        ipc_events.append(json.loads(line.decode("utf-8")))
            except socket.timeout:
                pass
            if any(ev.get("type") == "extra_time_result" for ev in ipc_events):
                break

        assert any(
            ev.get("type") == "extra_time_result" and ev.get("payload", {}).get("approved") is True
            for ev in ipc_events
        ), f"Missing extra_time_result in IPC events: {ipc_events}"
        status = _ipc_request(ipc_port, "get_status")["payload"]
        assert status["daily_quota_sec"] >= 4800 + 900
    finally:
        ipc_sock.close()


def test_04_scenario_emergency_lock_unlock_and_f3_wipe(live_stack: dict[str, Any]) -> None:
    """Scenario 4: LOCK persists across ticks -> UNLOCK clears; DELETE /data wipes local queue but keeps DPAPI."""
    http: httpx.Client = live_stack["parent_http"]
    csrf: str = live_stack["csrf"]
    ipc_port: int = live_stack["ipc_port"]
    dev_id: str = live_stack["device_id"]
    daemon: FamilioAgentDaemon = live_stack["daemon"]

    # 1. Dispatch LOCK -> Agent stays locked across multiple ticks (never auto-unlocks)
    lock_resp = http.post(
        f"/api/v1/web/devices/{dev_id}/command",
        json={"type": "LOCK", "payload": {"reason": "parent_command"}},
        headers={"X-CSRF-Token": csrf},
    )
    assert lock_resp.status_code == 200
    _wait_until(
        lambda: _safe_get_status(ipc_port).get("lock_active") is True,
        timeout=15.0,
        interval=0.25,
        desc="Agent locked by parent command",
    )
    # Wait > 1.2s (~6 enforcer ticks at 0.2s) and confirm lock persists
    time.sleep(1.2)
    assert _ipc_request(ipc_port, "get_status")["payload"]["lock_active"] is True

    # 2. Dispatch UNLOCK -> Agent unlocks cleanly
    unlock_resp = http.post(
        f"/api/v1/web/devices/{dev_id}/command",
        json={"type": "UNLOCK", "payload": {}},
        headers={"X-CSRF-Token": csrf},
    )
    assert unlock_resp.status_code == 200
    _wait_until(
        lambda: _safe_get_status(ipc_port).get("lock_active") is False,
        timeout=15.0,
        interval=0.25,
        desc="Agent unlocked by parent command",
    )

    # 3. Enqueue local event then trigger F3 DELETE /data -> wipes local queue, preserves DPAPI
    child_id: int = live_stack["child_id"]
    assert daemon.storage is not None
    daemon.storage.enqueue_event(
        ts=int(time.time()),
        device_id=dev_id,
        child_id=child_id,
        event_type="domain_query",
        subject="temp-wipe-check.example",
        duration_sec=0,
        policy_id=1,
    )
    wipe_resp = http.delete(f"/api/v1/web/children/{child_id}/data", headers={"X-CSRF-Token": csrf})
    assert wipe_resp.status_code == 200

    _wait_until(
        lambda: daemon.storage.get_unsynced_batch(limit=10) is None,
        timeout=8.0,
        desc="Agent local event_queue wiped by WIPE_LOCAL_DATA",
    )
    assert live_stack["dpapi_path"].exists(), "DPAPI credentials must be preserved after WIPE_LOCAL_DATA"
    sync_resp = _ipc_request(ipc_port, "force_sync", {})
    assert sync_resp["ok"] is True


def test_04b_scenario_rename_sync_reward_task_and_pause_2h(live_stack: dict[str, Any]) -> None:
    """Scenario 4b: Rename child syncs to Agent via SYNC_POLICY; reward task sends ADD_TIME; 2-hour pause & resume work live."""
    http: httpx.Client = live_stack["parent_http"]
    csrf: str = live_stack["csrf"]
    ipc_port: int = live_stack["ipc_port"]
    child_id: int = live_stack["child_id"]
    dev_id: str = live_stack["device_id"]
    daemon: FamilioAgentDaemon = live_stack["daemon"]

    _wait_until(
        lambda: daemon.ws_client is not None and daemon.ws_client.is_connected,
        timeout=15.0,
        interval=0.2,
        desc="Agent WS connected before scenario 4b",
    )

    # 1. Rename child -> Server pushes SYNC_POLICY -> Agent updates child_name in get_status
    ren = http.patch(
        f"/api/v1/web/children/{child_id}",
        json={"name": "Bé Minh Khôi"},
        headers={"X-CSRF-Token": csrf},
    )
    assert ren.status_code == 200, ren.text
    _wait_until(
        lambda: _safe_get_status(ipc_port).get("child_name") == "Bé Minh Khôi",
        timeout=20.0,
        interval=0.25,
        desc="Agent synced renamed child_name='Bé Minh Khôi'",
    )

    # 2. Reward task: create + complete -> ADD_TIME over WS -> IPC extra_time_result with task_title + quota increase
    quota_before = _ipc_request(ipc_port, "get_status")["payload"]["daily_quota_sec"]
    task_resp = http.post(
        f"/api/v1/web/children/{child_id}/tasks",
        json={"title": "Rửa bát giúp mẹ", "reward_min": 10},
        headers={"X-CSRF-Token": csrf},
    )
    assert task_resp.status_code in (200, 201), task_resp.text
    task_id = task_resp.json()["task_id"]

    ipc_sock = _open_ipc_listener(ipc_port, timeout=5.0)
    ipc_events: list[dict[str, Any]] = []
    try:
        comp = http.post(f"/api/v1/web/tasks/{task_id}/complete", headers={"X-CSRF-Token": csrf})
        assert comp.status_code == 200, comp.text

        buf = bytearray()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                chunk = ipc_sock.recv(4096)
                if chunk:
                    buf.extend(chunk)
                    while b"\n" in buf:
                        line, rest = buf.split(b"\n", 1)
                        buf = bytearray(rest)
                        ipc_events.append(json.loads(line.decode("utf-8")))
            except socket.timeout:
                pass
            if any(ev.get("type") == "extra_time_result" for ev in ipc_events):
                break
        assert any(
            ev.get("type") == "extra_time_result"
            and ev.get("payload", {}).get("task_title") == "Rửa bát giúp mẹ"
            for ev in ipc_events
        ), f"Expected reward extra_time_result in IPC events: {ipc_events}"
    finally:
        ipc_sock.close()

    _wait_until(
        lambda: (_safe_get_status(ipc_port).get("daily_quota_sec") or 0) >= quota_before + 600,
        timeout=15.0,
        interval=0.25,
        desc="Agent quota increased by 10 min reward task",
    )

    # 3. 2-hour pause mode -> PAUSE over WS -> Agent pauses -> RESUME over WS -> Agent resumes
    pause_resp = http.post(f"/api/v1/web/devices/{dev_id}/pause", json={}, headers={"X-CSRF-Token": csrf})
    assert pause_resp.status_code == 200, pause_resp.text
    _wait_until(
        lambda: _safe_get_status(ipc_port).get("pause_active") is True,
        timeout=15.0,
        interval=0.25,
        desc="Agent entered 2-hour pause mode",
    )
    assert _ipc_request(ipc_port, "get_status")["payload"]["pause_remaining_sec"] > 7000

    resume_resp = http.post(f"/api/v1/web/devices/{dev_id}/resume", headers={"X-CSRF-Token": csrf})
    assert resume_resp.status_code == 200, resume_resp.text
    _wait_until(
        lambda: _safe_get_status(ipc_port).get("pause_active") is False,
        timeout=15.0,
        interval=0.25,
        desc="Agent exited pause mode on resume",
    )


def test_04c_scenario_m6_clock_skew_trusted_time_audit_and_ws_alert(live_stack: dict[str, Any]) -> None:
    """Scenario 4c (M6): Clock skew > 120s switches Agent to trusted time, logs CLOCK_SKEW_DETECTED on Server, and pushes WS alert to parent."""
    import threading

    http: httpx.Client = live_stack["parent_http"]
    ws_parent_url: str = live_stack["ws_parent_url"]
    ssl_ctx: ssl.SSLContext = live_stack["ssl_ctx"]
    session_cookie: str = live_stack["session_cookie"]
    child_id: int = live_stack["child_id"]
    daemon: FamilioAgentDaemon = live_stack["daemon"]
    assert daemon.sync_client is not None

    received_alerts: list[dict[str, Any]] = []
    ws_ready = threading.Event()
    ws_done = threading.Event()

    async def _listen_parent() -> None:
        async with websockets.connect(
            ws_parent_url,
            ssl=ssl_ctx,
            additional_headers={"Cookie": f"ogk_session={session_cookie}"},
            open_timeout=5.0,
        ) as ws:
            ws_ready.set()
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=0.5)
                    msg = json.loads(raw)
                    if msg.get("event") == "clock_tamper":
                        received_alerts.append(msg)
                        ws_done.set()
                        break
                except asyncio.TimeoutError:
                    continue

    t = threading.Thread(target=lambda: asyncio.run(_listen_parent()), daemon=True)
    t.start()
    assert ws_ready.wait(timeout=6.0)

    orig_wall = daemon.sync_client.wall_time_fn
    daemon.sync_client.wall_time_fn = lambda: time.time() - 300.0
    try:
        hb = daemon.sync_client.send_heartbeat()
        assert hb.get("ok") is True
        skew_val = hb.get("clock_skew_detected_sec")
        if skew_val is None:
            skew_val = hb.get("skew_sec", 0)
        assert abs(int(skew_val or 0)) >= 250
        trusted_now = daemon.sync_client.get_trusted_time()
        assert abs(trusted_now - time.time()) <= 3.0
    finally:
        daemon.sync_client.wall_time_fn = orig_wall

    assert ws_done.wait(timeout=6.0), "Parent WS did not receive clock_tamper alert"
    t.join(timeout=2.0)
    assert len(received_alerts) == 1

    aud_data = http.get(f"/api/v1/web/children/{child_id}/audit-logs?limit=25").json()
    audits = aud_data.get("items") or aud_data.get("audit_logs") or []
    assert any(a.get("action") == "CLOCK_SKEW_DETECTED" for a in audits)


def test_05_scenario_verify_parent_and_device_revoke(live_stack: dict[str, Any]) -> None:
    """Scenario 5: verify-parent checks real password + audit_logs; revoke closes WS 4003, returns 403, wipes DPAPI."""
    http: httpx.Client = live_stack["parent_http"]
    csrf: str = live_stack["csrf"]
    ipc_port: int = live_stack["ipc_port"]
    child_id: int = live_stack["child_id"]
    dev_id: str = live_stack["device_id"]
    daemon: FamilioAgentDaemon = live_stack["daemon"]

    # 1. verify_parent_password via IPC -> Agent -> Server /api/v1/device/verify-parent
    wrong = _ipc_request(
        ipc_port,
        "verify_parent_password",
        {"password": "WrongPassword@2026!", "purpose": "manage", "confirm_uninstall": False},
    )
    assert wrong["ok"] is False or wrong.get("payload", {}).get("verified") is False

    right = _ipc_request(
        ipc_port,
        "verify_parent_password",
        {"password": "Familio@2026!", "purpose": "uninstall", "confirm_uninstall": True},
    )
    assert right["ok"] is True
    assert right["payload"]["verified"] is True

    aud_data = http.get(f"/api/v1/web/children/{child_id}/audit-logs").json()
    audits = aud_data.get("items") or aud_data.get("audit_logs") or []
    assert any("UNINSTALL" in a["action"] or "VERIFY" in a["action"] for a in audits)

    # Save current refresh_token before revoke so we can verify HTTP 403 DEVICE_REVOKED
    assert daemon.storage is not None
    dev_cfg = daemon.storage.get_device_config()
    assert dev_cfg is not None and dev_cfg.get("refresh_token")
    saved_refresh = dev_cfg["refresh_token"]

    # Open IPC listener for `device_revoked`
    ipc_sock = _open_ipc_listener(ipc_port, timeout=5.0)
    revoked_events: list[dict[str, Any]] = []
    try:
        rev_resp = http.post(f"/api/v1/web/devices/{dev_id}/revoke", headers={"X-CSRF-Token": csrf})
        assert rev_resp.status_code == 200

        # /api/v1/auth/refresh must return 403 DEVICE_REVOKED
        ref_resp = http.post(
            "/api/v1/auth/refresh",
            json={"device_id": dev_id, "refresh_token": saved_refresh},
        )
        assert ref_resp.status_code == 403
        assert ref_resp.json()["error_code"] == "DEVICE_REVOKED"

        # Agent deletes DPAPI and pushes device_revoked over IPC
        buf = bytearray()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                chunk = ipc_sock.recv(4096)
                if chunk:
                    buf.extend(chunk)
                    while b"\n" in buf:
                        line, rest = buf.split(b"\n", 1)
                        buf = bytearray(rest)
                        revoked_events.append(json.loads(line.decode("utf-8")))
            except socket.timeout:
                pass
            if not live_stack["dpapi_path"].exists() and any(
                ev.get("type") == "device_revoked" for ev in revoked_events
            ):
                break

        assert not live_stack["dpapi_path"].exists(), "DPAPI file must be deleted after revoke"
        assert any(ev.get("type") == "device_revoked" for ev in revoked_events)
    finally:
        ipc_sock.close()
