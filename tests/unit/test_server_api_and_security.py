"""Unit tests for OGK-Server API, Authentication, RBAC/IDOR, Retention, and WebSockets.

Runs in `.server-venv` using FastAPI TestClient against an isolated temporary SQLite database.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_DIR = REPO_ROOT / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import auth as srv_auth  # noqa: E402
import auth_web  # noqa: E402
import database as srv_db  # noqa: E402
import main as srv_main  # noqa: E402
import seed as srv_seed  # noqa: E402


@pytest.fixture()
def server_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_server.db"
    monkeypatch.setenv("OGK_DB_PATH", str(db_file))
    monkeypatch.setenv("OGK_JWT_SECRET", "unit_test_jwt_secret_key_32bytes_min_len")
    monkeypatch.setenv("OGK_COOKIE_SECURE", "false")
    srv_db.DB_PATH = db_file
    srv_db.init_db()
    srv_seed.seed_demo_data()
    with TestClient(srv_main.app, base_url="https://testserver") as client:
        yield client


def _login(client: TestClient, email: str, password: str) -> tuple[dict, str]:
    resp = client.post(
        "/api/v1/web/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    return data, data["csrf_token"]


def _enroll_sample_device(client: TestClient, csrf: str, child_id: int = 3) -> dict:
    code_resp = client.post(
        f"/api/v1/web/children/{child_id}/enroll-code",
        headers={"X-CSRF-Token": csrf},
    )
    assert code_resp.status_code == 200, code_resp.text
    code_data = code_resp.json()
    code = code_data.get("code") or code_data["enroll_code"]
    enroll_resp = client.post(
        "/api/v1/enroll",
        json={
            "enroll_code": code,
            "device_name": "PC-UnitTest",
            "os_version": "Windows 11",
            "device_fingerprint": "a" * 64,
            "agent_version": "1.0.0",
        },
    )
    assert enroll_resp.status_code == 200, enroll_resp.text
    return enroll_resp.json()


def test_01_scrypt_password_hashing_and_min_length_10(server_client: TestClient) -> None:
    """Passwords use scrypt hashing and enforce minimum 10 characters on change-password."""
    hashed = srv_seed.hash_password_scrypt("StrongPass@2026")
    assert hashed.startswith("scrypt$")
    assert auth_web.verify_password_scrypt("StrongPass@2026", hashed) is True
    assert auth_web.verify_password_scrypt("WrongPass@2026", hashed) is False

    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    short_resp = server_client.post(
        "/api/v1/web/auth/change-password",
        json={"current_password": "Familio@2026!", "new_password": "short123"},
        headers={"X-CSRF-Token": csrf},
    )
    assert short_resp.status_code in (400, 422)


def test_02_login_5_failures_lockout_15min_with_429_retry_after(server_client: TestClient) -> None:
    """5 consecutive failed logins trigger 15-minute lockout (HTTP 429 + Retry-After header)."""
    for _ in range(5):
        r = server_client.post(
            "/api/v1/web/auth/login",
            json={"email": "parent@familio.local", "password": "WrongPassword!99"},
        )
        assert r.status_code == 401

    locked = server_client.post(
        "/api/v1/web/auth/login",
        json={"email": "parent@familio.local", "password": "Familio@2026!"},
    )
    assert locked.status_code == 429
    assert locked.json()["error_code"] == "ACCOUNT_LOCKED"
    assert int(locked.headers.get("Retry-After", "0")) > 0


def test_03_web_session_cookie_flags_and_csrf_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ogk_session cookie includes HttpOnly, Secure, SameSite=Lax; writes require X-CSRF-Token."""
    db_file = tmp_path / "cookie_test.db"
    monkeypatch.setenv("OGK_DB_PATH", str(db_file))
    monkeypatch.setenv("OGK_COOKIE_SECURE", "true")
    srv_db.DB_PATH = db_file
    srv_db.init_db()
    srv_seed.seed_demo_data()

    with TestClient(srv_main.app, base_url="https://testserver") as client:
        resp = client.post(
            "/api/v1/web/auth/login",
            json={"email": "parent@familio.local", "password": "Familio@2026!"},
        )
        assert resp.status_code == 200
        set_cookie = resp.headers.get("set-cookie", "").lower()
        assert "ogk_session=" in set_cookie
        assert "httponly" in set_cookie
        assert "secure" in set_cookie
        assert "samesite=lax" in set_cookie

        # Write without CSRF header must fail with 403 CSRF_INVALID
        no_csrf = client.post("/api/v1/web/children/3/enroll-code")
        assert no_csrf.status_code == 403
        assert no_csrf.json()["error_code"] == "CSRF_INVALID"


def test_04_three_roles_and_idor_prevention(server_client: TestClient) -> None:
    """Enforces parent, child-view, and admin roles plus query-level IDOR ownership checks."""
    # Create a second parent and child directly in DB to verify IDOR isolation
    now = int(time.time())
    with srv_db.get_connection() as conn:
        conn.execute(
            "INSERT INTO parents (email, password_hash, full_name, role, created_at) VALUES (?, ?, ?, 'parent', ?)",
            ("other@familio.local", srv_seed.hash_password_scrypt("OtherParent@2026!"), "Phụ huynh khác", now),
        )
        other_pid = conn.execute("SELECT parent_id FROM parents WHERE email = ?", ("other@familio.local",)).fetchone()["parent_id"]
        conn.execute(
            "INSERT INTO children (child_id, parent_id, name, age_group, created_at) VALUES (99, ?, 'Bé Khác', '6-11', ?)",
            (other_pid, now),
        )

    # 1. child-view can read own reports (child_id=3), blocked from writing or reading child 99
    _, child_csrf = _login(server_client, "child@familio.local", "FamilioChild@2026!")
    assert server_client.get("/api/v1/web/children/3/reports").status_code == 200
    assert server_client.get("/api/v1/web/children/99/reports").status_code == 403
    assert (
        server_client.post(
            "/api/v1/web/children/3/enroll-code",
            headers={"X-CSRF-Token": child_csrf},
        ).status_code
        == 403
    )

    # 2. parent cannot access child 99 belonging to another parent (IDOR)
    _, parent_csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    assert server_client.get("/api/v1/web/children/3/reports").status_code == 200
    assert server_client.get("/api/v1/web/children/99/reports").status_code == 403

    # 3. admin can access both children
    _login(server_client, "admin@familio.local", "FamilioAdmin@2026!")
    assert server_client.get("/api/v1/web/children/99/reports").status_code == 200


def test_05_policy_crud_409_conflict_7x48_validation_and_app_modes(server_client: TestClient) -> None:
    """PUT policy enforces expected_version (409), 7x48 schedule (422), and BLOCKLIST/ALLOWLIST modes."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    cur = server_client.get("/api/v1/web/children/3/policy")
    assert cur.status_code == 200
    cur_ver = cur.json()["policy_version"]

    # Stale expected_version -> 409 conflict
    conflict = server_client.put(
        "/api/v1/web/children/3/policy",
        json={"expected_version": cur_ver + 99, "daily_quota_min": {"weekday": 60, "weekend": 90}},
        headers={"X-CSRF-Token": csrf},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error_code"] == "POLICY_VERSION_CONFLICT"

    # Invalid 7x48 schedule -> 422
    bad_sched = server_client.put(
        "/api/v1/web/children/3/policy",
        json={"weekly_schedule": [[1] * 10]},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_sched.status_code == 422

    # Invalid app_control.mode -> 422
    bad_mode = server_client.put(
        "/api/v1/web/children/3/policy",
        json={"app_control": {"mode": "INVALID_MODE", "blocked_apps": []}},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_mode.status_code == 422

    # Valid ALLOWLIST then BLOCKLIST updates succeed
    for mode in ("ALLOWLIST", "BLOCKLIST"):
        pol = server_client.get("/api/v1/web/children/3/policy").json()
        ok = server_client.put(
            "/api/v1/web/children/3/policy",
            json={
                "expected_version": pol["policy_version"],
                "app_control": {"mode": mode, "blocked_apps": [], "allowed_apps": [], "group_budgets": []},
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert ok.status_code == 200
        refreshed = server_client.get("/api/v1/web/children/3/policy").json()
        assert refreshed["app_control"]["mode"] == mode


def test_06_retention_90_day_cleanup(server_client: TestClient) -> None:
    """cleanup_old_events_90d deletes events older than 90 days while keeping recent ones."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    enrolled = _enroll_sample_device(server_client, csrf, child_id=3)
    dev_id = enrolled["device_id"]
    headers = {"Authorization": f"Bearer {enrolled['access_token']}"}
    now = int(time.time())
    old_ts = now - 95 * 86400
    recent_ts = now - 1 * 86400

    for key, subject, ts_val in (("bk-old", "old.example", old_ts), ("bk-recent", "recent.example", recent_ts)):
        r = server_client.post(
            "/api/v1/events/batch",
            json={
                "idempotency_key": key,
                "events": [
                    {
                        "ts": ts_val,
                        "device_id": dev_id,
                        "child_id": 3,
                        "type": "domain_query",
                        "subject": subject,
                        "duration_sec": 0,
                        "policy_id": 1,
                    }
                ],
            },
            headers=headers,
        )
        assert r.status_code == 200, r.text

    deleted = srv_main.cleanup_old_events_90d()
    assert deleted >= 1

    with srv_db.get_connection() as conn:
        subjects = [r["subject"] for r in conn.execute("SELECT subject FROM events").fetchall()]
    assert "old.example" not in subjects
    assert "recent.example" in subjects


def test_07_device_verify_parent_real_password_and_audit_log(server_client: TestClient) -> None:
    """POST /api/v1/device/verify-parent validates real parent password (400 wrong, 200 right) + logs audit."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    enrolled = _enroll_sample_device(server_client, csrf)
    headers = {"Authorization": f"Bearer {enrolled['access_token']}"}

    wrong = server_client.post(
        "/api/v1/device/verify-parent",
        json={"password": "WrongPassword@1", "action": "parent_access", "confirmed": False},
        headers=headers,
    )
    assert wrong.status_code == 400
    assert wrong.json()["error_code"] == "INVALID_CREDENTIALS"

    right = server_client.post(
        "/api/v1/device/verify-parent",
        json={"password": "Familio@2026!", "action": "uninstall", "confirmed": True},
        headers=headers,
    )
    assert right.status_code == 200
    assert right.json()["verified"] is True

    aud_data = server_client.get("/api/v1/web/children/3/audit-logs").json()
    audits = aud_data.get("items") or aud_data.get("audit_logs") or aud_data.get("logs") or []
    assert any("UNINSTALL" in a["action"] or "VERIFY" in a["action"] for a in audits)


def test_08_ws_agent_close_codes_4001_and_4003(server_client: TestClient) -> None:
    """Agent WS closes with 4001 on invalid token and 4003 on revoked device."""
    from starlette.websockets import WebSocketDisconnect

    # Invalid token -> 4001
    with pytest.raises(WebSocketDisconnect) as exc_invalid:
        with server_client.websocket_connect(
            "/api/v1/ws/agent", headers={"Authorization": "Bearer invalid.jwt.token"}
        ) as ws:
            ws.receive_text()
    assert exc_invalid.value.code == 4001

    # Revoked device -> 4003
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    enrolled = _enroll_sample_device(server_client, csrf)
    rev = server_client.post(
        f"/api/v1/web/devices/{enrolled['device_id']}/revoke",
        headers={"X-CSRF-Token": csrf},
    )
    assert rev.status_code == 200

    with pytest.raises(WebSocketDisconnect) as exc_revoked:
        with server_client.websocket_connect(
            "/api/v1/ws/agent",
            headers={"Authorization": f"Bearer {enrolled['access_token']}"},
        ) as ws:
            ws.receive_text()
    assert exc_revoked.value.code == 4003


def test_09_ws_parent_cookie_auth_and_broadcast(server_client: TestClient) -> None:
    """/api/v1/ws/parent rejects missing/bad cookie with 4001 and accepts authenticated parent session."""
    from starlette.websockets import WebSocketDisconnect

    # Missing cookie -> 4001
    with pytest.raises(WebSocketDisconnect) as exc_no_cookie:
        with server_client.websocket_connect("/api/v1/ws/parent") as ws:
            ws.receive_text()
    assert exc_no_cookie.value.code == 4001

    # Valid parent session connects cleanly and receives CONNECTED greeting
    _login(server_client, "parent@familio.local", "Familio@2026!")
    sess_val = server_client.cookies.get("ogk_session")
    assert sess_val
    with server_client.websocket_connect(
        "/api/v1/ws/parent", headers={"cookie": f"ogk_session={sess_val}"}
    ) as ws:
        msg = ws.receive_json()
        assert msg.get("msg_type") == "CONNECTED"


def test_10_events_batch_idor_child_id_mismatch_and_idempotency(server_client: TestClient) -> None:
    """/events/batch blocks mismatched child_id (403) and deduplicates repeated idempotency_key."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    enrolled = _enroll_sample_device(server_client, csrf, child_id=3)
    dev_id = enrolled["device_id"]
    headers = {"Authorization": f"Bearer {enrolled['access_token']}"}
    now = int(time.time())

    # Forged child_id -> 403 CHILD_ID_MISMATCH
    forged = server_client.post(
        "/api/v1/events/batch",
        json={
            "idempotency_key": "batch-forged-1",
            "events": [
                {
                    "ts": now,
                    "device_id": dev_id,
                    "child_id": 999,
                    "type": "domain_query",
                    "subject": "khanacademy.org",
                    "duration_sec": 0,
                    "policy_id": 1,
                }
            ],
        },
        headers=headers,
    )
    assert forged.status_code == 403
    assert forged.json()["error_code"] == "CHILD_ID_MISMATCH"

    # Valid batch submitted twice with same idempotency_key
    valid_body = {
        "idempotency_key": "batch-idem-1",
        "events": [
            {
                "ts": now,
                "device_id": dev_id,
                "child_id": 3,
                "type": "domain_query",
                "subject": "khanacademy.org",
                "duration_sec": 0,
                "policy_id": 1,
            }
        ],
    }
    first = server_client.post("/api/v1/events/batch", json=valid_body, headers=headers)
    assert first.status_code == 200
    assert first.json()["accepted"] == 1

    dup = server_client.post("/api/v1/events/batch", json=valid_body, headers=headers)
    assert dup.status_code == 200
    assert dup.json()["duplicate"] is True
    assert dup.json()["accepted"] == 0
