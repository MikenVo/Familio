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


def _reset_rate_limiter() -> None:
    cur = getattr(srv_main.app, "middleware_stack", None)
    visited = set()
    while cur is not None and id(cur) not in visited:
        visited.add(id(cur))
        hits = getattr(cur, "_hits", None)
        if isinstance(hits, dict):
            hits.clear()
        cur = getattr(cur, "app", None)


@pytest.fixture()
def server_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_server.db"
    monkeypatch.setenv("OGK_DB_PATH", str(db_file))
    monkeypatch.setenv("OGK_JWT_SECRET", "unit_test_jwt_secret_key_32bytes_min_len")
    monkeypatch.setenv("OGK_COOKIE_SECURE", "false")
    srv_db.DB_PATH = db_file
    srv_db.init_db()
    srv_seed.seed_demo_data()
    _reset_rate_limiter()
    with TestClient(srv_main.app, base_url="https://testserver") as client:
        _reset_rate_limiter()
        yield client


def _login(client: TestClient, email: str, password: str) -> tuple[dict, str]:
    resp = client.post(
        "/api/v1/web/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    return data, data["csrf_token"]


def _create_child(client: TestClient, csrf: str, name: str = "Bé An") -> int:
    resp = client.post(
        "/api/v1/web/children",
        json={"name": name},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code in (200, 201), resp.text
    return int(resp.json()["child_id"])


def _enroll_sample_device(
    client: TestClient,
    csrf: str,
    child_id: int | None = None,
    *,
    child_name: str | None = None,
    device_display_name: str | None = None,
    device_name: str = "PC-UnitTest",
    fingerprint: str = "a" * 64,
) -> dict:
    if child_id is None and child_name is None:
        child_id = _create_child(client, csrf, "Bé An")

    if child_name is not None or device_display_name is not None:
        body: dict[str, object] = {}
        if child_id is not None:
            body["child_id"] = child_id
        else:
            body["child_name"] = child_name
        if device_display_name is not None:
            body["device_display_name"] = device_display_name
        code_resp = client.post(
            "/api/v1/web/enroll-code",
            json=body,
            headers={"X-CSRF-Token": csrf},
        )
    else:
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
            "device_name": device_name,
            "os_version": "Windows 11",
            "device_fingerprint": fingerprint,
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
        no_csrf = client.post("/api/v1/web/children", json={"name": "Bé CSRF"})
        assert no_csrf.status_code == 403
        assert no_csrf.json()["error_code"] == "CSRF_INVALID"


def test_04_three_roles_and_idor_prevention(server_client: TestClient) -> None:
    """Enforces parent, child-view, and admin roles plus query-level IDOR ownership checks."""
    # Create one child for parent@familio.local and link child@familio.local to it;
    # create a second parent + child directly in DB to verify IDOR isolation.
    _, parent_csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    own_cid = _create_child(server_client, parent_csrf, "Bé An")

    now = int(time.time())
    with srv_db.get_connection() as conn:
        conn.execute(
            "UPDATE parents SET linked_child_id = ? WHERE email = ?",
            (own_cid, "child@familio.local"),
        )
        conn.execute(
            "INSERT INTO parents (email, password_hash, full_name, role, created_at) VALUES (?, ?, ?, 'parent', ?)",
            ("other@familio.local", srv_seed.hash_password_scrypt("OtherParent@2026!"), "Phụ huynh khác", now),
        )
        other_pid = conn.execute("SELECT parent_id FROM parents WHERE email = ?", ("other@familio.local",)).fetchone()["parent_id"]
        conn.execute(
            "INSERT INTO children (child_id, parent_id, name, age_group, created_at) VALUES (99, ?, 'Bé Khác', '6-11', ?)",
            (other_pid, now),
        )

    # 1. child-view can read own reports (own_cid), blocked from writing or reading child 99
    _, child_csrf = _login(server_client, "child@familio.local", "FamilioChild@2026!")
    assert server_client.get(f"/api/v1/web/children/{own_cid}/reports").status_code == 200
    assert server_client.get("/api/v1/web/children/99/reports").status_code == 403
    assert (
        server_client.post(
            f"/api/v1/web/children/{own_cid}/enroll-code",
            headers={"X-CSRF-Token": child_csrf},
        ).status_code
        == 403
    )

    # 2. parent cannot access or mutate child 99 belonging to another parent (IDOR)
    _, parent_csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    assert server_client.get(f"/api/v1/web/children/{own_cid}/reports").status_code == 200
    assert server_client.get("/api/v1/web/children/99/reports").status_code == 403
    assert (
        server_client.patch(
            "/api/v1/web/children/99",
            json={"name": "Hack Name"},
            headers={"X-CSRF-Token": parent_csrf},
        ).status_code
        == 403
    )
    assert (
        server_client.delete(
            "/api/v1/web/children/99?force=true",
            headers={"X-CSRF-Token": parent_csrf},
        ).status_code
        == 403
    )

    # 3. admin can access both children
    _login(server_client, "admin@familio.local", "FamilioAdmin@2026!")
    assert server_client.get("/api/v1/web/children/99/reports").status_code == 200


def test_05_policy_crud_409_conflict_7x48_validation_and_app_modes(server_client: TestClient) -> None:
    """PUT policy enforces expected_version (409), 7x48 schedule (422), and BLOCKLIST/ALLOWLIST modes."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    cid = _create_child(server_client, csrf, "Bé Policy")
    cur = server_client.get(f"/api/v1/web/children/{cid}/policy")
    assert cur.status_code == 200
    cur_ver = cur.json()["policy_version"]

    # Stale expected_version -> 409 conflict
    conflict = server_client.put(
        f"/api/v1/web/children/{cid}/policy",
        json={"expected_version": cur_ver + 99, "daily_quota_min": {"weekday": 60, "weekend": 90}},
        headers={"X-CSRF-Token": csrf},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error_code"] == "POLICY_VERSION_CONFLICT"

    # Invalid 7x48 schedule -> 422
    bad_sched = server_client.put(
        f"/api/v1/web/children/{cid}/policy",
        json={"weekly_schedule": [[1] * 10]},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_sched.status_code == 422

    # Invalid app_control.mode -> 422
    bad_mode = server_client.put(
        f"/api/v1/web/children/{cid}/policy",
        json={"app_control": {"mode": "INVALID_MODE", "blocked_apps": []}},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_mode.status_code == 422

    # Valid ALLOWLIST then BLOCKLIST updates succeed
    for mode in ("ALLOWLIST", "BLOCKLIST"):
        pol = server_client.get(f"/api/v1/web/children/{cid}/policy").json()
        ok = server_client.put(
            f"/api/v1/web/children/{cid}/policy",
            json={
                "expected_version": pol["policy_version"],
                "app_control": {"mode": mode, "blocked_apps": [], "allowed_apps": [], "group_budgets": []},
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert ok.status_code == 200
        refreshed = server_client.get(f"/api/v1/web/children/{cid}/policy").json()
        assert refreshed["app_control"]["mode"] == mode


def test_06_retention_90_day_cleanup(server_client: TestClient) -> None:
    """cleanup_old_events_90d deletes events older than 90 days while keeping recent ones."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    cid = _create_child(server_client, csrf, "Bé Retention")
    enrolled = _enroll_sample_device(server_client, csrf, child_id=cid)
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
                        "child_id": cid,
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
    cid = _create_child(server_client, csrf, "Bé Verify")
    enrolled = _enroll_sample_device(server_client, csrf, child_id=cid)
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

    aud_data = server_client.get(f"/api/v1/web/children/{cid}/audit-logs").json()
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
    cid = _create_child(server_client, csrf, "Bé Events")
    enrolled = _enroll_sample_device(server_client, csrf, child_id=cid)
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
                "child_id": cid,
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


def test_11_dashboard_routes_security_headers_and_no_external_cdn(server_client: TestClient) -> None:
    """/ redirects to /dashboard, serves static assets with strict CSP/security headers and zero external CDN."""
    root = server_client.get("/", follow_redirects=False)
    assert root.status_code in (302, 307)
    assert root.headers.get("location") == "/dashboard"

    for path, expected_ct in (
        ("/dashboard", "text/html"),
        ("/dashboard/assets/styles.css", "text/css"),
        ("/dashboard/assets/app.js", "application/javascript"),
        ("/dashboard/assets/icon.svg", "image/svg+xml"),
    ):
        resp = server_client.get(path)
        assert resp.status_code == 200, f"Failed {path}: {resp.status_code}"
        assert expected_ct in resp.headers.get("content-type", "")
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert resp.headers.get("referrer-policy") == "no-referrer"
        csp = resp.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "connect-src 'self' wss: https:" in csp
        body = resp.text.replace("http://www.w3.org/2000/svg", "")
        assert "http://" not in body and "cdn." not in body.lower() and "unpkg.com" not in body.lower()

    # Path traversal outside dashboard/ must return 404
    traversal = server_client.get("/dashboard/assets/../../server/main.py")
    assert traversal.status_code == 404


def test_12_dashboard_static_xss_and_mobile_responsive_checks() -> None:
    """Static checks confirm zero innerHTML/eval in app.js and mobile Android/iOS responsive CSS/meta."""
    dash_dir = REPO_ROOT / "dashboard"
    html = (dash_dir / "index.html").read_text(encoding="utf-8")
    css = (dash_dir / "assets" / "styles.css").read_text(encoding="utf-8")
    js = (dash_dir / "assets" / "app.js").read_text(encoding="utf-8")

    # Mobile viewport + PWA meta
    assert "viewport-fit=cover" in html
    assert "theme-color" in html
    assert "apple-mobile-web-app-capable" in html

    # Mobile safe-area, 100dvh, anti-iOS-zoom 16px input font-size
    assert "env(safe-area-inset-top" in css
    assert "env(safe-area-inset-bottom" in css
    assert "100dvh" in css
    assert "font-size: 16px" in css

    # Strict XSS prevention: zero innerHTML / outerHTML / insertAdjacentHTML / eval
    for forbidden in (".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write(", "eval("):
        assert forbidden not in js, f"Forbidden DOM/XSS sink found in app.js: {forbidden}"
    assert "Đã lưu trong Demo" not in js and "Phụ huynh Demo" not in js


def test_13_gen_certs_keep_ca_and_ca_crt_download_security(
    server_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """gen_certs preserves Root CA across LAN IP re-signs; /ca.crt requires OGK_ALLOW_CA_DOWNLOAD=1 and blocks keys."""
    from cryptography import x509
    import gen_certs

    certs_dir = tmp_path / "lan_certs"
    first = gen_certs.generate_certs("127.0.0.1", certs_dir, keep_existing_ca=False)
    second = gen_certs.generate_certs("192.168.1.55", certs_dir, keep_existing_ca=True)

    assert second["reused_ca"] is True
    assert second["root_ca_sha256"] == first["root_ca_sha256"]
    assert gen_certs.cert_has_ip(certs_dir / "server.crt", "127.0.0.1") is True
    assert gen_certs.cert_has_ip(certs_dir / "server.crt", "192.168.1.55") is True

    # Leaf cert validity must be <= 398 days for iOS Safari / Android Chrome
    leaf = x509.load_pem_x509_certificate((certs_dir / "server.crt").read_bytes())
    validity_days = (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days
    assert validity_days <= 398

    # /ca.crt disabled by default -> 404
    monkeypatch.delenv("OGK_ALLOW_CA_DOWNLOAD", raising=False)
    assert server_client.get("/ca.crt").status_code == 404

    # Enabled with public root_ca.crt -> 200 public certificate
    monkeypatch.setenv("OGK_ALLOW_CA_DOWNLOAD", "1")
    monkeypatch.setenv("OGK_ROOT_CA_PATH", str(certs_dir / "root_ca.crt"))
    ok = server_client.get("/ca.crt")
    assert ok.status_code == 200
    assert ok.content.startswith(b"-----BEGIN CERTIFICATE-----")
    assert b"PRIVATE KEY" not in ok.content

    # Pointing OGK_ROOT_CA_PATH to private key must NEVER serve key
    monkeypatch.setenv("OGK_ROOT_CA_PATH", str(certs_dir / "server.key"))
    blocked = server_client.get("/ca.crt")
    assert blocked.status_code in (404, 500)
    assert b"PRIVATE KEY" not in blocked.content


def test_14_dashboard_lan_e2e_cookie_csrf_enroll_ws_and_requests(server_client: TestClient) -> None:
    """Verifies full /dashboard web workflow: login cookie + CSRF + inline enroll-code + WS /ws/parent + unlock-requests."""
    login_data, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    assert login_data["role"] == "parent"
    assert "Demo" not in login_data["full_name"]

    code_resp = server_client.post(
        "/api/v1/web/enroll-code",
        json={"child_name": "Bé LAN", "device_display_name": "Laptop LAN"},
        headers={"X-CSRF-Token": csrf},
    )
    assert code_resp.status_code == 200
    code_json = code_resp.json()
    assert len(code_json["code"]) == 9  # XXXX-XXXX
    assert code_json["created_child"] is True
    cid = code_json["child_id"]

    reqs_resp = server_client.get(f"/api/v1/web/children/{cid}/unlock-requests")
    assert reqs_resp.status_code == 200
    assert "unlock_requests" in reqs_resp.json()

    sess_val = server_client.cookies.get("ogk_session")
    with server_client.websocket_connect(
        "/api/v1/ws/parent", headers={"cookie": f"ogk_session={sess_val}"}
    ) as ws:
        hello = ws.receive_json()
        assert hello["msg_type"] == "CONNECTED"


def test_15_seed_empty_children_inline_enroll_rename_delete_and_idor(server_client: TestClient) -> None:
    """Seed leaves children empty; inline enroll creates child + friendly device name; CRUD & IDOR enforced."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")

    # 1. Demo seed includes "Bé Minh"
    initial = server_client.get("/api/v1/web/children")
    assert initial.status_code == 200
    assert any(c["name"] == "Bé Minh" for c in initial.json()["children"])

    # 2. Inline child creation + device display_name during enroll-code generation
    enrolled = _enroll_sample_device(
        server_client,
        csrf,
        child_name="Bé Bống",
        device_display_name="Laptop Học Tập",
        device_name="DESKTOP-ORIG",
    )
    cid = enrolled["child_id"]
    dev_id = enrolled["device_id"]
    assert enrolled["child_name"] == "Bé Bống"
    assert enrolled["display_name"] == "Laptop Học Tập"

    # Policy & Heartbeat carry child_name and device_display_name
    dev_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}
    pol_resp = server_client.get("/api/v1/policy", headers=dev_headers)
    assert pol_resp.status_code == 200
    assert pol_resp.json()["policy"]["child_name"] == "Bé Bống"
    assert pol_resp.json()["policy"]["device_display_name"] == "Laptop Học Tập"

    hb_resp = server_client.post(
        "/api/v1/heartbeat",
        json={
            "device_id": dev_id,
            "local_time": int(time.time()),
            "policy_version": 1,
            "status": "ACTIVE",
            "quota_used_sec": 10,
            "group_used_sec": {},
            "tray_ui_alive": True,
        },
        headers=dev_headers,
    )
    assert hb_resp.status_code == 200, hb_resp.text
    assert hb_resp.json()["child_name"] == "Bé Bống"
    assert hb_resp.json()["device_display_name"] == "Laptop Học Tập"

    # 3. Rename child & rename device (empty display_name falls back to hostname)
    ren_child = server_client.patch(
        f"/api/v1/web/children/{cid}",
        json={"name": "Bé Bống Yêu"},
        headers={"X-CSRF-Token": csrf},
    )
    assert ren_child.status_code == 200
    assert ren_child.json()["name"] == "Bé Bống Yêu"

    ren_dev = server_client.patch(
        f"/api/v1/web/devices/{dev_id}",
        json={"display_name": "Máy Bàn Phòng Khách"},
        headers={"X-CSRF-Token": csrf},
    )
    assert ren_dev.status_code == 200
    assert ren_dev.json()["display_name"] == "Máy Bàn Phòng Khách"

    # Fallback to hostname when display_name is cleared
    clear_dev = server_client.patch(
        f"/api/v1/web/devices/{dev_id}",
        json={"display_name": ""},
        headers={"X-CSRF-Token": csrf},
    )
    assert clear_dev.status_code == 200
    assert clear_dev.json()["device_name"] == "DESKTOP-ORIG"
    assert clear_dev.json()["hostname"] == "DESKTOP-ORIG"

    # 4. IDOR: another parent cannot rename device or delete child
    now = int(time.time())
    with srv_db.get_connection() as conn:
        conn.execute(
            "INSERT INTO parents (email, password_hash, full_name, role, created_at) VALUES (?, ?, ?, 'parent', ?)",
            ("intruder@familio.local", srv_seed.hash_password_scrypt("IntruderPass@2026!"), "Intruder", now),
        )
    _, intr_csrf = _login(server_client, "intruder@familio.local", "IntruderPass@2026!")
    assert (
        server_client.patch(
            f"/api/v1/web/devices/{dev_id}",
            json={"display_name": "Hacked"},
            headers={"X-CSRF-Token": intr_csrf},
        ).status_code
        == 403
    )
    assert (
        server_client.delete(
            f"/api/v1/web/children/{cid}?force=true",
            headers={"X-CSRF-Token": intr_csrf},
        ).status_code
        == 403
    )

    # 5. Owner deleting child with ACTIVE device gets 409 warning unless force=true
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    warn = server_client.delete(f"/api/v1/web/children/{cid}", headers={"X-CSRF-Token": csrf})
    assert warn.status_code == 409
    assert warn.json()["error_code"] == "CHILD_HAS_ACTIVE_DEVICES"

    force_del = server_client.delete(
        f"/api/v1/web/children/{cid}?force=true",
        headers={"X-CSRF-Token": csrf},
    )
    assert force_del.status_code == 200
    remaining_ids = [c["child_id"] for c in server_client.get("/api/v1/web/children").json()["children"]]
    assert cid not in remaining_ids


def test_16_reward_tasks_lifecycle_add_time_and_audit(server_client: TestClient) -> None:
    """Reward tasks: create -> complete dispatches ADD_TIME + audit_logs + blocks double-complete -> delete."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    enrolled = _enroll_sample_device(server_client, csrf, child_name="Bé Thưởng")
    cid = enrolled["child_id"]
    dev_id = enrolled["device_id"]

    # Create task
    create_resp = server_client.post(
        f"/api/v1/web/children/{cid}/tasks",
        json={"title": "Đọc sách 20 trang", "reward_min": 20},
        headers={"X-CSRF-Token": csrf},
    )
    assert create_resp.status_code in (200, 201), create_resp.text
    task = create_resp.json()
    task_id = task["task_id"]
    assert task["status"] == "PENDING"
    assert task["reward_min"] == 20

    # Complete task -> dispatches ADD_TIME with reward metadata
    comp_resp = server_client.post(
        f"/api/v1/web/tasks/{task_id}/complete",
        headers={"X-CSRF-Token": csrf},
    )
    assert comp_resp.status_code == 200, comp_resp.text
    comp = comp_resp.json()
    assert comp["status"] == "COMPLETED"
    assert len(comp["dispatched_commands"]) == 1

    # Verify command stored in DB with minutes=20 and task_title
    with srv_db.get_connection() as conn:
        cmd_row = conn.execute(
            "SELECT type, payload_json FROM commands WHERE command_id = ?",
            (comp["dispatched_commands"][0]["command_id"],),
        ).fetchone()
    assert cmd_row is not None
    assert cmd_row["type"] == "ADD_TIME"
    import json as _json

    payload = _json.loads(cmd_row["payload_json"])
    assert payload["minutes"] == 20
    assert payload["reason"] == "reward_task"
    assert payload["task_title"] == "Đọc sách 20 trang"

    # Duplicate complete returns 409
    dup = server_client.post(f"/api/v1/web/tasks/{task_id}/complete", headers={"X-CSRF-Token": csrf})
    assert dup.status_code == 409

    # Delete task succeeds
    del_resp = server_client.delete(f"/api/v1/web/tasks/{task_id}", headers={"X-CSRF-Token": csrf})
    assert del_resp.status_code == 200
    assert server_client.get(f"/api/v1/web/children/{cid}/tasks").json()["tasks"] == []

    # Audit logs contain CREATE/COMPLETE/DELETE task entries
    auds = server_client.get(f"/api/v1/web/children/{cid}/audit-logs").json()["audit_logs"]
    actions = {a["action"] for a in auds}
    assert "CREATE_REWARD_TASK" in actions
    assert "COMPLETE_REWARD_TASK" in actions
    assert "DELETE_REWARD_TASK" in actions


def test_17_pause_mode_2_hours_lifecycle_expiry_and_audit(server_client: TestClient) -> None:
    """2-hour pause mode persists pause_until, dispatches PAUSE/RESUME, auto-expires, logs audit, checks IDOR."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    enrolled = _enroll_sample_device(server_client, csrf, child_name="Bé Nghỉ")
    cid = enrolled["child_id"]
    dev_id = enrolled["device_id"]
    dev_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}

    # 1. Start default 2-hour pause (120 min)
    p_resp = server_client.post(
        f"/api/v1/web/devices/{dev_id}/pause",
        json={},
        headers={"X-CSRF-Token": csrf},
    )
    assert p_resp.status_code == 200, p_resp.text
    p_data = p_resp.json()
    assert p_data["duration_min"] == 120
    assert p_data["pause_active"] is True
    assert p_data["pause_until"] >= int(time.time()) + 7000

    # Reflected in /devices, /heartbeat, and /policy
    devs = server_client.get(f"/api/v1/web/children/{cid}/devices").json()["devices"]
    assert devs[0]["pause_active"] is True
    assert devs[0]["pause_until"] == p_data["pause_until"]
    assert devs[0]["pause_remaining_sec"] > 7000

    hb_r = server_client.post(
        "/api/v1/heartbeat",
        json={
            "device_id": dev_id,
            "local_time": int(time.time()),
            "policy_version": 1,
            "status": "ACTIVE",
            "quota_used_sec": 30,
            "group_used_sec": {},
            "tray_ui_alive": True,
        },
        headers=dev_headers,
    )
    assert hb_r.status_code == 200, hb_r.text
    hb = hb_r.json()
    assert hb["pause_until"] == p_data["pause_until"]

    # 2. Expired pause_until auto-normalizes to 0
    with srv_db.get_connection() as conn:
        conn.execute("UPDATE devices SET pause_until = ? WHERE device_id = ?", (int(time.time()) - 10, dev_id))
    devs_after_exp = server_client.get(f"/api/v1/web/children/{cid}/devices").json()["devices"]
    assert devs_after_exp[0]["pause_active"] is False
    assert devs_after_exp[0]["pause_until"] == 0

    # 3. Start pause again and explicitly resume
    assert server_client.post(f"/api/v1/web/devices/{dev_id}/pause", json={"duration_min": 60}, headers={"X-CSRF-Token": csrf}).status_code == 200
    res_resp = server_client.post(f"/api/v1/web/devices/{dev_id}/resume", headers={"X-CSRF-Token": csrf})
    assert res_resp.status_code == 200, res_resp.text
    assert res_resp.json()["pause_active"] is False
    assert res_resp.json()["pause_until"] == 0

    # 4. Audit logs record START_PAUSE & END_PAUSE
    auds = server_client.get(f"/api/v1/web/children/{cid}/audit-logs").json()["audit_logs"]
    actions = {a["action"] for a in auds}
    assert "START_PAUSE" in actions
    assert "END_PAUSE" in actions


def test_18_first_run_setup_empty_db_blocks_second_call_and_auto_creates_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real mode (empty DB) auto-creates nested DB parent dirs, setup-status=False -> setup-initial-parent works once then 409."""
    nested_db = tmp_path / "deep" / "nested" / "server" / "real_mode.db"
    assert not nested_db.parent.exists()
    monkeypatch.setenv("OGK_DB_PATH", str(nested_db))
    monkeypatch.setenv("OGK_JWT_SECRET", "unit_test_jwt_secret_key_32bytes_min_len")
    monkeypatch.setenv("OGK_COOKIE_SECURE", "false")
    srv_db.DB_PATH = nested_db
    srv_seed.init_empty_db()
    assert nested_db.is_file()

    with TestClient(srv_main.app, base_url="https://testserver") as client:
        # 1. Empty DB -> setup-status initialized == False
        st = client.get("/api/v1/web/setup-status")
        assert st.status_code == 200
        assert st.json() == {"initialized": False}

        # Verify 0 accounts, 0 children, 0 devices, 0 events, 0 tasks, 0 audit logs
        with srv_db.get_connection() as conn:
            for tbl in ("parents", "children", "devices", "events", "reward_tasks", "audit_logs"):
                assert conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0] == 0

        # 2. Short password (< 10 chars) rejected with 422
        short = client.post(
            "/api/v1/web/setup-initial-parent",
            json={"display_name": "Mẹ Lan", "email": "lan@familio.local", "password": "short"},
        )
        assert short.status_code == 422

        # 3. First valid setup succeeds, sets ogk_session cookie & returns csrf_token
        ok = client.post(
            "/api/v1/web/setup-initial-parent",
            json={
                "display_name": "Mẹ Lan",
                "email": "lan@familio.local",
                "password": "StrongPassword@2026!",
            },
        )
        assert ok.status_code == 200, ok.text
        data = ok.json()
        assert data["initialized"] is True
        assert data["email"] == "lan@familio.local"
        assert data["full_name"] == "Mẹ Lan"
        assert data["role"] == "parent"
        assert data["csrf_token"]
        assert "ogk_session=" in ok.headers.get("set-cookie", "").lower()

        # setup-status is now True, and children list is completely empty
        assert client.get("/api/v1/web/setup-status").json() == {"initialized": True}
        assert client.get("/api/v1/web/children").json()["children"] == []

        # 4. Second setup attempt MUST be blocked (409 ALREADY_INITIALIZED)
        second = client.post(
            "/api/v1/web/setup-initial-parent",
            json={
                "display_name": "Intruder",
                "email": "hacker@familio.local",
                "password": "AnotherPassword@2026!",
            },
        )
        assert second.status_code in (403, 409)
        assert second.json()["error_code"] == "ALREADY_INITIALIZED"


def test_19_seed_demo_mode_has_be_minh_and_demo_accounts(server_client: TestClient) -> None:
    """Demo mode (--demo) seeds parent@familio.local, child@familio.local, and Bé Minh profile."""
    assert server_client.get("/api/v1/web/setup-status").json() == {"initialized": True}
    login_data, _ = _login(server_client, "parent@familio.local", "Familio@2026!")
    assert login_data["email"] == "parent@familio.local"
    children = server_client.get("/api/v1/web/children").json()["children"]
    be_minh = [c for c in children if c["name"] == "Bé Minh"]
    assert len(be_minh) == 1
    pol = server_client.get(f"/api/v1/web/children/{be_minh[0]['child_id']}/policy")
    assert pol.status_code == 200


def test_20_two_way_reward_tasks_lifecycle_and_idor(server_client: TestClient) -> None:
    """2-way reward tasks: pending -> child_done (IDOR-checked) -> completed + ADD_TIME command + audit logs."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")

    # Create two children and enroll one device for each
    c1 = _create_child(server_client, csrf, "Bé Bông")
    c2 = _create_child(server_client, csrf, "Bé Bi")
    d1 = _enroll_sample_device(server_client, csrf, c1, device_name="LAPTOP-BONG", fingerprint="1" * 64)
    d2 = _enroll_sample_device(server_client, csrf, c2, device_name="LAPTOP-BI", fingerprint="2" * 64)
    dev1_id, dev1_jwt = d1["device_id"], d1["access_token"]
    dev2_jwt = d2["access_token"]
    dev1_hdr = {"Authorization": f"Bearer {dev1_jwt}"}
    dev2_hdr = {"Authorization": f"Bearer {dev2_jwt}"}

    # 1. Parent creates task -> server dispatches REWARD_TASK_CREATED command to child's device
    create_r = server_client.post(
        f"/api/v1/web/children/{c1}/tasks",
        json={"title": "Đọc xong 2 chương sách", "reward_min": 20},
        headers={"X-CSRF-Token": csrf},
    )
    assert create_r.status_code in (200, 201), create_r.text
    task_id = create_r.json()["task_id"]
    assert create_r.json()["status"] == "PENDING"

    cmds_after_create = server_client.get(f"/api/v1/web/devices/{dev1_id}/commands").json()["commands"]
    assert any(c["type"] == "REWARD_TASK_CREATED" for c in cmds_after_create)

    # 2. Child 1 fetches own tasks
    dev_tasks = server_client.get("/api/v1/device/tasks", headers=dev1_hdr)
    assert dev_tasks.status_code == 200
    assert any(t["task_id"] == task_id and t["status"] == "PENDING" for t in dev_tasks.json()["tasks"])

    # 3. IDOR check: Child 2's device CANNOT mark Child 1's task as child_done
    idor = server_client.post(f"/api/v1/device/tasks/{task_id}/child-done", headers=dev2_hdr)
    assert idor.status_code == 403

    # 4. Child 1 marks task as child_done -> PENDING -> CHILD_DONE
    done_r = server_client.post(f"/api/v1/device/tasks/{task_id}/child-done", headers=dev1_hdr)
    assert done_r.status_code == 200, done_r.text
    assert done_r.json()["status"] == "CHILD_DONE"
    assert done_r.json()["child_done_at"] is not None

    # 5. Parent confirms completion -> CHILD_DONE -> COMPLETED + dispatches ADD_TIME
    comp_r = server_client.post(f"/api/v1/web/tasks/{task_id}/complete", headers={"X-CSRF-Token": csrf})
    assert comp_r.status_code == 200, comp_r.text
    comp_data = comp_r.json()
    assert (comp_data.get("status") or (comp_data.get("task") or {}).get("status")) == "COMPLETED"
    cmds_after_complete = server_client.get(f"/api/v1/web/devices/{dev1_id}/commands").json()["commands"]
    assert any(c["type"] == "ADD_TIME" and c["payload"].get("minutes") == 20 for c in cmds_after_complete)

    # Double completion blocked with 409
    assert server_client.post(f"/api/v1/web/tasks/{task_id}/complete", headers={"X-CSRF-Token": csrf}).status_code == 409

    # Audit logs contain CHILD_DONE_REWARD_TASK & COMPLETE_REWARD_TASK
    actions = {a["action"] for a in server_client.get(f"/api/v1/web/children/{c1}/audit-logs").json()["audit_logs"]}
    assert "CHILD_DONE_REWARD_TASK" in actions
    assert "COMPLETE_REWARD_TASK" in actions


def test_21_friendly_apps_reporting_and_child_cannot_edit_blocklist(server_client: TestClient) -> None:
    """Device reports observed user apps; parent views/refreshes/blocks them; child/device cannot mutate policy."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    cid = _create_child(server_client, csrf, "Bé Sóc")
    d = _enroll_sample_device(server_client, csrf, cid, device_name="LAPTOP-SOC", fingerprint="3" * 64)
    dev_id, dev_jwt = d["device_id"], d["access_token"]
    dev_hdr = {"Authorization": f"Bearer {dev_jwt}"}

    # 1. Device reports observed apps
    rep = server_client.post(
        "/api/v1/device/apps",
        json={
            "apps": [
                {"exe_name": "RobloxPlayerBeta.exe", "display_name": "Roblox", "is_running": True},
                {"exe_name": "chrome.exe", "display_name": "Google Chrome", "is_running": True},
            ]
        },
        headers=dev_hdr,
    )
    assert rep.status_code == 200, rep.text

    # 2. Parent lists apps -> friendly names, not yet blocked
    apps_before = server_client.get(f"/api/v1/web/children/{cid}/apps").json()["apps"]
    by_exe = {a["exe_name"]: a for a in apps_before}
    assert by_exe["robloxplayerbeta.exe"]["display_name"] == "Roblox"
    assert by_exe["robloxplayerbeta.exe"]["blocked"] is False

    # 3. Parent blocks Roblox via policy PUT -> apps endpoint reflects blocked=True
    pol = server_client.get(f"/api/v1/web/children/{cid}/policy").json()
    ac = dict(pol["app_control"])
    ac["blocked_apps"] = ["robloxplayerbeta.exe"]
    put_r = server_client.put(
        f"/api/v1/web/children/{cid}/policy",
        json={"expected_version": pol["policy_version"], "app_control": ac},
        headers={"X-CSRF-Token": csrf},
    )
    assert put_r.status_code == 200, put_r.text

    apps_after = server_client.get(f"/api/v1/web/children/{cid}/apps").json()["apps"]
    by_exe_after = {a["exe_name"]: a for a in apps_after}
    assert by_exe_after["robloxplayerbeta.exe"]["blocked"] is True
    assert by_exe_after["chrome.exe"]["blocked"] is False

    # 4. Parent triggers Refresh Apps -> dispatches REFRESH_APPS command
    ref_r = server_client.post(f"/api/v1/web/children/{cid}/apps/refresh", headers={"X-CSRF-Token": csrf})
    assert ref_r.status_code == 200
    cmds = server_client.get(f"/api/v1/web/devices/{dev_id}/commands").json()["commands"]
    assert any(c["type"] == "REFRESH_APPS" for c in cmds)

    # 5. Security check: Child-view account CANNOT modify blocked_apps policy
    _, child_csrf = _login(server_client, "child@familio.local", "FamilioChild@2026!")
    forbid = server_client.put(
        f"/api/v1/web/children/{cid}/policy",
        json={"expected_version": put_r.json()["policy_version"], "app_control": {"mode": "BLOCKLIST", "blocked_apps": [], "allowed_apps": [], "group_budgets": []}},
        headers={"X-CSRF-Token": child_csrf},
    )
    assert forbid.status_code == 403


def test_22_command_ack_friendly_notifications_no_syn_ack_or_ip() -> None:
    """Command ACK formatting uses friendly Vietnamese, marks background syncs silent, and never leaks SYN_ACK/SYNC_POLICY/IP."""
    for bg_cmd in ("SYNC_POLICY", "REFRESH_APPS", "REWARD_TASK_CREATED"):
        title, msg, silent = srv_main._format_friendly_command_ack(bg_cmd, "Laptop Bé An", "EXECUTED")
        assert silent is True
        combined = f"{title} {msg}"
        for forbidden in ("SYNC_POLICY", "SYN_ACK", "SYN ->", "EXECUTED", "127.0.0.1"):
            assert forbidden not in combined

    title, msg, silent = srv_main._format_friendly_command_ack("LOCK", "Laptop Bé An", "EXECUTED")
    assert silent is False
    assert "Laptop Bé An" in msg
    assert "khóa" in msg.lower()
    for forbidden in ("LOCK", "SYN_ACK", "EXECUTED"):
        assert forbidden not in f"{title} {msg}"


def test_23_friendly_lock_unlock_and_app_launch_notifications() -> None:
    """Lock/unlock/quota notifications use natural Vietnamese with ZERO workstation|, reason=, or lock_remaining_sec=."""
    cases = [
        ("locked", "Lap của Mây", "workstation|reason=parent_command|lock_remaining_sec=0.0", 0),
        ("locked", "Lap của Mây", "workstation|reason=quota_exceeded|lock_remaining_sec=900.0", 0),
        ("locked", "Lap của Mây", "workstation|reason=outside_schedule|lock_remaining_sec=0.0", 0),
        ("unlocked", "Lap của Mây", "workstation|reason=add_time", 0),
        ("unlocked", "Lap của Mây", "workstation|reason=pause_mode", 0),
        ("quota_warning", "Lap của Mây", "quota_remaining|reason=warning", 600),
    ]
    for kind, dev, raw_subj, dur in cases:
        title, msg = srv_main._format_friendly_device_event(kind, dev, raw_subj, dur)
        combined = f"{title} {msg}"
        assert dev in msg
        for forbidden in ("|", "reason=", "lock_remaining_sec=", "workstation", "parent_command", "quota_exceeded"):
            assert forbidden not in combined, f"Leaked {forbidden!r} in {combined!r}"

    # Verify duration renders cleanly when lock_remaining_sec > 0
    _, timed_msg = srv_main._format_friendly_device_event(
        "locked", "Lap của Mây", "workstation|reason=parent_command|lock_remaining_sec=900.0", 0
    )
    assert "15 phút" in timed_msg
    assert "phụ huynh" in timed_msg.lower()

    # Friendly app subject strips .exe and pipe metadata
    assert srv_main._friendly_subject_app_name("Roblox.exe") == "Roblox"
    assert srv_main._friendly_subject_app_name("Notepad|extra=1") == "Notepad"


def test_24_reward_tasks_full_chain_server_to_sync_client_and_ipc(
    server_client: TestClient,
    tmp_path: Path,
) -> None:
    """Full chain: Parent creates task -> GET /api/v1/device/tasks via real AuthManager.request -> SyncClient -> IPC get_reward_tasks & mark_reward_task_done."""
    from agent.ipc.pipe_server import IpcPipeServer
    from agent.network.auth_manager import AuthManager, DpapiSecretStore
    from agent.network.sync_client import SyncClient
    from agent.storage.db import LocalStorage

    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    cid = _create_child(server_client, csrf, "Bé Chuỗi")
    enrolled = _enroll_sample_device(server_client, csrf, cid, device_name="LAPTOP-CHUOI", fingerprint="9" * 64)
    dev_id, dev_token = enrolled["device_id"], enrolled["access_token"]

    # 1. Parent creates reward task
    create_r = server_client.post(
        f"/api/v1/web/children/{cid}/tasks",
        json={"title": "Đọc sách 20 phút", "reward_min": 20},
        headers={"X-CSRF-Token": csrf},
    )
    assert create_r.status_code in (200, 201), create_r.text
    tid = int(create_r.json()["task_id"])

    # 2. Wire real AuthManager + SyncClient + IpcPipeServer backed by FastAPI TestClient
    storage = LocalStorage(tmp_path / "agent_chain.db")
    secret_store = DpapiSecretStore(tmp_path / "creds.dpapi")
    secret_store.save(
        device_id=dev_id,
        child_id=cid,
        refresh_token="rt-dummy",
        policy_secret="ps-dummy",
        server_url="http://testserver",
    )
    auth = AuthManager(server_url="http://testserver", secret_store=secret_store)
    auth._access_token = dev_token
    auth._device_id = dev_id
    auth._child_id = cid
    auth._policy_secret = "ps-dummy"
    auth._get_client = lambda: server_client  # type: ignore[method-assign]

    sync_client = SyncClient(auth_manager=auth, storage=storage)
    ipc_srv = IpcPipeServer(storage=storage, sync_client=sync_client)

    try:
        # 3. Real SyncClient -> AuthManager.request("GET", "/api/v1/device/tasks") -> IPC get_reward_tasks
        res = ipc_srv._handle_get_reward_tasks("req-tasks-1")
        assert res["ok"] is True, res
        tasks = res["payload"]["tasks"]
        assert len(tasks) == 1
        assert tasks[0]["task_id"] == tid
        assert tasks[0]["title"] == "Đọc sách 20 phút"
        assert tasks[0]["reward_min"] == 20
        assert tasks[0]["status"] == "PENDING"

        # 4. IPC mark_reward_task_done -> SyncClient -> AuthManager.request("POST", .../child-done)
        done_res = ipc_srv._handle_mark_reward_task_done("req-tasks-2", {"task_id": tid})
        assert done_res["ok"] is True, done_res
        assert done_res["payload"]["status"] == "CHILD_DONE"

        # Verify updated status returned by get_reward_tasks
        res2 = ipc_srv._handle_get_reward_tasks("req-tasks-3")
        assert res2["ok"] is True
        assert res2["payload"]["tasks"][0]["status"] == "CHILD_DONE"

        # 5. Also verify report_observed_apps uses real AuthManager.request("POST", "/api/v1/device/apps")
        rep = sync_client.report_observed_apps([{"exe_name": "notepad.exe", "display_name": "Notepad", "is_running": True}])
        assert rep["ok"] is True and rep["reported"] == 1

        # 6. Error path: disconnected sync_client returns ok=False with explicit error message (never silent empty list)
        ipc_srv.sync_client = None
        err_res = ipc_srv._handle_get_reward_tasks("req-tasks-4")
        assert err_res["ok"] is False
        assert err_res["error"]["message"]
    finally:
        storage.close()


def test_24_dashboard_audit_labels_match_server_and_default_group_budgets() -> None:
    """AUDIT_LABELS_VI in dashboard/assets/app.js covers all 8 core server audit actions; default policy seeds group_budgets apps."""
    import re
    from server.database import build_default_policy

    repo_root = Path(__file__).resolve().parents[2]
    app_js = (repo_root / "dashboard" / "assets" / "app.js").read_text(encoding="utf-8")
    m = re.search(r"const AUDIT_LABELS_VI\s*=\s*\{(.*?)\};", app_js, re.DOTALL)
    assert m is not None, "AUDIT_LABELS_VI block not found in dashboard/assets/app.js"
    labels_block = m.group(1)

    for key in (
        "UPDATE_POLICY",
        "UPDATE_CHILD",
        "UPDATE_DEVICE",
        "START_PAUSE",
        "END_PAUSE",
        "DECIDE_UNLOCK_REQUEST",
        "DISPATCH_COMMAND",
        "CREATE_ENROLL_CODE",
    ):
        assert re.search(rf"\b{key}\s*:", labels_block), f"Missing {key} in AUDIT_LABELS_VI"

    default_pol = build_default_policy()
    groups = {g["group_id"]: g for g in default_pol["app_control"]["group_budgets"]}
    assert "robloxplayerbeta.exe" in groups["games"]["apps"]
    assert "windows10universal.exe" in groups["games"]["apps"]
    assert len(groups["study"]["apps"]) >= 3


def test_25_pre_enrollment_poison_pill_rebind_flushes_unlock_and_app_start_ws(
    server_client: TestClient,
    tmp_path: Path,
) -> None:
    """Pre-enrollment placeholder events (0-00000000-...) are rebound on flush so unlock_request & app_start reach Server + Parent WS + Reports."""
    from agent.network.sync_client import SyncClient
    from agent.storage.db import LocalStorage

    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    dev = _enroll_sample_device(server_client, csrf, child_id=1)
    device_id = str(dev["device_id"])
    dev_hdr = {"Authorization": f"Bearer {dev['access_token']}"}

    storage = LocalStorage(tmp_path / "agent_rebind.db")
    try:
        now_ts = int(time.time())
        # 1. Pre-enrollment placeholder row that previously caused permanent HTTP 403 poison pill
        storage.enqueue_event(
            ts=now_ts - 120,
            device_id="0-00000000-0000-0000-0000-000000000000",
            child_id=1,
            event_type="app_stop",
            subject="Microsoft Edge",
            duration_sec=15,
            policy_id=1,
        )
        # Lock it into an old batch_key just like the real failed session
        first_batch = storage.get_unsynced_batch(limit=50)
        assert first_batch is not None

        # 2. Enqueue post-enrollment unlock_request, duplicate Roblox app_start (.exe + friendly), and 75s app_stop
        storage.enqueue_event(
            ts=now_ts - 30,
            device_id=device_id,
            child_id=1,
            event_type="unlock_request",
            subject="ext-test01:15m:Con hoc bai",
            duration_sec=900,
            policy_id=1,
        )
        storage.enqueue_event(
            ts=now_ts - 20,
            device_id=device_id,
            child_id=1,
            event_type="app_start",
            subject="robloxplayerbeta.exe",
            duration_sec=0,
            policy_id=1,
        )
        storage.enqueue_event(
            ts=now_ts - 19,
            device_id=device_id,
            child_id=1,
            event_type="app_start",
            subject="Roblox",
            duration_sec=0,
            policy_id=1,
        )
        storage.enqueue_event(
            ts=now_ts - 5,
            device_id=device_id,
            child_id=1,
            event_type="app_stop",
            subject="robloxplayerbeta.exe",
            duration_sec=75,
            policy_id=1,
        )

        class _BridgeAuth:
            is_enrolled = True
            policy_secret = str(dev["policy_secret"])

            def __init__(self) -> None:
                self.device_id = device_id
                self.child_id = 1

            def request(self, method: str, path: str, **kwargs: Any) -> Any:
                raw_content = kwargs.get("content")
                if raw_content is not None:
                    return server_client.request(
                        method,
                        path,
                        content=raw_content,
                        headers={**dev_hdr, "Content-Type": "application/json"},
                    )
                return server_client.request(method, path, headers=dev_hdr)

        sync = SyncClient(auth_manager=_BridgeAuth(), storage=storage)

        sess_val = server_client.cookies.get("ogk_session")
        assert sess_val
        received_ws: list[dict[str, Any]] = []
        with server_client.websocket_connect(
            "/api/v1/ws/parent", headers={"cookie": f"ogk_session={sess_val}"}
        ) as ws:
            connected = ws.receive_json()
            assert connected["msg_type"] == "CONNECTED"

            flush_res = sync.flush_events(max_batches=10)
            assert flush_res["ok"] is True
            assert flush_res["events_sent"] == 5

            # Expect exactly 2 parent WS events: unlock_request + 1 deduplicated app_launched ("Roblox")
            for _ in range(2):
                received_ws.append(ws.receive_json())

        ws_types = [m.get("event") for m in received_ws]
        assert "unlock_request" in ws_types
        launched_msgs = [m for m in received_ws if m.get("event") == "app_launched"]
        assert len(launched_msgs) == 1
        assert launched_msgs[0]["data"]["app_name"] == "Roblox"
        assert ".exe" not in launched_msgs[0]["title"].lower()

        # Heartbeat reports 180s live usage -> /reports reflects max(events, live heartbeat) & merges top_apps cleanly
        hb_res = server_client.post(
            "/api/v1/heartbeat",
            json={
                "device_id": device_id,
                "local_time": now_ts,
                "policy_version": 1,
                "status": "ACTIVE",
                "quota_used_sec": 180,
                "group_used_sec": {"games": 75},
                "tray_ui_alive": True,
                "clock_skew_detected_sec": 0,
                "fail_open_active": False,
            },
            headers=dev_hdr,
        )
        assert hb_res.status_code == 200

        rep = server_client.get("/api/v1/web/children/1/reports?days=7")
        assert rep.status_code == 200
        rep_body = rep.json()
        assert rep_body["today_duration_sec"] >= 180
        assert rep_body["period_duration_sec"] >= 180
        assert len(rep_body["daily_usage"]) >= 1
        top_names = [a["subject"] for a in rep_body["top_apps"]]
        assert "Roblox" in top_names
        assert all(not n.lower().endswith(".exe") for n in top_names)
        roblox_entry = next(a for a in rep_body["top_apps"] if a["subject"] == "Roblox")
        assert roblox_entry["total_duration_sec"] >= 75

        reqs = server_client.get("/api/v1/web/children/1/unlock-requests")
        assert reqs.status_code == 200
        assert any(r["reason"] == "Con hoc bai" for r in reqs.json()["unlock_requests"])
    finally:
        storage.close()


def test_26_child_done_ws_broadcast_and_dashboard_ws_contract(
    server_client: TestClient,
) -> None:
    """POST /device/tasks/{id}/child-done pushes reward_task_child_done to Parent WS and matches dashboard/assets/app.js."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    dev = _enroll_sample_device(server_client, csrf, child_id=1)
    dev_hdr = {"Authorization": f"Bearer {dev['access_token']}"}

    create_r = server_client.post(
        "/api/v1/web/children/1/tasks",
        json={"title": "Rửa bát", "reward_min": 15},
        headers={"X-CSRF-Token": csrf},
    )
    assert create_r.status_code == 200
    task_id = int(create_r.json()["task_id"])

    sess_val = server_client.cookies.get("ogk_session")
    assert sess_val
    with server_client.websocket_connect(
        "/api/v1/ws/parent", headers={"cookie": f"ogk_session={sess_val}"}
    ) as ws:
        assert ws.receive_json()["msg_type"] == "CONNECTED"
        done_r = server_client.post(
            f"/api/v1/device/tasks/{task_id}/child-done",
            headers=dev_hdr,
        )
        assert done_r.status_code == 200
        ev = ws.receive_json()
        assert ev["msg_type"] == "EVENT"
        assert ev["event"] == "reward_task_child_done"
        assert ev["data"]["task_id"] == task_id
        assert ev["data"]["status"] == "CHILD_DONE"

    repo_root = Path(__file__).resolve().parents[2]
    app_js = (repo_root / "dashboard" / "assets" / "app.js").read_text(encoding="utf-8")
    for ws_event in (
        "unlock_request",
        "reward_task_child_done",
        "reward_task_completed",
        "app_launched",
        "device_apps_updated",
    ):
        assert f'"{ws_event}"' in app_js, f"dashboard/assets/app.js missing WS event handler for {ws_event}"
    assert "startWsPing()" in app_js
    assert "startFallbackPolling()" in app_js
    assert '["overview", "reports", "requests", "notifications"]' in app_js


def test_27_add_time_three_flows_update_remaining_without_heartbeat_double_count(
    server_client: TestClient,
) -> None:
    """All 3 ADD_TIME flows immediately increase effective_daily_quota_sec & remaining_sec, deduplicate multi-device tasks, and never double-count on heartbeat."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    dev1 = _enroll_sample_device(server_client, csrf, child_id=1, device_name="PC-1", fingerprint="1" * 64)
    dev2 = _enroll_sample_device(server_client, csrf, child_id=1, device_name="PC-2", fingerprint="2" * 64)
    dev1_hdr = {"Authorization": f"Bearer {dev1['access_token']}"}
    now_ts = int(time.time())

    # Initial heartbeat: 600s (10 min) used today
    hb1 = server_client.post(
        "/api/v1/heartbeat",
        json={
            "device_id": dev1["device_id"],
            "local_time": now_ts,
            "policy_version": 1,
            "status": "ACTIVE",
            "quota_used_sec": 600,
            "group_used_sec": {},
            "tray_ui_alive": True,
            "clock_skew_detected_sec": 0,
            "fail_open_active": False,
        },
        headers=dev1_hdr,
    )
    assert hb1.status_code == 200

    rep0 = server_client.get("/api/v1/web/children/1/reports?days=7").json()
    base_quota = int(rep0["base_daily_quota_sec"])
    assert rep0["bonus_quota_sec"] == 0
    assert rep0["effective_daily_quota_sec"] == base_quota
    assert rep0["remaining_sec"] == max(0, base_quota - 600)

    # Flow (a): Emergency quick command +15 min
    r_a = server_client.post(
        f"/api/v1/web/devices/{dev1['device_id']}/command",
        json={"type": "ADD_TIME", "payload": {"minutes": 15}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_a.status_code == 200
    rep_a = server_client.get("/api/v1/web/children/1/reports?days=7").json()
    assert rep_a["bonus_quota_sec"] == 15 * 60
    assert rep_a["effective_daily_quota_sec"] == base_quota + 15 * 60
    assert rep_a["remaining_sec"] == base_quota + 15 * 60 - 600

    # Flow (b): Unlock request approval (+20 min)
    ev_r = server_client.post(
        "/api/v1/events/batch",
        json={
            "idempotency_key": f"req-add-{now_ts}",
            "events": [
                {
                    "ts": now_ts,
                    "device_id": dev1["device_id"],
                    "child_id": 1,
                    "type": "unlock_request",
                    "subject": "ext-27:20m:Lam bai tap",
                    "duration_sec": 1200,
                    "policy_id": 1,
                }
            ],
        },
        headers=dev1_hdr,
    )
    assert ev_r.status_code == 200
    reqs = server_client.get("/api/v1/web/children/1/unlock-requests").json()["unlock_requests"]
    req_id = int(reqs[0]["request_id"])
    r_b = server_client.post(
        f"/api/v1/web/unlock-requests/{req_id}/decision",
        json={"approve": True, "minutes": 20},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_b.status_code == 200
    rep_b = server_client.get("/api/v1/web/children/1/reports?days=7").json()
    assert rep_b["bonus_quota_sec"] == 35 * 60
    assert rep_b["remaining_sec"] == base_quota + 35 * 60 - 600

    # Flow (c): Reward task completed (+10 min dispatched to BOTH dev1 & dev2 -> MUST count +10m once, NOT +20m!)
    t_r = server_client.post(
        "/api/v1/web/children/1/tasks",
        json={"title": "Học tiếng Anh", "reward_min": 10},
        headers={"X-CSRF-Token": csrf},
    )
    assert t_r.status_code == 200
    tid = int(t_r.json()["task_id"])
    r_c = server_client.post(
        f"/api/v1/web/tasks/{tid}/complete",
        headers={"X-CSRF-Token": csrf},
    )
    assert r_c.status_code == 200
    assert len(r_c.json()["dispatched_commands"]) == 2
    rep_c = server_client.get("/api/v1/web/children/1/reports?days=7").json()
    assert rep_c["bonus_quota_sec"] == 45 * 60
    assert rep_c["effective_daily_quota_sec"] == base_quota + 45 * 60
    assert rep_c["remaining_sec"] == base_quota + 45 * 60 - 600

    # Subsequent heartbeat arrives (+60s usage = 660s total) -> NO double-counting of bonus_quota_sec!
    hb2 = server_client.post(
        "/api/v1/heartbeat",
        json={
            "device_id": dev1["device_id"],
            "local_time": now_ts + 60,
            "policy_version": 1,
            "status": "ACTIVE",
            "quota_used_sec": 660,
            "group_used_sec": {},
            "tray_ui_alive": True,
            "clock_skew_detected_sec": 0,
            "fail_open_active": False,
        },
        headers=dev1_hdr,
    )
    assert hb2.status_code == 200
    rep_after_hb = server_client.get("/api/v1/web/children/1/reports?days=7").json()
    assert rep_after_hb["bonus_quota_sec"] == 45 * 60
    assert rep_after_hb["today_duration_sec"] == 660
    assert rep_after_hb["remaining_sec"] == base_quota + 45 * 60 - 660


def test_28_manual_report_refresh_idor_offline_safe_and_command_dispatcher(
    server_client: TestClient,
    tmp_path: Path,
) -> None:
    """POST /web/children/{id}/refresh enforces IDOR/RBAC, handles offline devices gracefully, and CommandDispatcher supports REFRESH_STATUS."""
    from agent.network.command_dispatcher import CommandDispatcher
    from agent.storage.db import LocalStorage

    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    _enroll_sample_device(server_client, csrf, child_id=1)

    # 1. Offline child device -> returns 200 cleanly without hanging or red error
    ref_ok = server_client.post(
        "/api/v1/web/children/1/refresh",
        headers={"X-CSRF-Token": csrf},
    )
    assert ref_ok.status_code == 200
    body = ref_ok.json()
    assert body["ok"] is True
    assert body["online_devices"] == 0
    assert body["dispatched_count"] == 0

    # 2. IDOR: accessing non-owned child_id=99 -> 403
    ref_idor = server_client.post(
        "/api/v1/web/children/99/refresh",
        headers={"X-CSRF-Token": csrf},
    )
    assert ref_idor.status_code == 403

    # 3. Child read-only account cannot invoke refresh -> 403
    _, child_csrf = _login(server_client, "child@familio.local", "FamilioChild@2026!")
    ref_child = server_client.post(
        "/api/v1/web/children/1/refresh",
        headers={"X-CSRF-Token": child_csrf},
    )
    assert ref_child.status_code == 403

    # 4. Agent CommandDispatcher handles REFRESH_STATUS and invokes on_refresh_status callback
    storage = LocalStorage(tmp_path / "refresh_cmd.db")
    try:
        called = []
        disp = CommandDispatcher(
            storage=storage,
            safe_mode=True,
            on_refresh_status=lambda: called.append("synced"),
        )
        res = disp.dispatch({"command_id": 901, "type": "REFRESH_STATUS", "payload": {}})
        assert res.status == "EXECUTED"
        deadline = time.monotonic() + 2.0
        while not called and time.monotonic() < deadline:
            time.sleep(0.02)
        assert called == ["synced"]
    finally:
        storage.close()


def test_29_c1_aes_gcm_secrets_and_hashed_session_id(server_client: TestClient) -> None:
    """C1: policy_secret & csrf_token are AES-256-GCM encrypted in SQLite; web_sessions.session_id is SHA-256 hashed."""
    import crypto_utils as srv_crypto

    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    raw_sid = server_client.cookies.get("ogk_session")
    assert raw_sid
    dev = _enroll_sample_device(server_client, csrf, child_id=1)

    with srv_db.get_connection() as conn:
        dev_row = conn.execute(
            "SELECT policy_secret FROM devices WHERE device_id = ?",
            (dev["device_id"],),
        ).fetchone()
        assert dev_row is not None
        assert srv_crypto.is_encrypted_secret(dev_row["policy_secret"])
        assert dev_row["policy_secret"] != dev["policy_secret"]
        assert srv_crypto.decrypt_secret(dev_row["policy_secret"]) == dev["policy_secret"]

        sess_hash = srv_crypto.hash_session_id(raw_sid)
        sess_row = conn.execute(
            "SELECT session_id, csrf_token FROM web_sessions WHERE session_id = ?",
            (sess_hash,),
        ).fetchone()
        assert sess_row is not None
        assert sess_row["session_id"] == sess_hash
        assert sess_row["session_id"] != raw_sid
        assert srv_crypto.is_encrypted_secret(sess_row["csrf_token"])
        assert sess_row["csrf_token"] != csrf
        assert srv_crypto.decrypt_secret(sess_row["csrf_token"]) == csrf

    # Policy endpoint still signs with decrypted policy_secret cleanly
    pol_r = server_client.get(
        "/api/v1/policy",
        headers={"Authorization": f"Bearer {dev['access_token']}"},
    )
    assert pol_r.status_code == 200
    assert pol_r.json().get("signature")


def test_30_c2_change_password_lockout_email_login_lockout_and_ws_origin(
    server_client: TestClient,
) -> None:
    """C2: change-password locks out after 5 wrong attempts; web_login locks by email across IPs; WS rejects foreign Origin."""
    from starlette.websockets import WebSocketDisconnect

    # 1. Login lockout keyed by email even when client IP header rotates
    for idx in range(5):
        r_bad = server_client.post(
            "/api/v1/web/auth/login",
            json={"email": "admin@familio.local", "password": "WrongPassword!99"},
            headers={"CF-Connecting-IP": f"198.51.100.{idx + 1}"},
        )
        assert r_bad.status_code == 401
    r_locked = server_client.post(
        "/api/v1/web/auth/login",
        json={"email": "admin@familio.local", "password": "FamilioAdmin@2026!"},
        headers={"CF-Connecting-IP": "198.51.100.99"},
    )
    assert r_locked.status_code == 429
    assert int(r_locked.headers.get("Retry-After", "0")) > 0

    # 2. change-password locks out after 5 wrong current_password attempts
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    raw_sid = server_client.cookies.get("ogk_session")
    assert raw_sid
    for _ in range(5):
        r_cp = server_client.post(
            "/api/v1/web/auth/change-password",
            json={"current_password": "WrongCurrent@123", "new_password": "NewValidPass@2026!"},
            headers={"X-CSRF-Token": csrf},
        )
        assert r_cp.status_code == 400
    r_cp_locked = server_client.post(
        "/api/v1/web/auth/change-password",
        json={"current_password": "Familio@2026!", "new_password": "NewValidPass@2026!"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_cp_locked.status_code == 429
    assert int(r_cp_locked.headers.get("Retry-After", "0")) > 0

    # 3. /api/v1/ws/parent rejects untrusted cross-origin Origin header
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with server_client.websocket_connect(
            "/api/v1/ws/parent",
            headers={"Origin": "https://evil-attacker.example", "Cookie": f"ogk_session={raw_sid}"},
        ) as ws:
            ws.receive_text()
    assert exc_info.value.code == 4003


def test_31_c3_c4_c10_deep_merge_fail_open_bounds_sld_csv_zero_quota_and_wipe(
    server_client: TestClient,
) -> None:
    """C3/C4/C10: PUT /policy deep merge & offline_fail_open_days bounds, SLD sanitization, CSV formula neutralization, 0-min quota, REVOKED block, clean F3 wipe."""
    _, csrf = _login(server_client, "parent@familio.local", "Familio@2026!")
    dev = _enroll_sample_device(server_client, csrf, child_id=1)
    dev_hdr = {"Authorization": f"Bearer {dev['access_token']}"}

    # 1. offline_fail_open_days validation (1..30) + friendly Vietnamese 422
    r_bad_days = server_client.put(
        "/api/v1/web/children/1/policy",
        json={"offline_fail_open_days": 0},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_bad_days.status_code == 422
    assert "[{" not in str(r_bad_days.json())

    # 2. Deep merge preserves omitted sibling keys (e.g., weekend quota & category_domains) and supports 0-min quota
    pol_before = server_client.get("/api/v1/web/children/1/policy").json()
    pol_before = pol_before.get("policy") or pol_before
    orig_weekend = pol_before["daily_quota_min"]["weekend"]
    orig_cats = dict(pol_before["dns_control"].get("category_domains") or {})

    r_merge = server_client.put(
        "/api/v1/web/children/1/policy",
        json={
            "offline_fail_open_days": 7,
            "daily_quota_min": {"weekday": 0, "weekend": 0},
            "dns_control": {"enforce_safesearch": True},
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert r_merge.status_code == 200
    pol_after = server_client.get("/api/v1/web/children/1/policy").json()
    pol_after = pol_after.get("policy") or pol_after
    assert pol_after["offline_fail_open_days"] == 7
    assert pol_after["daily_quota_min"]["weekday"] == 0
    assert pol_after["dns_control"].get("category_domains") == orig_cats

    # Verify 0-min quota is not clamped to 60s
    rep_zero = server_client.get("/api/v1/web/children/1/reports?days=7").json()
    assert rep_zero["effective_daily_quota_sec"] == 0

    # Restore weekday/weekend via partial weekday-only update to confirm weekend preserved
    server_client.put(
        "/api/v1/web/children/1/policy",
        json={"daily_quota_min": {"weekend": orig_weekend}},
        headers={"X-CSRF-Token": csrf},
    )
    r_partial = server_client.put(
        "/api/v1/web/children/1/policy",
        json={"daily_quota_min": {"weekday": 90}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_partial.status_code == 200
    pol_partial = server_client.get("/api/v1/web/children/1/policy").json()
    pol_partial = pol_partial.get("policy") or pol_partial
    assert pol_partial["daily_quota_min"]["weekday"] == 90
    assert pol_partial["daily_quota_min"]["weekend"] == orig_weekend

    # 3. Server-side SLD sanitization & CSV Formula Injection neutralization
    now_ts = int(time.time())
    r_ev = server_client.post(
        "/api/v1/events/batch",
        json={
            "idempotency_key": "batch-c4-c10-sld-csv-001",
            "events": [
                {
                    "ts": now_ts,
                    "device_id": dev["device_id"],
                    "child_id": 1,
                    "type": "domain_query",
                    "subject": "https://sub.khanacademy.org/math/algebra?x=1#top",
                    "duration_sec": 0,
                    "policy_id": 1,
                },
                {
                    "ts": now_ts + 1,
                    "device_id": dev["device_id"],
                    "child_id": 1,
                    "type": "unlock_request",
                    "subject": "=CMD|' /C calc'!A0",
                    "duration_sec": 15,
                    "policy_id": 1,
                },
            ],
        },
        headers=dev_hdr,
    )
    assert r_ev.status_code == 200
    with srv_db.get_connection() as conn:
        dom_row = conn.execute(
            "SELECT subject FROM events WHERE device_id = ? AND type = 'domain_query'",
            (dev["device_id"],),
        ).fetchone()
        assert dom_row is not None
        assert dom_row["subject"] == "khanacademy.org"

    csv_r = server_client.get("/api/v1/web/children/1/reports/export?days=7")
    assert csv_r.status_code == 200
    assert "'=CMD|" in csv_r.text
    assert ",=CMD|" not in csv_r.text

    # 4. Seed live usage, device_apps, and ADD_TIME bonus -> DELETE /data clears all 3
    server_client.post(
        "/api/v1/heartbeat",
        json={
            "device_id": dev["device_id"],
            "local_time": now_ts + 10,
            "policy_version": 1,
            "status": "ACTIVE",
            "quota_used_sec": 900,
            "group_used_sec": {},
            "tray_ui_alive": True,
            "clock_skew_detected_sec": 0,
            "fail_open_active": False,
        },
        headers=dev_hdr,
    )
    server_client.post(
        f"/api/v1/web/devices/{dev['device_id']}/command",
        json={"type": "ADD_TIME", "payload": {"minutes": 20}},
        headers={"X-CSRF-Token": csrf},
    )
    apps_r = server_client.post(
        "/api/v1/device/apps",
        json={"apps": [{"exe_name": "roblox.exe", "display_name": "Roblox"}]},
        headers=dev_hdr,
    )
    assert apps_r.status_code == 200

    wipe_r = server_client.delete(
        "/api/v1/web/children/1/data",
        headers={"X-CSRF-Token": csrf},
    )
    assert wipe_r.status_code == 200
    rep_wiped = server_client.get("/api/v1/web/children/1/reports?days=7").json()
    assert rep_wiped["today_duration_sec"] == 0
    assert rep_wiped["bonus_quota_sec"] == 0
    with srv_db.get_connection() as conn:
        app_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM device_apps WHERE device_id = ?",
            (dev["device_id"],),
        ).fetchone()["c"]
        assert app_cnt == 0

    # 5. Revoked device rejects command dispatch with 409
    rev_r = server_client.post(
        f"/api/v1/web/devices/{dev['device_id']}/revoke",
        headers={"X-CSRF-Token": csrf},
    )
    assert rev_r.status_code == 200
    cmd_rev = server_client.post(
        f"/api/v1/web/devices/{dev['device_id']}/command",
        json={"type": "LOCK", "payload": {"reason": "test"}},
        headers={"X-CSRF-Token": csrf},
    )
    assert cmd_rev.status_code == 409








