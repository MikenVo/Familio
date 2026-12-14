"""Contract & Qt tests for Parentio HttpClient (/api/v1/web/* Cookie + CSRF + Retry-After + F3)."""

from __future__ import annotations

import json
import os
import time
import unittest
from unittest.mock import patch

import httpx

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication

from parent_ui.api.http_client import HttpClient
from parent_ui.api.remote_demo import CommandStatus, RequestStatus
from parent_ui.models import ApiError, DeviceStatus
from parent_ui.resources import configure
from parent_ui.windows.main import ParentWindow


def _build_mock_server_transport():
    """In-memory httpx.MockTransport mirroring server/main.py /api/v1/web/* schemas & rules."""
    now = int(time.time())
    state = {
        "session_id": "sess-xyz-123",
        "csrf": "csrf-tok-999",
        "logged_in": False,
        "fail_count": 0,
        "policy_version": 5,
        "policy": {
            "policy_id": 105,
            "child_id": 3,
            "policy_version": 5,
            "updated_at": now,
            "offline_fail_open_days": 4,
            "clock_skew_threshold_sec": 120,
            "daily_quota_min": {"weekday": 90, "weekend": 150},
            "weekly_schedule": [[1] * 48 for _ in range(7)],
            "app_control": {
                "mode": "BLOCKLIST",
                "blocked_apps": [{"name": "game_x.exe", "reason": "Hạn chế"}],
                "allowed_apps": [],
                "group_budgets": [{"group_id": "study", "daily_limit_min": None, "apps": []}],
            },
            "dns_control": {
                "enforce_safesearch": True,
                "blocked_categories": ["social_media"],
                "blocked_domains": ["example-blocked.test"],
                "allowed_domains": ["khanacademy.org"],
            },
        },
        "decided": False,
        "commands": [],
        "csrf_seen": [],
        "wiped": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method.upper()
        body = json.loads(request.content.decode("utf-8")) if request.content else {}

        if path == "/api/v1/web/auth/login" and method == "POST":
            if body.get("password") == "locked":
                return httpx.Response(
                    429,
                    json={"error_code": "ACCOUNT_LOCKED", "message": "Locked"},
                    headers={"Retry-After": "900"},
                )
            if body.get("email") != "parent@familio.local" or body.get("password") != "Familio@2026!":
                return httpx.Response(401, json={"error_code": "INVALID_CREDENTIALS", "message": "Bad creds"})
            state["logged_in"] = True
            return httpx.Response(
                200,
                json={
                    "parent_id": 1,
                    "email": "parent@familio.local",
                    "full_name": "Phụ huynh Demo",
                    "role": "parent",
                    "csrf_token": state["csrf"],
                    "expires_at": now + 43200,
                },
                headers={"Set-Cookie": f"ogk_session={state['session_id']}; Path=/; HttpOnly; Secure; SameSite=Lax"},
            )

        # Require cookie session for all other /api/v1/web/* endpoints
        cookie_hdr = request.headers.get("cookie", "")
        if not state["logged_in"] or f"ogk_session={state['session_id']}" not in cookie_hdr:
            return httpx.Response(401, json={"error_code": "SESSION_EXPIRED", "message": "Expired"})

        # Enforce X-CSRF-Token on all mutating methods
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            csrf = request.headers.get("x-csrf-token", "")
            state["csrf_seen"].append((method, path, csrf))
            if csrf != state["csrf"]:
                return httpx.Response(403, json={"error_code": "CSRF_INVALID", "message": "Missing CSRF"})

        if path == "/api/v1/web/auth/me" and method == "GET":
            return httpx.Response(
                200,
                json={
                    "parent_id": 1,
                    "email": "parent@familio.local",
                    "full_name": "Phụ huynh Demo",
                    "role": "parent",
                    "linked_child_id": None,
                    "csrf_token": state["csrf"],
                },
            )

        if path == "/api/v1/web/auth/logout" and method == "POST":
            state["logged_in"] = False
            return httpx.Response(200, json={"ok": True})

        if path == "/api/v1/web/auth/change-password" and method == "POST":
            if body.get("current_password") != "Familio@2026!":
                return httpx.Response(400, json={"error_code": "INVALID_CURRENT_PASSWORD", "message": "Wrong"})
            return httpx.Response(200, json={"ok": True})

        if path == "/api/v1/web/children" and method == "GET":
            return httpx.Response(
                200,
                json={"children": [{"child_id": 3, "parent_id": 1, "name": "Bé Minh", "age_group": "6-11", "created_at": now}]},
            )

        if path == "/api/v1/web/children" and method == "POST":
            return httpx.Response(
                200,
                json={"child_id": 4, "parent_id": 1, "name": body["name"], "age_group": body["age_group"], "created_at": now},
            )

        if path == "/api/v1/web/children/3/devices" and method == "GET":
            return httpx.Response(
                200,
                json={
                    "devices": [
                        {
                            "device_id": "1-uuid-dev",
                            "child_id": 3,
                            "device_name": "LAPTOP-MINH",
                            "os_version": "Windows 11",
                            "agent_version": "1.0.0",
                            "status": "ACTIVE",
                            "last_heartbeat_at": now - 10,
                            "quota_used_sec": 1800,
                            "tray_ui_alive": 1,
                            "fail_open_active": 0,
                        }
                    ]
                },
            )

        if path == "/api/v1/web/children/3/enroll-code" and method == "POST":
            return httpx.Response(200, json={"code": "A7K9-M2P4", "child_id": 3, "expires_at": now + 600})

        if path == "/api/v1/web/devices/1-uuid-dev/revoke" and method == "POST":
            return httpx.Response(200, json={"ok": True, "device_id": "1-uuid-dev", "status": "REVOKED"})

        if path == "/api/v1/web/children/3/policy" and method == "GET":
            return httpx.Response(200, json=state["policy"])

        if path == "/api/v1/web/children/3/policy" and method == "PUT":
            if body.get("expected_version") != state["policy_version"]:
                return httpx.Response(409, json={"error_code": "POLICY_VERSION_CONFLICT", "message": "Conflict"})
            state["policy_version"] += 1
            for k in ("daily_quota_min", "weekly_schedule", "app_control", "dns_control"):
                if k in body:
                    state["policy"][k] = body[k]
            state["policy"]["policy_version"] = state["policy_version"]
            return httpx.Response(200, json=state["policy"])

        if path == "/api/v1/web/devices/1-uuid-dev/command" and method == "POST":
            cmd_id = len(state["commands"]) + 1
            rec = {
                "command_id": cmd_id,
                "device_id": "1-uuid-dev",
                "type": body["type"],
                "payload": body.get("payload", {}),
                "status": "EXECUTED",
                "issued_at": now,
                "executed_at": now + 1,
                "detail": "OK",
            }
            state["commands"].insert(0, rec)
            return httpx.Response(200, json={"command_id": cmd_id, "delivered_ws": True, "issued_at": now})

        if path == "/api/v1/web/devices/1-uuid-dev/commands" and method == "GET":
            return httpx.Response(200, json={"device_id": "1-uuid-dev", "commands": state["commands"]})

        if path == "/api/v1/web/children/3/unlock-requests" and method == "GET":
            return httpx.Response(
                200,
                json={
                    "child_id": 3,
                    "unlock_requests": [
                        {
                            "request_id": 77,
                            "client_request_id": "ext-1234",
                            "device_id": "1-uuid-dev",
                            "ts": now - 60,
                            "requested_minutes": 15,
                            "reason": "Nộp bài Tin học",
                            "status": "APPROVED" if state["decided"] else "PENDING",
                            "granted_minutes": 15 if state["decided"] else 0,
                        }
                    ],
                },
            )

        if path == "/api/v1/web/unlock-requests/77/decision" and method == "POST":
            if state["decided"]:
                return httpx.Response(409, json={"error_code": "ALREADY_DONE", "message": "Already decided"})
            state["decided"] = True
            return httpx.Response(
                200,
                json={
                    "request_id": 77,
                    "status": "APPROVED" if body.get("approve") else "REJECTED",
                    "granted_minutes": body.get("minutes", 15) if body.get("approve") else 0,
                    "command_id": 99,
                    "delivered_ws": True,
                    "decided_at": now,
                },
            )

        if path == "/api/v1/web/children/3/reports" and method == "GET":
            return httpx.Response(
                200,
                json={
                    "child_id": 3,
                    "days": 7,
                    "today_duration_sec": 0 if state["wiped"] else 1800,
                    "period_duration_sec": 0 if state["wiped"] else 1800,
                    "daily_usage": [] if state["wiped"] else [{"day": time.strftime("%Y-%m-%d"), "total_duration_sec": 1800}],
                    "top_apps": [] if state["wiped"] else [{"subject": "winword.exe", "total_duration_sec": 1800, "count": 1}],
                    "top_domains": [],
                    "blocked_summary": {"blocked_app": 0, "blocked_domain": 1, "total_blocked": 1},
                    "unlock_requests": [],
                },
            )

        if path == "/api/v1/web/children/3/reports/export" and method == "GET":
            return httpx.Response(
                200,
                text="\ufeffts,device_id,child_id,type,subject,duration_sec,policy_id\n",
                headers={"Content-Type": "text/csv; charset=utf-8"},
            )

        if path == "/api/v1/web/children/3/audit-logs" and method == "GET":
            return httpx.Response(
                200,
                json={
                    "audit_logs": [
                        {
                            "audit_id": 1,
                            "actor_id": 1,
                            "actor_role": "parent",
                            "child_id": 3,
                            "action": "UPDATE_POLICY",
                            "ip_address": "127.0.0.1",
                            "old_value_json": json.dumps({"policy_version": 4}),
                            "new_value_json": json.dumps({"policy_version": 5}),
                            "created_at": now - 100,
                        }
                    ],
                    "limit": 200,
                    "offset": 0,
                },
            )

        if path == "/api/v1/web/children/3/data" and method == "DELETE":
            state["wiped"] = True
            return httpx.Response(
                200,
                json={"ok": True, "child_id": 3, "deleted_events": 1, "wipe_commands": [{"command_id": 100}]},
            )

        return httpx.Response(404, json={"error_code": "NOT_FOUND", "message": path})

    return httpx.MockTransport(handler), state


class HttpClientContractTests(unittest.TestCase):
    def test_full_web_api_contract_cookie_csrf_retry_after_and_f3(self):
        transport, state = _build_mock_server_transport()
        client = HttpClient("https://testserver", transport=transport)
        self.addCleanup(client.close)

        # 1. 429 lockout parses Retry-After header
        with self.assertRaises(ApiError) as locked_ctx:
            client.login("parent@familio.local", "locked")
        self.assertEqual(locked_ctx.exception.code, "ACCOUNT_LOCKED")
        self.assertEqual(locked_ctx.exception.retry_after, 900)

        # 2. 401 bad credentials
        with self.assertRaises(ApiError) as bad_ctx:
            client.login("parent@familio.local", "wrong")
        self.assertEqual(bad_ctx.exception.code, "INVALID_CREDENTIALS")

        # 3. Successful login captures HttpOnly cookie + CSRF token
        session = client.login("parent@familio.local", "Familio@2026!")
        self.assertEqual(session.role, "parent")
        self.assertEqual(session.csrf_token, "csrf-tok-999")
        self.assertEqual(client.me().email, "parent@familio.local")

        # 4. Children, devices, enroll code, revoke
        kids = client.children()
        self.assertEqual(len(kids), 1)
        self.assertEqual(kids[0].child_id, 3)
        devs = client.devices(3)
        self.assertEqual(devs[0].connection, DeviceStatus.ONLINE)
        created = client.create_child("Bé An", "12-15")
        self.assertEqual(created.child_id, 4)
        code = client.enroll_code(3)
        self.assertEqual(code.code, "A7K9-M2P4")
        client.revoke("1-uuid-dev")

        # 5. Policy GET/PUT with expected_version + 409 conflict + dns_control + BLOCKLIST/ALLOWLIST
        pol = client.get_policy(3)
        self.assertEqual(pol.version, 5)
        updated = client.update_policy(
            3,
            {
                "dns_control": {"enforce_safesearch": True, "blocked_domains": ["bad.example"]},
                "app_control": {"mode": "BLACKLIST", "blocked_apps": ["game.exe"], "allowed_apps": [], "group_budgets": []},
            },
            expected_version=5,
        )
        self.assertEqual(updated.version, 6)
        self.assertEqual(updated.data["app_control"]["mode"], "BLOCKLIST")
        updated_allow = client.update_policy(
            3,
            {"app_control": {"mode": "ALLOWLIST", "blocked_apps": [], "allowed_apps": ["word.exe"], "group_budgets": []}},
            expected_version=6,
        )
        self.assertEqual(updated_allow.version, 7)
        self.assertEqual(updated_allow.data["app_control"]["mode"], "ALLOWLIST")
        with self.assertRaises(ApiError) as bad_mode_ctx:
            client.update_policy(3, {"app_control": {"mode": "DENYALL"}}, expected_version=7)
        self.assertEqual(bad_mode_ctx.exception.code, "INVALID_APP_CONTROL_MODE")
        with self.assertRaises(ApiError) as conf_ctx:
            client.update_policy(3, {"daily_quota_min": {"weekday": 60, "weekend": 120}}, expected_version=5)
        self.assertEqual(conf_ctx.exception.code, "VERSION_CONFLICT")

        # 6. Commands + LiveRemoteBridge + Unlock requests (409 ALREADY_DONE on duplicate)
        remote = client.remote_demo()
        reqs = remote.for_child(3)
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0].status, RequestStatus.PENDING)
        remote.decide(77, True)
        self.assertEqual(reqs[0].status, RequestStatus.APPROVED)
        with self.assertRaises(ApiError) as dup_ctx:
            remote.decide(77, False)
        self.assertEqual(dup_ctx.exception.code, "ALREADY_DONE")

        remote.command("1-uuid-dev", True)
        remote.refresh_device_commands("1-uuid-dev")
        self.assertTrue(remote.locked["1-uuid-dev"])
        self.assertEqual(remote.commands["1-uuid-dev"].status, CommandStatus.APPLIED)
        remote.send_extra_command("1-uuid-dev", "SYNC_POLICY", {})
        remote.send_extra_command("1-uuid-dev", "WIPE_LOCAL_DATA", {"wipe_before_ts": 100})

        # 7. Reports, CSV export, Audit logs, Change password, Wipe data (F3)
        stats = client.usage(3)
        self.assertEqual(sum(stats.measured), 30)
        csv_text = client.export_report_csv(3)
        self.assertIn("device_id", csv_text)
        audits = client.audit_events(3)
        self.assertEqual(audits[0].action, "UPDATE_POLICY")
        client.change_password("Familio@2026!", "NewPass@2026!", "NewPass@2026!")
        wipe_res = client.wipe_child_data(3)
        self.assertTrue(wipe_res["ok"])
        self.assertTrue(state["wiped"])

        # 8. Every mutating call sent exact X-CSRF-Token header
        self.assertTrue(len(state["csrf_seen"]) >= 8)
        self.assertTrue(all(csrf == "csrf-tok-999" for _, _, csrf in state["csrf_seen"]))

        # 9. Logout clears session; subsequent call fails with SESSION_EXPIRED
        client.logout()
        with self.assertRaises(ApiError) as exp_ctx:
            client.children()
        self.assertEqual(exp_ctx.exception.code, "SESSION_EXPIRED")

    def test_parent_window_live_mode_login_and_dashboard_render(self):
        app = QApplication.instance() or QApplication([])
        configure(app)
        transport, _ = _build_mock_server_transport()
        client = HttpClient("https://testserver", transport=transport)
        window = ParentWindow(client=client)
        self.addCleanup(window.deleteLater)
        self.addCleanup(window.close)
        window.show()
        self.assertTrue(window.is_live)
        self.assertEqual(window.windowTitle(), "Parentio")
        self.assertTrue(window.login.demo.isHidden())

        window.login.fields["email"][1].edit.setText("parent@familio.local")
        window.login.fields["password"][1].edit.setText("Familio@2026!")
        window.submit()
        self.assertIsNotNone(window.dashboard)
        self.assertNotIn("DEMO", window.dashboard.heading.text())
        for idx in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11):
            window.dashboard.navigate(idx)
        window.logout()
        self.assertIsNone(window.dashboard)


if __name__ == "__main__":
    unittest.main()
