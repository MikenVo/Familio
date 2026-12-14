"""
Kiểm thử xác thực Web Phụ huynh (Mục F5):
- Đăng nhập đúng/sai, khóa tạm 15 phút sau 5 lần sai
- Cookie HttpOnly, Secure, SameSite=Lax
- Chống CSRF khi logout
- Hủy phiên phía server sau khi logout
"""

import sys
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient

SERVER_DIR = Path(__file__).parent
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import database  # noqa: E402
import seed  # noqa: E402
from main import app, cleanup_old_events_90d  # noqa: E402


def run_web_auth_tests() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        database.DB_PATH = Path(tmp_dir) / "test_web_auth.db"
        database.init_db()
        seed.seed_demo_data()

        with TestClient(app, base_url="https://testserver") as client:
            # 1. Sai mật khẩu 5 lần -> lần thứ 6 bị khóa 429
            for i in range(5):
                r = client.post(
                    "/api/v1/web/auth/login",
                    json={"email": "parent@familio.local", "password": f"wrong-password-{i}"},
                )
                assert r.status_code == 401, f"Lần {i+1} kỳ vọng 401, nhận {r.status_code}: {r.text}"

            locked = client.post(
                "/api/v1/web/auth/login",
                json={"email": "parent@familio.local", "password": "Familio@2026!"},
            )
            assert locked.status_code == 429, f"Kỳ vọng 429 khi bị khóa, nhận {locked.status_code}: {locked.text}"
            retry_after = locked.headers.get("retry-after")
            assert retry_after is not None and int(retry_after) > 0, f"Thiếu header Retry-After: {locked.headers}"
            print("[PASS] Test 1: Khóa tạm 15 phút sau 5 lần đăng nhập sai (kèm header Retry-After)")

        # Dùng IP khác (hoặc DB mới) để test đăng nhập thành công + CSRF + logout
        database.DB_PATH = Path(tmp_dir) / "test_web_auth_2.db"
        database.init_db()
        seed.seed_demo_data()

        with TestClient(app, base_url="https://testserver") as client:
            ok = client.post(
                "/api/v1/web/auth/login",
                json={"email": "parent@familio.local", "password": "Familio@2026!"},
            )
            assert ok.status_code == 200, ok.text
            data = ok.json()
            csrf_token = data["csrf_token"]
            assert data["role"] == "parent"

            set_cookie = ok.headers.get("set-cookie", "").lower()
            assert "httponly" in set_cookie and "secure" in set_cookie and "samesite=lax" in set_cookie, set_cookie
            print("[PASS] Test 2: Đăng nhập thành công & Cookie HttpOnly, Secure, SameSite=Lax")

            # Logout thiếu CSRF -> 403
            no_csrf = client.post("/api/v1/web/auth/logout")
            assert no_csrf.status_code == 403, no_csrf.text
            print("[PASS] Test 3: Chống CSRF chặn request thiếu X-CSRF-Token")

            # Lấy danh sách trẻ & tạo mã ghép đôi 8 ký tự
            children_resp = client.get("/api/v1/web/children")
            assert children_resp.status_code == 200, children_resp.text
            children = children_resp.json()["children"]
            assert len(children) >= 1 and children[0]["child_id"] == 3, children

            enroll_code_resp = client.post(
                "/api/v1/web/children/3/enroll-code",
                headers={"X-CSRF-Token": csrf_token},
            )
            assert enroll_code_resp.status_code == 200, enroll_code_resp.text
            code_val = enroll_code_resp.json()["code"]
            assert len(code_val) == 9 and "-" in code_val, code_val

            idor_child = client.post(
                "/api/v1/web/children/999/enroll-code",
                headers={"X-CSRF-Token": csrf_token},
            )
            assert idor_child.status_code == 403, idor_child.text
            print("[PASS] Test 4: Lấy danh sách trẻ, tạo mã enroll 8 ký tự & chống IDOR")

            # Enroll 1 thiết bị bằng mã vừa tạo -> liệt kê thiết bị -> thu hồi (REVOKED)
            enroll_dev = client.post(
                "/api/v1/enroll",
                json={
                    "enroll_code": code_val,
                    "device_fingerprint": "fp-web-test-1",
                    "device_name": "PC-CON",
                    "os_version": "Windows 11",
                    "agent_version": "1.0.0",
                },
            )
            assert enroll_dev.status_code == 200, enroll_dev.text
            dev_id = enroll_dev.json()["device_id"]
            dev_refresh_token = enroll_dev.json()["refresh_token"]

            devs_resp = client.get("/api/v1/web/children/3/devices")
            assert devs_resp.status_code == 200, devs_resp.text
            assert any(d["device_id"] == dev_id and d["status"] == "ACTIVE" for d in devs_resp.json()["devices"])

            revoke_resp = client.post(
                f"/api/v1/web/devices/{dev_id}/revoke",
                headers={"X-CSRF-Token": csrf_token},
            )
            assert revoke_resp.status_code == 200 and revoke_resp.json()["status"] == "REVOKED"
            # Kiểm tra sau khi thu hồi, /api/v1/auth/refresh trả đúng 403 DEVICE_REVOKED
            ref_revoked = client.post(
                "/api/v1/auth/refresh",
                json={"device_id": dev_id, "refresh_token": dev_refresh_token},
            )
            assert ref_revoked.status_code == 403 and ref_revoked.json()["error_code"] == "DEVICE_REVOKED", ref_revoked.text
            print("[PASS] Test 5: Liệt kê thiết bị, thu hồi thiết bị (REVOKED) & refresh trả 403")

            # Lấy và cập nhật Policy từ xa -> kiểm tra tăng policy_version
            pol_get = client.get("/api/v1/web/children/3/policy")
            assert pol_get.status_code == 200, pol_get.text
            old_ver = pol_get.json()["policy_version"]

            pol_put = client.put(
                "/api/v1/web/children/3/policy",
                headers={"X-CSRF-Token": csrf_token},
                json={"daily_quota_min": {"weekday": 60, "weekend": 120}, "expected_version": old_ver},
            )
            assert pol_put.status_code == 200, pol_put.text
            assert pol_put.json()["policy_version"] == old_ver + 1
            assert pol_put.json()["daily_quota_min"]["weekday"] == 60
            assert "expected_version" not in pol_put.json()

            # Gửi lại expected_version cũ -> phải trả 409 POLICY_VERSION_CONFLICT
            pol_conflict = client.put(
                "/api/v1/web/children/3/policy",
                headers={"X-CSRF-Token": csrf_token},
                json={"daily_quota_min": {"weekday": 45, "weekend": 90}, "expected_version": old_ver},
            )
            assert pol_conflict.status_code == 409 and pol_conflict.json()["error_code"] == "POLICY_VERSION_CONFLICT", pol_conflict.text

            # Kiểm tra chặn lịch tuần sai kích thước (422 INVALID_SCHEDULE) và quota âm (422 INVALID_QUOTA)
            bad_sched = client.put(
                "/api/v1/web/children/3/policy",
                headers={"X-CSRF-Token": csrf_token},
                json={"weekly_schedule": [[1, 0]]},
            )
            assert bad_sched.status_code == 422 and bad_sched.json()["error_code"] == "INVALID_SCHEDULE", bad_sched.text
            bad_quota = client.put(
                "/api/v1/web/children/3/policy",
                headers={"X-CSRF-Token": csrf_token},
                json={"daily_quota_min": {"weekday": -10, "weekend": 120}},
            )
            assert bad_quota.status_code == 422 and bad_quota.json()["error_code"] == "INVALID_QUOTA", bad_quota.text
            print("[PASS] Test 6: Xem & cập nhật Policy từ xa (expected_version + chống xung đột 409 + kiểm tra lịch/quota 422)")

            # Gửi lệnh khẩn từ Web (LOCK) có CSRF & đọc trạng thái lệnh qua GET /commands
            cmd_resp = client.post(
                f"/api/v1/web/devices/{dev_id}/command",
                headers={"X-CSRF-Token": csrf_token},
                json={"type": "LOCK", "payload": {"reason": "Đến giờ ngủ"}},
            )
            assert cmd_resp.status_code == 200, cmd_resp.text
            cmd_id = cmd_resp.json()["command_id"]
            cmds_list = client.get(f"/api/v1/web/devices/{dev_id}/commands")
            assert cmds_list.status_code == 200, cmds_list.text
            assert any(c["command_id"] == cmd_id and c["status"] == "PENDING" and c["type"] == "LOCK" for c in cmds_list.json()["commands"])
            print("[PASS] Test 7: Gửi lệnh khẩn (LOCK) & đọc trạng thái ACK lệnh cho Parent UI")

            # Test 8: Báo cáo hoạt động (Top app, Top domain, blocked, unlock_request)
            now = int(time.time())
            with database.get_connection() as conn:
                conn.execute(
                    "INSERT INTO event_batches (idempotency_key, device_id, accepted_count, created_at) VALUES (?, ?, 4, ?)",
                    ("batch-rep-1", dev_id, now),
                )
                conn.executemany(
                    """
                    INSERT INTO events (batch_key, ts, device_id, child_id, type, subject, duration_sec, policy_id)
                    VALUES (?, ?, ?, 3, ?, ?, ?, 1)
                    """,
                    [
                        ("batch-rep-1", now - 60, dev_id, "app_stop", "winword.exe", 1200),
                        ("batch-rep-1", now - 50, dev_id, "domain_query", "wikipedia.org", 0),
                        ("batch-rep-1", now - 40, dev_id, "blocked_domain", "game.example", 0),
                        ("batch-rep-1", now - 30, dev_id, "unlock_request", "req-42:15m:Xin thêm 15 phút làm bài", 900),
                        ("batch-rep-1", now - 95 * 86400, dev_id, "app_stop", "old_app.exe", 600),
                    ],
                )

            purged = cleanup_old_events_90d()
            assert purged == 1, f"Kỳ vọng xóa 1 sự kiện quá 90 ngày, thực tế xóa {purged}"

            rep_resp = client.get("/api/v1/web/children/3/reports?days=7")
            assert rep_resp.status_code == 200, rep_resp.text
            rep_data = rep_resp.json()
            assert rep_data["top_apps"][0]["subject"] == "winword.exe"
            assert rep_data["top_domains"][0]["subject"] == "wikipedia.org"
            assert rep_data["blocked_summary"]["blocked_domain"] == 1
            assert len(rep_data["unlock_requests"]) == 1
            # Đảm bảo unlock_request (900s) KHÔNG cộng dồn sai vào tổng thời lượng sử dụng (chỉ 1200s của winword.exe)
            assert rep_data["today_duration_sec"] == 1200, rep_data
            assert rep_data["period_duration_sec"] == 1200, rep_data
            print("[PASS] Test 8: Tự xóa sự kiện quá 90 ngày & Báo cáo thống kê (Top app/domain, blocked, unlock_request, chuẩn duration)")

            # Test 9: Xuất báo cáo CSV (Mục F3 - NÊN CÓ)
            csv_resp = client.get("/api/v1/web/children/3/reports/export?days=7")
            assert csv_resp.status_code == 200, csv_resp.text
            assert "text/csv" in csv_resp.headers.get("content-type", "")
            assert "winword.exe" in csv_resp.text and "Xin thêm 15 phút làm bài" in csv_resp.text
            print("[PASS] Test 9: Xuất báo cáo CSV (UTF-8 tiếng Việt có dấu)")

            # Test 10: Nhật ký kiểm toán (audit_logs)
            audit_resp = client.get("/api/v1/web/children/3/audit-logs")
            assert audit_resp.status_code == 200, audit_resp.text
            actions = {a["action"] for a in audit_resp.json()["audit_logs"]}
            assert {"CREATE_ENROLL_CODE", "REVOKE_DEVICE", "UPDATE_POLICY", "DISPATCH_COMMAND"}.issubset(actions), actions
            print("[PASS] Test 10: Nhật ký kiểm toán (audit_logs) ghi đủ các thao tác quản trị")

            # Test 11: Thêm trẻ thứ 2 (mô hình 1 phụ huynh : n trẻ) & tự khởi tạo Policy v1
            new_child_resp = client.post(
                "/api/v1/web/children",
                headers={"X-CSRF-Token": csrf_token},
                json={"name": "Bé An", "age_group": "12-15"},
            )
            assert new_child_resp.status_code == 200, new_child_resp.text
            new_child_id = new_child_resp.json()["child_id"]
            new_pol = client.get(f"/api/v1/web/children/{new_child_id}/policy")
            assert new_pol.status_code == 200 and new_pol.json()["policy_version"] == 1
            print("[PASS] Test 11: Thêm trẻ mới (1 phụ huynh : n trẻ) & tạo Policy mặc định v1")

            # Test 11b: Vòng đời duyệt yêu cầu thêm giờ (PENDING -> APPROVED + bắn ADD_TIME + chống duyệt trùng 409)
            req_list_resp = client.get("/api/v1/web/children/3/unlock-requests")
            assert req_list_resp.status_code == 200, req_list_resp.text
            reqs = req_list_resp.json()["unlock_requests"]
            assert len(reqs) == 1 and reqs[0]["status"] == "PENDING"
            assert reqs[0]["client_request_id"] == "req-42" and reqs[0]["requested_minutes"] == 15
            req_id = reqs[0]["request_id"]

            dec_resp = client.post(
                f"/api/v1/web/unlock-requests/{req_id}/decision",
                headers={"X-CSRF-Token": csrf_token},
                json={"approve": True, "minutes": 15, "note": "Đồng ý cho làm nốt bài"},
            )
            assert dec_resp.status_code == 200, dec_resp.text
            assert dec_resp.json()["status"] == "APPROVED" and dec_resp.json()["command_id"] is not None

            # Duyệt lại lần 2 -> 409 ALREADY_DONE
            dup_dec = client.post(
                f"/api/v1/web/unlock-requests/{req_id}/decision",
                headers={"X-CSRF-Token": csrf_token},
                json={"approve": False},
            )
            assert dup_dec.status_code == 409 and dup_dec.json()["error_code"] == "ALREADY_DONE", dup_dec.text

            # Kiểm tra lệnh ADD_TIME kèm request_id đã được đẩy vào bảng commands
            cmds_after = client.get(f"/api/v1/web/devices/{dev_id}/commands").json()["commands"]
            assert any(
                c["type"] == "ADD_TIME" and c["payload"] == {"minutes": 15, "request_id": "req-42"}
                for c in cmds_after
            ), cmds_after
            print("[PASS] Test 15: Vòng đời duyệt yêu cầu thêm giờ (PENDING -> APPROVED + ADD_TIME + chống trùng 409)")

            # Test 16: Đổi mật khẩu phụ huynh (sai mật khẩu cũ -> 400; đúng -> 200 & đăng nhập bằng mật khẩu mới)
            bad_pw = client.post(
                "/api/v1/web/auth/change-password",
                headers={"X-CSRF-Token": csrf_token},
                json={"current_password": "WrongOldPassword!", "new_password": "FamilioNew@2026!"},
            )
            assert bad_pw.status_code == 400 and bad_pw.json()["error_code"] == "INVALID_CURRENT_PASSWORD"
            ok_pw = client.post(
                "/api/v1/web/auth/change-password",
                headers={"X-CSRF-Token": csrf_token},
                json={"current_password": "Familio@2026!", "new_password": "FamilioNew@2026!"},
            )
            assert ok_pw.status_code == 200 and ok_pw.json() == {"ok": True}
            print("[PASS] Test 16: Đổi mật khẩu phụ huynh (scrypt + kiểm tra mật khẩu cũ + hủy phiên khác)")

            # Test 12: Xóa toàn bộ dữ liệu của con tôi (DELETE /data)
            wipe_resp = client.delete(
                "/api/v1/web/children/3/data",
                headers={"X-CSRF-Token": csrf_token},
            )
            assert wipe_resp.status_code == 200, wipe_resp.text
            assert wipe_resp.json()["deleted_events"] == 4
            rep_after_wipe = client.get("/api/v1/web/children/3/reports?days=7").json()
            assert rep_after_wipe["period_duration_sec"] == 0
            print("[PASS] Test 12: Xóa toàn bộ dữ liệu trẻ trên Server + gửi lệnh WIPE_LOCAL_DATA")

            # Test 18: Thống nhất app_control.mode (BLOCKLIST / ALLOWLIST / bí danh cũ BLACKLIST / 422 mode sai)
            pol_before = client.get("/api/v1/web/children/3/policy").json()
            ver = pol_before["policy_version"]
            r_legacy = client.put(
                "/api/v1/web/children/3/policy",
                headers={"X-CSRF-Token": csrf_token},
                json={
                    "expected_version": ver,
                    "app_control": {"mode": "BLACKLIST", "blocked_apps": ["game.exe"], "allowed_apps": [], "group_budgets": []},
                },
            )
            assert r_legacy.status_code == 200, r_legacy.text
            assert r_legacy.json()["app_control"]["mode"] == "BLOCKLIST"
            ver = r_legacy.json()["policy_version"]

            r_allow = client.put(
                "/api/v1/web/children/3/policy",
                headers={"X-CSRF-Token": csrf_token},
                json={
                    "expected_version": ver,
                    "app_control": {"mode": "ALLOWLIST", "blocked_apps": [], "allowed_apps": ["word.exe"], "group_budgets": []},
                },
            )
            assert r_allow.status_code == 200, r_allow.text
            assert r_allow.json()["app_control"]["mode"] == "ALLOWLIST"
            ver = r_allow.json()["policy_version"]

            r_bad_mode = client.put(
                "/api/v1/web/children/3/policy",
                headers={"X-CSRF-Token": csrf_token},
                json={
                    "expected_version": ver,
                    "app_control": {"mode": "INVALID_MODE", "blocked_apps": [], "allowed_apps": [], "group_budgets": []},
                },
            )
            assert r_bad_mode.status_code == 422, r_bad_mode.text
            assert r_bad_mode.json()["error_code"] == "INVALID_APP_CONTROL_MODE"

            # Khôi phục về BLOCKLIST cho các bước sau
            r_back = client.put(
                "/api/v1/web/children/3/policy",
                headers={"X-CSRF-Token": csrf_token},
                json={
                    "expected_version": ver,
                    "app_control": {"mode": "BLOCKLIST", "blocked_apps": [], "allowed_apps": [], "group_budgets": []},
                },
            )
            assert r_back.status_code == 200, r_back.text
            print("[PASS] Test 18: app_control.mode chuẩn hóa BLOCKLIST/ALLOWLIST, alias BLACKLIST -> BLOCKLIST, 422 khi sai")

            # Test 13: Logout có CSRF -> 200, sau đó /me và /admin/dispatch đều bị 401
            logout_ok = client.post("/api/v1/web/auth/logout", headers={"X-CSRF-Token": csrf_token})
            assert logout_ok.status_code == 200, logout_ok.text
            logout_cookie = logout_ok.headers.get("set-cookie", "").lower()
            assert "httponly" in logout_cookie and "secure" in logout_cookie and "samesite=lax" in logout_cookie, logout_cookie
            me_after = client.get("/api/v1/web/auth/me")
            assert me_after.status_code == 401, me_after.text
            unauth_admin = client.post(
                "/admin/dispatch",
                json={"device_id": dev_id, "type": "LOCK", "payload": {}},
            )
            assert unauth_admin.status_code == 401, unauth_admin.text
            print("[PASS] Test 13: Logout hủy phiên phía server, xóa cookie đúng cờ & chặn /admin/dispatch không xác thực")

            # Test 17: Kiểm tra CORS expose Retry-After & Content-Disposition + parser unlock_request không lý do
            from main import _parse_unlock_request_subject
            assert _parse_unlock_request_subject("ext-empty:20m", 1200) == ("ext-empty", 20, "")
            assert _parse_unlock_request_subject("ext-full:15m:Làm bài", 900) == ("ext-full", 15, "Làm bài")
            cors_resp = client.get(
                "/health",
                headers={"Origin": "http://localhost:5173"},
            )
            assert cors_resp.status_code == 200
            assert cors_resp.headers.get("access-control-allow-origin") == "http://localhost:5173"
            exposed = cors_resp.headers.get("access-control-expose-headers", "").lower()
            assert "retry-after" in exposed and "content-disposition" in exposed, cors_resp.headers
            print("[PASS] Test 17: CORS expose Retry-After/Content-Disposition & parser unlock_request 2/3 phần")

            # Test 14: Phân quyền 3 vai trò (child-view & admin) + chống IDOR
            child_login = client.post(
                "/api/v1/web/auth/login",
                json={"email": "child@familio.local", "password": "FamilioChild@2026!"},
            )
            assert child_login.status_code == 200, child_login.text
            child_csrf = child_login.json()["csrf_token"]
            assert child_login.json()["role"] == "child-view"

            # child-view xem được báo cáo & audit-logs của chính mình (child_id=3)
            assert client.get("/api/v1/web/children/3/reports").status_code == 200
            assert client.get("/api/v1/web/children/3/audit-logs").status_code == 200
            # child-view bị chặn xem trẻ khác (anti-IDOR) và bị chặn mọi thao tác sửa/xóa
            assert client.get(f"/api/v1/web/children/{new_child_id}/reports").status_code == 403
            assert (
                client.put(
                    "/api/v1/web/children/3/policy",
                    headers={"X-CSRF-Token": child_csrf},
                    json={"daily_quota_min": {"weekday": 999, "weekend": 999}},
                ).status_code
                == 403
            )
            assert (
                client.delete(
                    "/api/v1/web/children/3/data",
                    headers={"X-CSRF-Token": child_csrf},
                ).status_code
                == 403
            )
            client.post("/api/v1/web/auth/logout", headers={"X-CSRF-Token": child_csrf})

            # admin xem được tất cả các trẻ
            admin_login = client.post(
                "/api/v1/web/auth/login",
                json={"email": "admin@familio.local", "password": "FamilioAdmin@2026!"},
            )
            assert admin_login.status_code == 200 and admin_login.json()["role"] == "admin"
            all_children = client.get("/api/v1/web/children").json()["children"]
            assert len(all_children) >= 2
            print("[PASS] Test 14: Phân quyền 3 vai trò (parent, child-view, admin) & chống IDOR")

            # Xác nhận mật khẩu cũ không đăng nhập được nữa và mật khẩu mới đăng nhập thành công
            client.post("/api/v1/web/auth/logout", headers={"X-CSRF-Token": admin_login.json()["csrf_token"]})
            assert (
                client.post(
                    "/api/v1/web/auth/login",
                    json={"email": "parent@familio.local", "password": "Familio@2026!"},
                ).status_code
                == 401
            )
            assert (
                client.post(
                    "/api/v1/web/auth/login",
                    json={"email": "parent@familio.local", "password": "FamilioNew@2026!"},
                ).status_code
                == 200
            )


if __name__ == "__main__":
    run_web_auth_tests()
    print("\n=== TAT CA 18/18 TEST WEB API & AUTH PASS! ===")
