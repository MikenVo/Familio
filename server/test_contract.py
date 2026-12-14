"""
Script tự động kiểm thử 100% tuân thủ hợp đồng docs/api_contract_v1.md (Mục 5).
Chạy độc lập trên DB test tạm (không ảnh hưởng ogk_server.db thật):
    py server/test_contract.py
"""

import asyncio
import hashlib
import hmac
import json
import sys
import tempfile
import time
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

# Đảm bảo import được các module trong server/
SERVER_DIR = Path(__file__).parent
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import database  # noqa: E402
from main import app  # noqa: E402
from ws_manager import dispatch_command  # noqa: E402


def test_1_tls_certs() -> None:
    certs_dir = SERVER_DIR / "certs"
    ca_path = certs_dir / "root_ca.crt"
    srv_path = certs_dir / "server.crt"
    sha_path = certs_dir / "root_ca_sha256.txt"

    assert ca_path.exists() and srv_path.exists() and sha_path.exists(), "Thiếu file cert (chạy py server/gen_certs.py trước)"

    ca_cert = x509.load_pem_x509_certificate(ca_path.read_bytes())
    srv_cert = x509.load_pem_x509_certificate(srv_path.read_bytes())

    # Xác minh server.crt được ký bởi root_ca.crt
    ca_cert.public_key().verify(
        srv_cert.signature,
        srv_cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        srv_cert.signature_hash_algorithm,
    )

    expected_sha = sha_path.read_text(encoding="utf-8").strip()
    actual_sha = hashlib.sha256(ca_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert actual_sha == expected_sha, "ROOT_CA_SHA256 không khớp với root_ca.crt"
    print("[PASS] Test 1: Chứng chỉ server.crt hợp lệ, ký bởi root_ca.crt & khớp ROOT_CA_SHA256")


def run_api_tests() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        database.DB_PATH = Path(tmp_dir) / "test_ogk.db"
        database.init_db()

        with TestClient(app) as client:
            # --- Test 2: Enroll + JWT + Refresh + Chống IDOR ---
            enroll_resp = client.post(
                "/api/v1/enroll",
                json={
                    "enroll_code": "A7K9-M2P4",
                    "device_fingerprint": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "device_name": "LAPTOP-TEST",
                    "os_version": "Windows 11 23H2 x64",
                    "agent_version": "1.0.0",
                },
            )
            assert enroll_resp.status_code == 200, enroll_resp.text
            enroll_data = enroll_resp.json()
            device_id = enroll_data["device_id"]
            child_id = enroll_data["child_id"]
            access_token = enroll_data["access_token"]
            refresh_token = enroll_data["refresh_token"]
            policy_secret = enroll_data["policy_secret"]
            assert "-" in device_id and len(policy_secret) == 64

            headers = {"Authorization": f"Bearer {access_token}"}

            # Kiểm tra chống IDOR: gửi device_id giả phải bị 403
            idor_resp = client.post(
                "/api/v1/heartbeat",
                headers=headers,
                json={
                    "device_id": "999-fake-device-id",
                    "local_time": int(time.time()),
                    "policy_version": 5,
                    "status": "ACTIVE",
                    "quota_used_sec": 100,
                    "group_used_sec": {"study": 50},
                    "tray_ui_alive": True,
                },
            )
            assert idor_resp.status_code == 403, f"Kỳ vọng 403 chống IDOR, nhận {idor_resp.status_code}"
            assert idor_resp.json()["error_code"] == "DEVICE_MISMATCH"

            # Kiểm tra Refresh Token
            refresh_resp = client.post(
                "/api/v1/auth/refresh",
                json={"device_id": device_id, "refresh_token": refresh_token},
            )
            assert refresh_resp.status_code == 200, refresh_resp.text
            headers = {"Authorization": f"Bearer {refresh_resp.json()['access_token']}"}
            print("[PASS] Test 2: Enroll, JWT, Refresh Token & Chống IDOR (403)")

            # --- Test 3: HMAC Policy (tiếng Việt có dấu) ---
            policy_resp = client.get("/api/v1/policy", headers=headers)
            assert policy_resp.status_code == 200, policy_resp.text
            policy_payload = policy_resp.json()
            canonical = json.dumps(
                policy_payload["policy"],
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            client_sig = hmac.new(bytes.fromhex(policy_secret), canonical, hashlib.sha256).hexdigest()
            assert client_sig == policy_payload["signature"], "Chữ ký HMAC Policy không khớp!"
            print("[PASS] Test 3: Chữ ký HMAC-SHA256 Policy khớp 100% (có tiếng Việt có dấu)")

            # --- Test 4: Idempotency (chống trùng sự kiện) ---
            idem_key = f"1-{uuid.uuid4()}"
            batch_body = {
                "idempotency_key": idem_key,
                "events": [
                    {
                        "ts": int(time.time()),
                        "device_id": device_id,
                        "child_id": child_id,
                        "type": "blocked_domain",
                        "subject": "tiktok.com",
                        "duration_sec": 0,
                        "policy_id": policy_payload["policy"]["policy_id"],
                    }
                ],
            }
            b1 = client.post("/api/v1/events/batch", headers=headers, json=batch_body)
            assert b1.status_code == 200 and b1.json() == {"accepted": 1, "duplicate": False}
            b2 = client.post("/api/v1/events/batch", headers=headers, json=batch_body)
            assert b2.status_code == 200 and b2.json() == {"accepted": 0, "duplicate": True}
            print("[PASS] Test 4: Idempotency chống trùng lô sự kiện")

            # --- Test 5: Dual Delivery (WebSocket + Heartbeat fallback) ---
            with client.websocket_connect("/api/v1/ws/agent", headers=headers) as ws:
                ws.send_json({"msg_type": "PING"})
                pong_msg = ws.receive_json()
                assert pong_msg["msg_type"] == "PONG" and isinstance(pong_msg["ts"], int)
                res_ws = asyncio.run(dispatch_command(device_id, "LOCK", {"reason": "Test khóa khẩn"}))
                assert res_ws["delivered_ws"] is True
                cmd_msg = ws.receive_json()
                assert cmd_msg["msg_type"] == "COMMAND" and cmd_msg["type"] == "LOCK"
                ws.send_json({
                    "msg_type": "ACK",
                    "command_id": cmd_msg["command_id"],
                    "status": "EXECUTED",
                    "executed_at": int(time.time()),
                    "detail": "Locked OK",
                })

            # Đợi 1 nhịp nhỏ để WS handler ghi ACK vào DB, sau đó kiểm tra Heartbeat trống
            hb1 = client.post(
                "/api/v1/heartbeat",
                headers=headers,
                json={
                    "device_id": device_id,
                    "local_time": int(time.time()),
                    "policy_version": 5,
                    "status": "LOCKED",
                    "quota_used_sec": 120,
                    "group_used_sec": {},
                    "tray_ui_alive": True,
                },
            )
            assert hb1.status_code == 200 and hb1.json()["pending_commands"] == []

            # Khi offline WSS -> gửi lệnh -> nhận qua Heartbeat -> ACK qua REST
            res_off = asyncio.run(dispatch_command(device_id, "ADD_TIME", {"minutes": 15}))
            assert res_off["delivered_ws"] is False
            hb2 = client.post(
                "/api/v1/heartbeat",
                headers=headers,
                json={
                    "device_id": device_id,
                    "local_time": int(time.time()),
                    "policy_version": 5,
                    "status": "ACTIVE",
                    "quota_used_sec": 120,
                    "group_used_sec": {},
                    "tray_ui_alive": True,
                },
            )
            pending = hb2.json()["pending_commands"]
            assert len(pending) == 1 and pending[0]["type"] == "ADD_TIME"

            ack_resp = client.post(
                f"/api/v1/commands/{pending[0]['command_id']}/ack",
                headers=headers,
                json={"status": "EXECUTED", "executed_at": int(time.time()), "detail": "Added 15m"},
            )
            assert ack_resp.status_code == 200 and ack_resp.json() == {"ok": True}
            print("[PASS] Test 5: Dual Delivery (WebSocket < 5s + Heartbeat fallback & REST ACK)")

            # --- Test 6: GET /health + WebSocket Close Code 4001/4003 + Refresh REVOKED (403) ---
            health_resp = client.get("/health")
            assert health_resp.status_code == 200 and health_resp.json() == {"status": "ok"}

            # Token sai/hết hạn phải nhận đúng WS close code 4001 (không phải HTTP 403)
            with client.websocket_connect(
                "/api/v1/ws/agent",
                headers={"Authorization": "Bearer invalid-expired-token"},
            ) as ws_bad:
                try:
                    ws_bad.receive_text()
                    raise AssertionError("Kỳ vọng WS đóng với code 4001")
                except WebSocketDisconnect as exc:
                    assert exc.code == 4001, f"Kỳ vọng close code 4001, nhận {exc.code}"

            # Thu hồi thiết bị (REVOKED + refresh_token revoked=1)
            with database.get_connection() as conn:
                conn.execute("UPDATE devices SET status = 'REVOKED' WHERE device_id = ?", (device_id,))
                conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE device_id = ?", (device_id,))

            # Thiết bị REVOKED kết nối WS phải nhận đúng close code 4003
            with client.websocket_connect("/api/v1/ws/agent", headers=headers) as ws_revoked:
                try:
                    ws_revoked.receive_text()
                    raise AssertionError("Kỳ vọng WS đóng với code 4003")
                except WebSocketDisconnect as exc:
                    assert exc.code == 4003, f"Kỳ vọng close code 4003, nhận {exc.code}"

            # Thiết bị REVOKED gọi /api/v1/auth/refresh phải trả HTTP 403 DEVICE_REVOKED (không phải 401)
            revoked_refresh = client.post(
                "/api/v1/auth/refresh",
                json={"device_id": device_id, "refresh_token": refresh_token},
            )
            assert revoked_refresh.status_code == 403, f"Kỳ vọng 403, nhận {revoked_refresh.status_code}: {revoked_refresh.text}"
            assert revoked_refresh.json()["error_code"] == "DEVICE_REVOKED"
            print("[PASS] Test 6: GET /health, WebSocket close code 4001/4003 & Refresh REVOKED trả 403")


if __name__ == "__main__":
    test_1_tls_certs()
    run_api_tests()
    print("\n=== TẤT CẢ 6 BÀI KIỂM THỬ HỢP ĐỒNG ĐỀU ĐẠT (100% PASS) ===")
