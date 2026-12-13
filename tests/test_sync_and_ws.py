"""
Bộ kiểm thử tích hợp thực tế cho Bước 4b — Sync Client, WebSocket Lệnh khẩn
và Đấu dây thực tế với `LocalStorage` + 3 Enforcer (`agent.network`).

Dựng **Mock HTTPS Server + Mock WSS Server chạy thật trên `127.0.0.1`**
(tự sinh cặp Root CA + Server Cert trong `tmp_path` của `pytest` bằng `cryptography`)
và đấu dây trực tiếp với `LocalStorage`, `LocalDnsProxy` (chạy trên cổng UDP ngẫu nhiên,
tuyệt đối không sửa DNS Windows), `AppController` và `ScreenTimeEnforcer`.

Kiểm thử toàn diện 7 kịch bản bắt buộc theo đặc tả:
1. Heartbeat & Chống chỉnh đồng hồ (M6): Mock Server trả `server_time` lệch +300s ->
   xác nhận Agent phát hiện `clock_skew_detected_sec` và tính giờ bằng monotonic clock.
2. Fail-Open (M5): Giả lập mốc `last_sync_success` cách đây > 4 ngày (`345600s`) và mất mạng ->
   xác nhận `fail_open_active` tự bật (và tắt lại khi kết nối phục hồi).
3. HMAC Policy & Nạp nóng `DnsProxy` thật:
   - Gửi Policy bị sửa 1 ký tự (sai HMAC) -> bị từ chối, luật cũ giữ nguyên.
   - Gửi Policy hợp lệ (đúng HMAC) chặn thêm `blocked-demo.test` -> `LocalDnsProxy` đang chạy
     lập tức trả `NXDOMAIN` khi query UDP trực tiếp tới `blocked-demo.test`.
4. Đẩy sự kiện theo lô (`/api/v1/events/batch`): Ghi 250 sự kiện vào SQLite -> xác nhận đẩy thành
   2 lô (200 + 50) kèm `idempotency_key`; khi Server trả 503 ở lô 1 thì sự kiện không bị mất
   và giữ nguyên `idempotency_key` ở lần thử lại.
5. WebSocket lệnh khẩn (< 5s): Mock WSS Server bắn lệnh `SYNC_POLICY` và `ADD_TIME` ->
   Agent thực thi thật và trả `ACK` qua WebSocket trong < 2 giây.
6. Chống chạy trùng (Dual Delivery): Bắn cùng một `command_id` qua WebSocket, sau đó tiếp tục
   trả đúng `command_id` đó trong `pending_commands` của Heartbeat -> xác nhận lệnh chỉ được
   thực thi **ĐÚNG 1 LẦN** (không cộng trùng thời gian) nhưng vẫn trả `ACK` đầy đủ.
7. WebSocket `4001` & `4003`: Gặp `4001` tự gọi `/api/v1/auth/refresh` và nối lại thành công;
   gặp `4003` (`REVOKED`) dừng hẳn và xóa sạch credential DPAPI cục bộ.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from dnslib import A, QTYPE, RCODE, RR, DNSHeader, DNSQuestion, DNSRecord
import pytest
import websockets
from websockets.exceptions import ConnectionClosed

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.enforcer.app_controller import AppController
from agent.enforcer.dns_proxy import LocalDnsProxy
from agent.enforcer.screentime import FAIL_OPEN_THRESHOLD_SEC, ScreenTimeEnforcer
import agent.network as agent_network_pkg
from agent.network.auth_manager import (
    AuthManager,
    DeviceRevokedError,
)
from agent.network.command_dispatcher import CommandDispatcher
from agent.network.sync_client import SyncClient
from agent.network.sync_runner import main as sync_runner_main
from agent.network.ws_client import (
    WS_CLOSE_DEVICE_REVOKED,
    WS_CLOSE_TOKEN_EXPIRED,
    WsClient,
    compute_backoff_delay,
    compute_exponential_backoff,
)
from agent.storage.crypto import compute_policy_hmac
from agent.storage.db import LocalStorage


def _generate_test_pki(out_dir: Path) -> dict[str, Path | str]:
    """
    Sinh cặp chứng chỉ Root CA + Server Cert (có SAN `IP:127.0.0.1, DNS:localhost`)
    trong `tmp_path` bằng thư viện `cryptography`.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids Test Step4b"),
        x509.NameAttribute(NameOID.COMMON_NAME, "OGK Step4b Root CA"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids Test Step4b"),
        x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1"),
    ])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_subject)
        .issuer_name(ca_subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.DNSName("localhost"),
            ]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    ca_cert_path = out_dir / "root_ca.crt"
    ca_pin_path = out_dir / "root_ca_sha256.txt"
    server_cert_path = out_dir / "server.crt"
    server_key_path = out_dir / "server.key"

    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    ca_der = ca_cert.public_bytes(serialization.Encoding.DER)
    ca_sha256 = hashlib.sha256(ca_der).hexdigest().lower()

    server_pem = server_cert.public_bytes(serialization.Encoding.PEM)
    server_key_pem = server_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    ca_cert_path.write_bytes(ca_pem)
    ca_pin_path.write_text(f"{ca_sha256}\n", encoding="utf-8")
    server_cert_path.write_bytes(server_pem)
    server_key_path.write_bytes(server_key_pem)

    return {
        "ca_cert_path": ca_cert_path,
        "ca_pin_path": ca_pin_path,
        "ca_sha256": ca_sha256,
        "server_cert_path": server_cert_path,
        "server_key_path": server_key_path,
    }


def _build_sample_policy(
    *,
    policy_id: int = 105,
    child_id: int = 3,
    policy_version: int = 1,
    daily_quota_weekday: int = 90,
    daily_quota_weekend: int = 150,
    blocked_domains: list[str] | None = None,
    reason_text: str = "Trò chơi bị hạn chế theo khung giờ học tập",
) -> dict[str, Any]:
    """Tạo đối tượng `policy` mẫu đầy đủ các trường chuẩn Hợp đồng 1."""
    schedule = [[1 for _ in range(48)] for _ in range(7)]
    return {
        "policy_id": policy_id,
        "child_id": child_id,
        "policy_version": policy_version,
        "updated_at": 1795537900 + policy_version,
        "offline_fail_open_days": 4,
        "clock_skew_threshold_sec": 120,
        "daily_quota_min": {
            "weekday": daily_quota_weekday,
            "weekend": daily_quota_weekend,
        },
        "weekly_schedule": schedule,
        "app_control": {
            "mode": "BLOCKLIST",
            "blocked_apps": [
                {
                    "name": "game_x.exe",
                    "sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
                    "reason": reason_text,
                }
            ],
            "allowed_apps": [],
            "group_budgets": [
                {
                    "group_id": "study",
                    "daily_limit_min": None,
                    "apps": [],
                },
                {
                    "group_id": "games",
                    "daily_limit_min": 45,
                    "apps": [],
                },
            ],
        },
        "dns_control": {
            "enforce_safesearch": True,
            "blocked_categories": ["social_media", "inappropriate"],
            "blocked_domains": list(
                blocked_domains
                if blocked_domains is not None
                else ["example-social.com", "example-blocked.test"]
            ),
            "allowed_domains": ["khanacademy.org"],
            "category_domains": {
                "education": ["khanacademy.org"],
                "entertainment": ["youtubekids.com"],
                "social_media": ["tiktok.com"],
                "games": ["roblox.com"],
                "inappropriate": ["test-inappropriate.example"],
                "uncategorized": [],
            },
        },
    }


def _fake_upstream_dns_resolver(
    query_wire: bytes,
    upstream_addr: tuple[str, int],
    timeout_sec: float = 2.0,
) -> bytes:
    """Resolver DNS giả lập cho các tên miền không bị chặn (trả về A 93.184.216.34)."""
    req = DNSRecord.parse(query_wire)
    reply = req.reply()
    reply.header.rcode = RCODE.NOERROR
    reply.add_answer(
        RR(
            rname=req.q.qname,
            rtype=QTYPE.A,
            rclass=1,
            ttl=120,
            rdata=A("93.184.216.34"),
        )
    )
    return bytes(reply.pack())


def _query_dns_over_udp(
    host: str,
    port: int,
    domain: str,
    timeout_sec: float = 2.0,
) -> DNSRecord:
    """Gửi gói truy vấn DNS thực tế qua socket UDP tới `LocalDnsProxy` đang chạy."""
    req = DNSRecord(
        DNSHeader(id=0x4B42, rd=1),
        q=DNSQuestion(f"{domain.strip('.')}.", QTYPE.A),
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout_sec)
        sock.sendto(bytes(req.pack()), (host, port))
        resp_wire, _ = sock.recvfrom(4096)
    return DNSRecord.parse(resp_wire)


class _QuietThreadingHTTPSServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        pass


class MockOgkServerController:
    """
    Bộ điều khiển tích hợp cả Mock HTTPS Server (REST) và Mock WSS Server (WebSocket)
    chạy thật trên `127.0.0.1` theo đúng Hợp đồng 1 (`docs/api_contract_v1.md`).
    """

    def __init__(self, server_cert_path: Path, server_key_path: Path) -> None:
        self.server_cert_path = server_cert_path
        self.server_key_path = server_key_path
        self.lock = threading.RLock()

        # Thông tin thiết bị & Token
        self.expected_enroll_code = "A7K9-M2P4"
        self.device_id = "12-550e8400-e29b-41d4-a716-446655440000"
        self.child_id = 3
        self.current_access_token = "jwt-access-step4b-v1"
        self.current_refresh_token = "opaque-refresh-step4b-v1"
        self.rotated_access_token = "jwt-access-step4b-v2"
        self.rotated_refresh_token = "opaque-refresh-step4b-v2"
        self.policy_secret = (
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        )

        # Trạng thái Heartbeat, Policy và Events trên Server
        self.server_time: int = 1795538000
        self.latest_policy_version: int = 1
        self.pending_commands: list[dict[str, Any]] = []

        self.active_policy: dict[str, Any] = _build_sample_policy(policy_version=1)
        self.active_policy_signature: str = compute_policy_hmac(
            self.active_policy,
            self.policy_secret,
        )

        # Cờ mô phỏng lỗi trên các endpoint REST
        self.heartbeat_503: bool = False
        self.events_batch_503: bool = False
        self.revoked_403: bool = False

        # Lịch sử các request REST mà Server nhận được
        self.heartbeat_requests: list[dict[str, Any]] = []
        self.policy_fetch_count: int = 0
        self.refresh_call_count: int = 0
        self.events_batches_received: list[dict[str, Any]] = []
        self.seen_idempotency_keys: set[str] = set()
        self.rest_command_acks: list[dict[str, Any]] = []

        # Trạng thái điều khiển Mock WSS Server
        self.ws_close_with_4001_once: bool = False
        self.ws_close_with_4003: bool = False
        self.ws_connections_count: int = 0
        self.ws_auth_headers_seen: list[str] = []
        self.ws_acks_received: list[dict[str, Any]] = []
        self.ws_ack_event = threading.Event()

        self._httpd: _QuietThreadingHTTPSServer | None = None
        self._http_thread: threading.Thread | None = None
        self.https_port: int = 0

        self._ws_loop: asyncio.AbstractEventLoop | None = None
        self._ws_thread: threading.Thread | None = None
        self._ws_server: Any = None
        self._active_ws_clients: set[Any] = set()
        self.wss_port: int = 0
        self.ws_client_connected_event = threading.Event()

    @property
    def base_url(self) -> str:
        return f"https://127.0.0.1:{self.https_port}"

    @property
    def ws_url(self) -> str:
        return f"wss://127.0.0.1:{self.wss_port}/api/v1/ws/agent"

    def set_policy(
        self,
        policy_obj: dict[str, Any],
        *,
        tamper_signature: bool = False,
        override_policy_obj_after_sign: dict[str, Any] | None = None,
    ) -> str:
        """Cập nhật Policy trên Mock Server (hỗ trợ giả lập sai chữ ký HMAC)."""
        sig = compute_policy_hmac(policy_obj, self.policy_secret)
        if tamper_signature:
            sig = ("0" if sig[0] != "0" else "f") + sig[1:]
        with self.lock:
            self.active_policy = (
                dict(override_policy_obj_after_sign)
                if override_policy_obj_after_sign is not None
                else dict(policy_obj)
            )
            self.active_policy_signature = sig
            self.latest_policy_version = int(
                self.active_policy.get("policy_version", self.latest_policy_version)
            )
        return sig

    def _build_server_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(
            certfile=str(self.server_cert_path),
            keyfile=str(self.server_key_path),
        )
        return ctx

    def start(self) -> None:
        self._start_https_server()
        self._start_wss_server()

    def stop(self) -> None:
        self._stop_wss_server()
        self._stop_https_server()

    def _start_https_server(self) -> None:
        controller = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_json_body(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b"{}"
                return json.loads(raw.decode("utf-8"))

            def _check_bearer_auth(self) -> bool:
                with controller.lock:
                    if controller.revoked_403:
                        self._send_json(
                            403,
                            {
                                "error_code": "DEVICE_REVOKED",
                                "message": "Device has been revoked",
                            },
                        )
                        return False
                    expected_tok = controller.current_access_token

                auth_hdr = self.headers.get("Authorization") or ""
                if auth_hdr != f"Bearer {expected_tok}":
                    self._send_json(
                        401,
                        {
                            "error_code": "TOKEN_EXPIRED",
                            "message": "Access token has expired or is invalid",
                        },
                    )
                    return False
                return True

            def do_GET(self) -> None:
                if self.path == "/api/v1/policy":
                    if not self._check_bearer_auth():
                        return
                    with controller.lock:
                        controller.policy_fetch_count += 1
                        pol = dict(controller.active_policy)
                        sig = controller.active_policy_signature
                    self._send_json(
                        200,
                        {
                            "policy": pol,
                            "signature": sig,
                        },
                    )
                    return

                self._send_json(
                    404,
                    {"error_code": "NOT_FOUND", "message": f"Unknown GET {self.path}"},
                )

            def do_POST(self) -> None:
                body = self._read_json_body()

                if self.path == "/api/v1/enroll":
                    with controller.lock:
                        if controller.revoked_403:
                            self._send_json(
                                403,
                                {
                                    "error_code": "DEVICE_REVOKED",
                                    "message": "Device revoked",
                                },
                            )
                            return
                        srv_time = controller.server_time
                        dev_id = controller.device_id
                        c_id = controller.child_id
                        acc_tok = controller.current_access_token
                        ref_tok = controller.current_refresh_token
                        pol_sec = controller.policy_secret

                    self._send_json(
                        200,
                        {
                            "device_id": dev_id,
                            "child_id": c_id,
                            "access_token": acc_tok,
                            "access_expires_at": srv_time + 900,
                            "refresh_token": ref_tok,
                            "refresh_expires_at": srv_time + 604800,
                            "policy_secret": pol_sec,
                            "server_time": srv_time,
                        },
                    )
                    return

                if self.path == "/api/v1/auth/refresh":
                    with controller.lock:
                        controller.refresh_call_count += 1
                        if controller.revoked_403:
                            self._send_json(
                                403,
                                {
                                    "error_code": "DEVICE_REVOKED",
                                    "message": "Device revoked",
                                },
                            )
                            return
                        if (
                            body.get("device_id") != controller.device_id
                            or body.get("refresh_token")
                            != controller.current_refresh_token
                        ):
                            self._send_json(
                                401,
                                {
                                    "error_code": "INVALID_REFRESH_TOKEN",
                                    "message": "Refresh token expired or invalid",
                                },
                            )
                            return

                        controller.current_access_token = (
                            controller.rotated_access_token
                        )
                        controller.current_refresh_token = (
                            controller.rotated_refresh_token
                        )
                        new_acc = controller.current_access_token
                        new_ref = controller.current_refresh_token
                        srv_time = controller.server_time

                    self._send_json(
                        200,
                        {
                            "access_token": new_acc,
                            "access_expires_at": srv_time + 900,
                            "refresh_token": new_ref,
                            "refresh_expires_at": srv_time + 604800,
                            "server_time": srv_time,
                        },
                    )
                    return

                if self.path == "/api/v1/heartbeat":
                    if not self._check_bearer_auth():
                        return
                    with controller.lock:
                        if controller.heartbeat_503:
                            self._send_json(
                                503,
                                {
                                    "error_code": "SERVICE_UNAVAILABLE",
                                    "message": "Server temporarily unavailable",
                                },
                            )
                            return
                        controller.heartbeat_requests.append(body)
                        srv_time = controller.server_time
                        latest_ver = controller.latest_policy_version
                        cmds = list(controller.pending_commands)
                        controller.pending_commands.clear()

                    self._send_json(
                        200,
                        {
                            "server_time": srv_time,
                            "latest_policy_version": latest_ver,
                            "pending_commands": cmds,
                        },
                    )
                    return

                if self.path == "/api/v1/events/batch":
                    if not self._check_bearer_auth():
                        return
                    with controller.lock:
                        if controller.events_batch_503:
                            self._send_json(
                                503,
                                {
                                    "error_code": "SERVICE_UNAVAILABLE",
                                    "message": "Database temporarily busy",
                                },
                            )
                            return
                        idem_key = str(body.get("idempotency_key") or "")
                        events_list = list(body.get("events") or [])
                        is_dup = idem_key in controller.seen_idempotency_keys
                        if not is_dup and idem_key:
                            controller.seen_idempotency_keys.add(idem_key)
                        controller.events_batches_received.append({
                            "idempotency_key": idem_key,
                            "events": events_list,
                            "duplicate": is_dup,
                        })

                    self._send_json(
                        200,
                        {
                            "accepted": 0 if is_dup else len(events_list),
                            "duplicate": is_dup,
                        },
                    )
                    return

                ack_match = re.fullmatch(
                    r"/api/v1/commands/(\d+)/ack",
                    self.path,
                )
                if ack_match:
                    if not self._check_bearer_auth():
                        return
                    cmd_id = int(ack_match.group(1))
                    with controller.lock:
                        controller.rest_command_acks.append({
                            "command_id": cmd_id,
                            "status": body.get("status"),
                            "executed_at": body.get("executed_at"),
                            "detail": body.get("detail"),
                        })
                    self._send_json(200, {"ok": True})
                    return

                self._send_json(
                    404,
                    {"error_code": "NOT_FOUND", "message": f"Unknown POST {self.path}"},
                )

        httpd = _QuietThreadingHTTPSServer(("127.0.0.1", 0), Handler)
        httpd.socket = self._build_server_ssl_context().wrap_socket(
            httpd.socket,
            server_side=True,
        )
        self.https_port = int(httpd.server_address[1])
        self._httpd = httpd
        self._http_thread = threading.Thread(
            target=httpd.serve_forever,
            name="MockOgkHttpsServer",
            daemon=True,
        )
        self._http_thread.start()

    def _stop_https_server(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._http_thread is not None:
            self._http_thread.join(timeout=3.0)
            self._http_thread = None

    @staticmethod
    def _extract_ws_request_header(ws: Any, header_name: str) -> str:
        req = getattr(ws, "request", None)
        if req is not None and hasattr(req, "headers"):
            return str(req.headers.get(header_name) or "")
        req_headers = getattr(ws, "request_headers", None)
        if req_headers is not None:
            return str(req_headers.get(header_name) or "")
        return ""

    def _start_wss_server(self) -> None:
        ready_event = threading.Event()
        controller = self

        async def ws_handler(ws: Any, *args: Any) -> None:
            auth_header = controller._extract_ws_request_header(ws, "Authorization")
            with controller.lock:
                controller.ws_connections_count += 1
                controller.ws_auth_headers_seen.append(auth_header)
                should_4003 = controller.ws_close_with_4003
                should_4001 = controller.ws_close_with_4001_once
                if should_4001:
                    controller.ws_close_with_4001_once = False
                expected_access = controller.current_access_token

            if should_4003:
                await ws.close(code=WS_CLOSE_DEVICE_REVOKED, reason="REVOKED")
                return

            if should_4001 or auth_header != f"Bearer {expected_access}":
                await ws.close(code=WS_CLOSE_TOKEN_EXPIRED, reason="TOKEN_EXPIRED")
                return

            controller._active_ws_clients.add(ws)
            controller.ws_client_connected_event.set()
            try:
                async for raw_msg in ws:
                    text = (
                        raw_msg.decode("utf-8")
                        if isinstance(raw_msg, bytes)
                        else str(raw_msg)
                    )
                    data = json.loads(text)
                    if isinstance(data, dict) and data.get("msg_type") == "ACK":
                        with controller.lock:
                            controller.ws_acks_received.append(data)
                            controller.ws_ack_event.set()
            except ConnectionClosed:
                pass
            finally:
                controller._active_ws_clients.discard(ws)
                if not controller._active_ws_clients:
                    controller.ws_client_connected_event.clear()

        def run_ws_loop() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            controller._ws_loop = loop
            ssl_ctx = controller._build_server_ssl_context()

            async def start_srv() -> None:
                srv = await websockets.serve(
                    ws_handler,
                    "127.0.0.1",
                    0,
                    ssl=ssl_ctx,
                )
                controller._ws_server = srv
                for sock in srv.sockets:
                    addr = sock.getsockname()
                    if isinstance(addr, tuple) and len(addr) >= 2:
                        controller.wss_port = int(addr[1])
                        break
                ready_event.set()

            loop.run_until_complete(start_srv())
            loop.run_forever()

        self._ws_thread = threading.Thread(
            target=run_ws_loop,
            name="MockOgkWssServer",
            daemon=True,
        )
        self._ws_thread.start()
        ready_event.wait(timeout=5.0)

    def _stop_wss_server(self) -> None:
        loop = self._ws_loop
        srv = self._ws_server
        if loop is not None and srv is not None:
            async def shutdown_ws() -> None:
                for client_ws in list(self._active_ws_clients):
                    try:
                        await client_ws.close()
                    except Exception:
                        pass
                srv.close()
                await srv.wait_closed()

            fut = asyncio.run_coroutine_threadsafe(shutdown_ws(), loop)
            try:
                fut.result(timeout=3.0)
            except Exception:
                pass
            loop.call_soon_threadsafe(loop.stop)
        if self._ws_thread is not None:
            self._ws_thread.join(timeout=3.0)
            self._ws_thread = None

    def send_ws_command(self, command_packet: dict[str, Any]) -> None:
        """Bắn một gói lệnh khẩn từ Mock WSS Server xuống toàn bộ Agent đang kết nối."""
        loop = self._ws_loop
        if loop is None:
            raise RuntimeError("Mock WSS Server chưa khởi động.")

        payload_text = json.dumps(command_packet, ensure_ascii=False)

        async def _broadcast() -> None:
            for ws in list(self._active_ws_clients):
                await ws.send(payload_text)

        fut = asyncio.run_coroutine_threadsafe(_broadcast(), loop)
        fut.result(timeout=3.0)


@pytest.fixture()
def mock_env(tmp_path: Path) -> Any:
    """
    Khởi tạo trọn bộ môi trường kiểm thử trong `tmp_path`:
    - Cặp chứng chỉ Root CA + Server Cert hợp lệ.
    - `MockOgkServerController` (HTTPS + WSS trên `127.0.0.1`).
    - `LocalStorage` (SQLite WAL trong `tmp_path`).
    - `LocalDnsProxy` chạy thật trên cổng UDP ngẫu nhiên (`port=0`, không chạm DNS Windows).
    - `ScreenTimeEnforcer` (`dry_run=True`), `AppController` (`dry_run=True`).
    - `AuthManager` đã `enroll()` thành công, `CommandDispatcher` (`safe_mode=True`) và `SyncClient`.
    """
    pki_dir = tmp_path / "pki"
    pki = _generate_test_pki(pki_dir)

    server = MockOgkServerController(
        server_cert_path=Path(pki["server_cert_path"]),
        server_key_path=Path(pki["server_key_path"]),
    )
    server.start()

    db_path = tmp_path / "test_agent_step4b.db"
    dpapi_path = tmp_path / "test_auth_step4b.dpapi"
    storage = LocalStorage(db_path=db_path)

    # Đồng hồ giả lập có thể điều khiển trong test
    clock = {
        "wall": 1795538000.0,
        "mono": 1000.0,
    }

    screentime = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=server.active_policy,
        dry_run=True,
        monotonic_fn=lambda: clock["mono"],
        wall_time_fn=lambda: clock["wall"],
    )
    app_controller = AppController(
        storage=storage,
        policy_dict=server.active_policy,
        dry_run=True,
        monotonic_fn=lambda: clock["mono"],
        wall_time_fn=lambda: clock["wall"],
    )
    dns_proxy = LocalDnsProxy(
        storage=storage,
        policy=server.active_policy,
        host="127.0.0.1",
        port=0,
        upstream_resolver=_fake_upstream_dns_resolver,
        monotonic_fn=lambda: clock["mono"],
        wall_time_fn=lambda: clock["wall"],
    )
    dns_host, dns_port = dns_proxy.start()

    auth_mgr = AuthManager(
        server_url=server.base_url,
        dpapi_path=dpapi_path,
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
    )
    auth_mgr.enroll(
        server_url=server.base_url,
        enroll_code="A7K9-M2P4",
        device_name="TEST-LAPTOP-STEP4B",
    )

    # Lưu cấu hình thiết bị vào LocalStorage để Enforcer lấy đúng device_id / child_id
    storage.save_device_config(
        device_id=server.device_id,
        child_id=server.child_id,
        refresh_token=server.current_refresh_token,
        policy_secret=server.policy_secret,
        enrolled_at=int(clock["wall"]),
    )

    dispatcher = CommandDispatcher(
        storage=storage,
        dns_proxy=dns_proxy,
        app_controller=app_controller,
        screentime=screentime,
        auth_manager=auth_mgr,
        safe_mode=True,
        now_fn=lambda: int(clock["wall"]),
    )
    sync_client = SyncClient(
        auth_manager=auth_mgr,
        storage=storage,
        command_dispatcher=dispatcher,
        dns_proxy=dns_proxy,
        app_controller=app_controller,
        screentime=screentime,
        safe_mode=True,
        wall_time_fn=lambda: clock["wall"],
        monotonic_fn=lambda: clock["mono"],
    )
    dispatcher.set_sync_policy_callback(sync_client.sync_policy_if_needed)

    try:
        yield {
            "tmp_path": tmp_path,
            "pki": pki,
            "server": server,
            "storage": storage,
            "dpapi_path": dpapi_path,
            "db_path": db_path,
            "clock": clock,
            "screentime": screentime,
            "app_controller": app_controller,
            "dns_proxy": dns_proxy,
            "dns_host": dns_host,
            "dns_port": dns_port,
            "auth_manager": auth_mgr,
            "dispatcher": dispatcher,
            "sync_client": sync_client,
        }
    finally:
        auth_mgr.close()
        dns_proxy.stop()
        server.stop()


# ==============================================================================
# Kịch bản 1: Heartbeat & Chống chỉnh đồng hồ (M6)
# ==============================================================================
def test_01_heartbeat_and_clock_skew_monotonic_protection_m6(
    mock_env: dict[str, Any],
) -> None:
    server: MockOgkServerController = mock_env["server"]
    sync_client: SyncClient = mock_env["sync_client"]
    clock: dict[str, float] = mock_env["clock"]

    # Mock Server trả server_time lệch +300 giây so với đồng hồ hệ thống của Agent (> ngưỡng ±120s)
    clock["wall"] = 1795538000.0
    clock["mono"] = 1000.0
    server.server_time = 1795538300  # lệch +300s

    hb_res = sync_client.send_heartbeat()
    assert hb_res["ok"] is True
    assert hb_res["clock_skew_detected"] is True
    assert hb_res["clock_skew_detected_sec"] == 300
    assert sync_client.clock_skew_detected is True
    assert sync_client.clock_skew_detected_sec == 300

    # Giả lập trẻ chỉnh lùi đồng hồ Windows 2 tiếng (-7200s), trong khi monotonic clock tăng +45s
    clock["wall"] = 1795538000.0 - 7200.0
    clock["mono"] = 1045.0

    # Thời gian chuẩn phải được tính theo server_time + Δmonotonic_clock (1795538300 + 45 = 1795538345)
    trusted_ts = sync_client.get_trusted_time()
    assert trusted_ts == 1795538345

    # Ở nhịp Heartbeat tiếp theo, Agent gửi kèm clock_skew_detected_sec=300 lên Server để ghi Audit Log
    server.server_time = 1795538345
    sync_client.send_heartbeat()
    assert len(server.heartbeat_requests) >= 2
    assert server.heartbeat_requests[1]["clock_skew_detected_sec"] == 300


# ==============================================================================
# Kịch bản 2: Fail-Open sau 4 ngày mất kết nối (M5)
# ==============================================================================
def test_02_fail_open_activates_after_4_days_offline_and_recovers_m5(
    mock_env: dict[str, Any],
) -> None:
    server: MockOgkServerController = mock_env["server"]
    storage: LocalStorage = mock_env["storage"]
    sync_client: SyncClient = mock_env["sync_client"]
    dns_proxy: LocalDnsProxy = mock_env["dns_proxy"]
    screentime: ScreenTimeEnforcer = mock_env["screentime"]
    app_controller: AppController = mock_env["app_controller"]
    clock: dict[str, float] = mock_env["clock"]

    now_ts = int(clock["wall"])
    # Giả lập mốc last_sync_success cách đây > 4 ngày (345600s + 500s)
    old_sync_ts = now_ts - (FAIL_OPEN_THRESHOLD_SEC + 500)
    storage.update_sync_state(
        last_server_contact_ts=old_sync_ts,
        last_sync_success=old_sync_ts,
        fail_open_active=False,
    )
    assert sync_client.fail_open_active is False

    # Giả lập mất mạng / Server sập (HTTP 503)
    server.heartbeat_503 = True
    hb_offline = sync_client.send_heartbeat()

    assert hb_offline["ok"] is False
    assert hb_offline["offline"] is True
    assert hb_offline["fail_open_active"] is True
    assert sync_client.fail_open_active is True
    assert storage.get_sync_state()["fail_open_active"] is True

    # Cả 3 Enforcer đều được thông báo chuyển sang chế độ Fail-Open
    assert dns_proxy.fail_open_active is True
    assert screentime.fail_open_active is True
    assert app_controller.fail_open_active is True

    # Khi Server có mạng trở lại -> Heartbeat thành công, tự động tắt Fail-Open
    server.heartbeat_503 = False
    server.server_time = now_ts + 10
    hb_recovered = sync_client.send_heartbeat()

    assert hb_recovered["ok"] is True
    assert hb_recovered["fail_open_active"] is False
    assert sync_client.fail_open_active is False
    assert storage.get_sync_state()["fail_open_active"] is False
    assert storage.get_sync_state()["last_sync_success"] == now_ts + 10
    assert dns_proxy.fail_open_active is False
    assert screentime.fail_open_active is False
    assert app_controller.fail_open_active is False


# ==============================================================================
# Kịch bản 3: HMAC Policy & Nạp nóng DnsProxy thật qua UDP
# ==============================================================================
def test_03_hmac_policy_verification_and_live_dns_proxy_hot_reload(
    mock_env: dict[str, Any],
) -> None:
    server: MockOgkServerController = mock_env["server"]
    storage: LocalStorage = mock_env["storage"]
    sync_client: SyncClient = mock_env["sync_client"]
    dns_host: str = mock_env["dns_host"]
    dns_port: int = mock_env["dns_port"]

    # 0. Nạp Policy v1 ban đầu (chưa chặn blocked-demo.test)
    policy_v1 = _build_sample_policy(
        policy_version=1,
        blocked_domains=["example-social.com"],
    )
    server.set_policy(policy_v1)
    res_v1 = sync_client.sync_policy_if_needed(latest_policy_version=1, force=True)
    assert res_v1["ok"] is True
    assert res_v1["hmac_valid"] is True
    assert res_v1["policy_version"] == 1

    # Query UDP thực tế tới blocked-demo.test -> lúc này được phép (NOERROR)
    dns_before = _query_dns_over_udp(dns_host, dns_port, "blocked-demo.test")
    assert dns_before.header.rcode == RCODE.NOERROR

    # 1. Gửi Policy v2 bị sửa trộm 1 ký tự sau khi ký HMAC (sai chữ ký HMAC-SHA256)
    policy_v2_original = _build_sample_policy(
        policy_version=2,
        blocked_domains=["example-social.com", "blocked-demo.test"],
        reason_text="Trò chơi bị hạn chế theo khung giờ học tập",
    )
    policy_v2_tampered = _build_sample_policy(
        policy_version=2,
        blocked_domains=["example-social.com", "blocked-demo.test"],
        reason_text="Trò chơi bị hạn chế theo khung giờ học tậP",  # sửa 1 ký tự 'p' -> 'P'
    )
    server.set_policy(
        policy_v2_original,
        override_policy_obj_after_sign=policy_v2_tampered,
    )

    res_tampered = sync_client.sync_policy_if_needed(latest_policy_version=2)
    assert res_tampered["ok"] is False
    assert res_tampered["synced"] is False
    assert res_tampered["hmac_valid"] is False

    # Luật cũ (version 1) vẫn giữ nguyên trong LocalStorage và DnsProxy
    cached_after_tamper = storage.get_policy()
    assert cached_after_tamper is not None
    assert cached_after_tamper["policy_version"] == 1
    dns_after_tamper = _query_dns_over_udp(dns_host, dns_port, "blocked-demo.test")
    assert dns_after_tamper.header.rcode == RCODE.NOERROR

    # 2. Gửi Policy v2 hợp lệ (đúng chữ ký HMAC-SHA256) chặn thêm blocked-demo.test
    server.set_policy(policy_v2_original)
    res_v2 = sync_client.sync_policy_if_needed(latest_policy_version=2)
    assert res_v2["ok"] is True
    assert res_v2["synced"] is True
    assert res_v2["hmac_valid"] is True
    assert res_v2["policy_version"] == 2

    # LocalStorage đã lưu version 2 và DnsProxy đang chạy lập tức trả NXDOMAIN cho blocked-demo.test
    cached_v2 = storage.get_policy()
    assert cached_v2 is not None
    assert cached_v2["policy_version"] == 2

    dns_after_valid = _query_dns_over_udp(dns_host, dns_port, "blocked-demo.test")
    assert dns_after_valid.header.rcode == RCODE.NXDOMAIN


# ==============================================================================
# Kịch bản 4: Đẩy sự kiện theo lô (/api/v1/events/batch) & Chống mất dữ liệu khi 503
# ==============================================================================
def test_04_flush_events_250_split_into_200_and_50_with_503_retry_preservation(
    mock_env: dict[str, Any],
) -> None:
    server: MockOgkServerController = mock_env["server"]
    storage: LocalStorage = mock_env["storage"]
    sync_client: SyncClient = mock_env["sync_client"]

    # Ghi 250 sự kiện vào SQLite event_queue
    for i in range(250):
        storage.enqueue_event(
            ts=1795537500 + i,
            device_id=server.device_id,
            child_id=server.child_id,
            event_type="blocked_domain" if i % 2 == 0 else "domain_query",
            subject=f"site-{i}.example.com",
            duration_sec=0,
            policy_id=105,
        )

    # Bước 1: Giả lập Server trả về HTTP 503 ở lô đầu tiên
    server.events_batch_503 = True
    fail_res = sync_client.flush_events()
    assert fail_res["ok"] is False
    assert fail_res["status_code"] == 503
    assert fail_res["batches_sent"] == 0
    assert fail_res["events_sent"] == 0
    failed_batch_key = fail_res["pending_idempotency_key"]
    assert isinstance(failed_batch_key, str) and failed_batch_key.startswith("1-")

    # Bước 2: Server khôi phục (HTTP 200) -> gọi lại flush_events()
    server.events_batch_503 = False
    ok_res = sync_client.flush_events()

    assert ok_res["ok"] is True
    assert ok_res["batches_sent"] == 2
    assert ok_res["events_sent"] == 250
    assert ok_res["batch_sizes"] == [200, 50]
    # Lô 1 khi gửi lại phải giữ nguyên đúng idempotency_key đã sinh ở lần lỗi 503
    assert ok_res["batch_keys"][0] == failed_batch_key
    assert ok_res["batch_keys"][1].startswith("201-")

    # Xác nhận trên Mock Server nhận đúng 2 lô (200 + 50) và hàng đợi SQLite đã hết sự kiện chưa gửi
    assert len(server.events_batches_received) == 2
    assert len(server.events_batches_received[0]["events"]) == 200
    assert len(server.events_batches_received[1]["events"]) == 50
    assert storage.get_unsynced_batch() is None


# ==============================================================================
# Kịch bản 5: WebSocket lệnh khẩn (< 5s) thực thi thật SYNC_POLICY & ADD_TIME
# ==============================================================================
def test_05_websocket_emergency_commands_sync_policy_and_add_time_under_2s(
    mock_env: dict[str, Any],
) -> None:
    server: MockOgkServerController = mock_env["server"]
    auth_mgr: AuthManager = mock_env["auth_manager"]
    dispatcher: CommandDispatcher = mock_env["dispatcher"]
    screentime: ScreenTimeEnforcer = mock_env["screentime"]
    dns_host: str = mock_env["dns_host"]
    dns_port: int = mock_env["dns_port"]
    pki: dict[str, Any] = mock_env["pki"]

    # Chuẩn bị Policy v3 trên Server chặn thêm ws-emergency-blocked.test
    policy_v3 = _build_sample_policy(
        policy_version=3,
        blocked_domains=["ws-emergency-blocked.test"],
    )
    server.set_policy(policy_v3)

    initial_quota_sec = screentime.daily_quota_sec
    ws_client = WsClient(
        auth_manager=auth_mgr,
        command_dispatcher=dispatcher,
        ws_url=server.ws_url,
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
    )

    async def _run_scenario() -> None:
        ws_task = asyncio.create_task(ws_client.run_forever())
        try:
            # Chờ Agent kết nối thành công vào Mock WSS Server
            connected = await asyncio.to_thread(
                server.ws_client_connected_event.wait,
                3.0,
            )
            assert connected is True

            # 1. Bắn lệnh khẩn SYNC_POLICY (command_id=501)
            server.ws_ack_event.clear()
            t0 = time.monotonic()
            await asyncio.to_thread(
                server.send_ws_command,
                {
                    "msg_type": "COMMAND",
                    "command_id": 501,
                    "type": "SYNC_POLICY",
                    "payload": {"latest_policy_version": 3},
                    "issued_at": 1795538100,
                },
            )
            got_ack_1 = await asyncio.to_thread(server.ws_ack_event.wait, 2.0)
            elapsed_1 = time.monotonic() - t0
            assert got_ack_1 is True
            assert elapsed_1 < 2.0

            # 2. Bắn lệnh khẩn ADD_TIME (+15 phút, command_id=502)
            server.ws_ack_event.clear()
            t1 = time.monotonic()
            await asyncio.to_thread(
                server.send_ws_command,
                {
                    "msg_type": "COMMAND",
                    "command_id": 502,
                    "type": "ADD_TIME",
                    "payload": {"minutes": 15},
                    "issued_at": 1795538105,
                },
            )
            got_ack_2 = await asyncio.to_thread(server.ws_ack_event.wait, 2.0)
            elapsed_2 = time.monotonic() - t1
            assert got_ack_2 is True
            assert elapsed_2 < 2.0
        finally:
            await ws_client.stop()
            await asyncio.wait_for(ws_task, timeout=3.0)

    asyncio.run(_run_scenario())

    # Xác nhận Mock WSS Server đã nhận đủ 2 gói ACK hợp lệ
    assert len(server.ws_acks_received) == 2
    ack_501 = next(a for a in server.ws_acks_received if a["command_id"] == 501)
    ack_502 = next(a for a in server.ws_acks_received if a["command_id"] == 502)
    assert ack_501["msg_type"] == "ACK"
    assert ack_501["status"] == "EXECUTED"
    assert ack_502["msg_type"] == "ACK"
    assert ack_502["status"] == "EXECUTED"
    assert "15" in ack_502["detail"]

    # Xác nhận SYNC_POLICY đã nạp nóng vào DnsProxy và ADD_TIME đã cộng đúng +900s (15 phút)
    dns_reply = _query_dns_over_udp(dns_host, dns_port, "ws-emergency-blocked.test")
    assert dns_reply.header.rcode == RCODE.NXDOMAIN
    assert screentime.daily_quota_sec == initial_quota_sec + (15 * 60)


# ==============================================================================
# Kịch bản 6: Chống chạy trùng (Dual Delivery: WebSocket + Heartbeat pending_commands)
# ==============================================================================
def test_06_idempotent_dual_delivery_executes_once_but_acks_both_channels(
    mock_env: dict[str, Any],
) -> None:
    server: MockOgkServerController = mock_env["server"]
    auth_mgr: AuthManager = mock_env["auth_manager"]
    dispatcher: CommandDispatcher = mock_env["dispatcher"]
    sync_client: SyncClient = mock_env["sync_client"]
    screentime: ScreenTimeEnforcer = mock_env["screentime"]
    storage: LocalStorage = mock_env["storage"]
    pki: dict[str, Any] = mock_env["pki"]

    base_quota_sec = screentime.daily_quota_sec
    dual_command = {
        "msg_type": "COMMAND",
        "command_id": 601,
        "type": "ADD_TIME",
        "payload": {"minutes": 20},
        "issued_at": 1795538200,
    }

    # Bước 1: Bắn command_id=601 qua WebSocket
    ws_client = WsClient(
        auth_manager=auth_mgr,
        command_dispatcher=dispatcher,
        ws_url=server.ws_url,
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
    )

    async def _deliver_via_ws() -> None:
        ws_task = asyncio.create_task(ws_client.run_forever())
        try:
            connected = await asyncio.to_thread(
                server.ws_client_connected_event.wait,
                3.0,
            )
            assert connected is True
            server.ws_ack_event.clear()
            await asyncio.to_thread(server.send_ws_command, dual_command)
            got_ack = await asyncio.to_thread(server.ws_ack_event.wait, 2.0)
            assert got_ack is True
        finally:
            await ws_client.stop()
            await asyncio.wait_for(ws_task, timeout=3.0)

    asyncio.run(_deliver_via_ws())

    # Sau lần 1 (qua WS): hạn mức tăng đúng +20 phút (+1200 giây)
    assert screentime.daily_quota_sec == base_quota_sec + (20 * 60)
    assert dispatcher.execution_counts["ADD_TIME"] == 1
    assert storage.is_command_processed(601) is True

    # Bước 2: Server tiếp tục trả lại đúng command_id=601 trong pending_commands của Heartbeat
    server.pending_commands.append({
        "command_id": 601,
        "type": "ADD_TIME",
        "payload": {"minutes": 20},
        "issued_at": 1795538200,
    })

    hb_res = sync_client.send_heartbeat()
    assert hb_res["ok"] is True
    assert len(hb_res["pending_commands"]) == 1
    cmd_report = hb_res["pending_commands"][0]
    assert cmd_report["command_id"] == 601
    assert cmd_report["already_processed"] is True
    assert cmd_report["ack_sent"] is True

    # Xác nhận lệnh CHỈ thực thi ĐÚNG 1 LẦN (không cộng trùng +20 phút lần 2)
    assert screentime.daily_quota_sec == base_quota_sec + (20 * 60)
    assert dispatcher.execution_counts["ADD_TIME"] == 1
    assert dispatcher.duplicate_count == 1

    # Nhưng cả hai kênh (WebSocket và REST /api/v1/commands/601/ack) đều nhận được ACK đầy đủ
    assert any(a["command_id"] == 601 and a["status"] == "EXECUTED" for a in server.ws_acks_received)
    assert any(a["command_id"] == 601 and a["status"] == "EXECUTED" for a in server.rest_command_acks)


# ==============================================================================
# Kịch bản 7: WebSocket mã đóng 4001 (Refresh & Reconnect) & 4003 (REVOKED)
# ==============================================================================
def test_07_websocket_close_4001_refreshes_token_and_4003_revokes_permanently(
    mock_env: dict[str, Any],
) -> None:
    server: MockOgkServerController = mock_env["server"]
    auth_mgr: AuthManager = mock_env["auth_manager"]
    dispatcher: CommandDispatcher = mock_env["dispatcher"]
    dpapi_path: Path = mock_env["dpapi_path"]
    pki: dict[str, Any] = mock_env["pki"]

    # Kiểm tra công thức Exponential Backoff chuẩn: 1s -> 2s -> 4s -> 8s -> 16s -> max 30s
    backoff_seq = [compute_exponential_backoff(i) for i in range(7)]
    assert backoff_seq == [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0]

    # Phần A: Lần kết nối đầu tiên gặp mã đóng 4001 -> tự gọi /api/v1/auth/refresh và kết nối lại thành công
    server.ws_close_with_4001_once = True

    ws_client_4001 = WsClient(
        auth_manager=auth_mgr,
        command_dispatcher=dispatcher,
        ws_url=server.ws_url,
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
        backoff_base_sec=0.05,
        backoff_max_sec=0.2,
    )

    async def _run_4001_flow() -> None:
        ws_task = asyncio.create_task(ws_client_4001.run_forever())
        try:
            connected = await asyncio.to_thread(
                server.ws_client_connected_event.wait,
                3.0,
            )
            assert connected is True

            # Sau khi reconnect bằng token mới, bắn thử lệnh LOCK (safe_mode=True) để xác nhận kênh sống
            server.ws_ack_event.clear()
            await asyncio.to_thread(
                server.send_ws_command,
                {
                    "msg_type": "COMMAND",
                    "command_id": 701,
                    "type": "LOCK",
                    "payload": {"reason": "Kiểm tra sau khi refresh 4001"},
                    "issued_at": 1795538300,
                },
            )
            got_ack = await asyncio.to_thread(server.ws_ack_event.wait, 2.0)
            assert got_ack is True
        finally:
            await ws_client_4001.stop()
            await asyncio.wait_for(ws_task, timeout=3.0)

    asyncio.run(_run_4001_flow())

    assert ws_client_4001.refresh_on_4001_count == 1
    assert server.refresh_call_count == 1
    assert auth_mgr.access_token == server.rotated_access_token
    assert dpapi_path.is_file()

    # Phần B: Server đóng WebSocket với mã 4003 (REVOKED) -> dừng vĩnh viễn và xóa sạch credential DPAPI
    server.ws_close_with_4003 = True
    ws_client_4003 = WsClient(
        auth_manager=auth_mgr,
        command_dispatcher=dispatcher,
        ws_url=server.ws_url,
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
        backoff_base_sec=0.05,
        backoff_max_sec=0.2,
    )

    with pytest.raises(DeviceRevokedError):
        asyncio.run(ws_client_4003.run_forever(max_cycles=3))

    assert ws_client_4003.is_revoked is True
    assert ws_client_4003.connect_attempts == 1  # Dừng ngay lập tức, không retry
    assert auth_mgr.access_token is None
    assert not dpapi_path.exists()


# ==============================================================================
# Kiểm thử bổ sung: LOCK / UNLOCK / WIPE_LOCAL_DATA & CLI sync_runner --once
# ==============================================================================
def test_08_unlock_wipe_local_data_and_sync_runner_cli_once(
    mock_env: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    server: MockOgkServerController = mock_env["server"]
    dispatcher: CommandDispatcher = mock_env["dispatcher"]
    screentime: ScreenTimeEnforcer = mock_env["screentime"]
    storage: LocalStorage = mock_env["storage"]
    dpapi_path: Path = mock_env["dpapi_path"]
    db_path: Path = mock_env["db_path"]
    pki: dict[str, Any] = mock_env["pki"]

    # 1. Kiểm tra CLI `python -m agent.network.sync_runner --once --safe-mode`
    exit_code = sync_runner_main([
        "--server",
        server.base_url,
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
    assert exit_code == 0
    captured = capsys.readouterr()
    full_output = captured.out + captured.err
    assert "TÓM TẮT VÒNG ĐỒNG BỘ #1" in full_output
    # Tuyệt đối không rò rỉ bất kỳ secret nào ra stdout/stderr
    assert server.current_access_token not in full_output
    assert server.current_refresh_token not in full_output
    assert server.policy_secret not in full_output

    # 2. Kiểm tra lệnh LOCK -> UNLOCK trong safe_mode
    lock_res = dispatcher.dispatch({
        "command_id": 801,
        "type": "LOCK",
        "payload": {"reason": "Đến giờ đi ngủ"},
    })
    assert lock_res.status == "EXECUTED"
    assert screentime.lock_active is True

    unlock_res = dispatcher.dispatch({
        "command_id": 802,
        "type": "UNLOCK",
        "payload": {},
    })
    assert unlock_res.status == "EXECUTED"
    assert screentime.lock_active is False

    # 3. Kiểm tra lệnh WIPE_LOCAL_DATA xóa sự kiện/cache cục bộ NHƯNG giữ nguyên DPAPI và gửi ACK thành công
    auth_mgr: AuthManager = mock_env["auth_manager"]
    storage.enqueue_event(
        ts=1795538000,
        device_id=server.device_id,
        child_id=server.child_id,
        event_type="app_start",
        subject="chrome.exe",
        duration_sec=0,
        policy_id=105,
    )
    assert dpapi_path.exists()
    assert auth_mgr.access_token is not None

    wipe_res = dispatcher.dispatch({
        "command_id": 803,
        "type": "WIPE_LOCAL_DATA",
        "payload": {"wipe_before_ts": 1795539000},
    })
    assert wipe_res.status == "EXECUTED"
    assert storage.get_unsynced_batch() is None
    # Theo Hợp đồng 1: WIPE_LOCAL_DATA KHÔNG xóa DPAPI, token trên RAM hay device_config
    assert dpapi_path.exists()
    assert auth_mgr.access_token is not None
    assert storage.get_device_config() is not None
    # Đọc lại từ tệp DPAPI vừa được bảo toàn (sau vòng xoay token của bước 1) và gửi REST ACK thành công
    with AuthManager(
        server_url=server.base_url,
        dpapi_path=dpapi_path,
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
    ) as post_wipe_auth:
        post_wipe_sync = SyncClient(
            auth_manager=post_wipe_auth,
            storage=storage,
            command_dispatcher=dispatcher,
            safe_mode=True,
        )
        ack_ok = post_wipe_sync.ack_command_rest(
            wipe_res.command_id,
            status=wipe_res.status,
            executed_at=wipe_res.executed_at,
            detail=wipe_res.detail,
        )
    assert ack_ok is True
    assert any(
        a["command_id"] == 803 and a["status"] == "EXECUTED"
        for a in server.rest_command_acks
    )


# ==============================================================================
# Kịch bản 9: Biên độ & Tính ngẫu nhiên của Random Jitter ±20% (Chống Thundering Herd)
# ==============================================================================
def test_09_backoff_jitter_range_and_randomness() -> None:
    samples = [compute_backoff_delay(4.0, max_delay=30.0) for _ in range(200)]

    # 100% mẫu ở mức nền 4.0s (jitter ±20%) bắt buộc nằm trong đoạn [3.2, 4.8]
    assert all(3.2 <= val <= 4.8 for val in samples)

    # Chứng minh phân phối ngẫu nhiên thực sự (không hardcode hằng số)
    distinct_values = set(samples)
    assert len(distinct_values) >= 150


# ==============================================================================
# Kịch bản 10: Tuân thủ trần tối đa (max_delay=30.0s) & Giá trị biên (0.0s / âm)
# ==============================================================================
def test_10_backoff_jitter_max_delay_ceiling_and_boundary_values() -> None:
    # Tại mốc trần 30.0s và khi base_delay vượt trần (60.0s), mọi mẫu phải nằm trong [24.0, 30.0]
    samples_at_cap = [compute_backoff_delay(30.0, max_delay=30.0) for _ in range(200)]
    samples_over_cap = [compute_backoff_delay(60.0, max_delay=30.0) for _ in range(200)]

    assert all(24.0 <= val <= 30.0 for val in samples_at_cap)
    assert all(24.0 <= val <= 30.0 for val in samples_over_cap)
    assert len(set(samples_at_cap)) >= 50
    assert len(set(samples_over_cap)) >= 50

    # Giá trị biên <= 0 trả về đúng 0.0
    assert compute_backoff_delay(0.0, max_delay=30.0) == 0.0
    assert compute_backoff_delay(-5.0, max_delay=30.0) == 0.0
    assert compute_backoff_delay(4.0, max_delay=0.0) == 0.0


# ==============================================================================
# Kịch bản 11: Chặn hồi quy RuntimeWarning cho CLI (PEP 562 Lazy Import)
# ==============================================================================
def test_11_cli_modules_no_runtime_warning_and_pep562_lazy_exports() -> None:
    for mod_name in ("agent.network.auth_manager", "agent.network.sync_runner"):
        proc = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::RuntimeWarning",
                "-m",
                mod_name,
                "--help",
            ],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
            check=False,
        )
        assert proc.returncode == 0, (
            f"Lệnh python -m {mod_name} --help thất bại (code={proc.returncode}):\n"
            f"STDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
        )
        assert "RuntimeWarning" not in proc.stderr

    # Kiểm tra toàn bộ symbol trong agent.network.__all__ đều truy cập được qua PEP 562 __getattr__
    for symbol_name in agent_network_pkg.__all__:
        resolved = getattr(agent_network_pkg, symbol_name)
        assert resolved is not None

