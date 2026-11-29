"""
Bộ kiểm thử thực tế cho Bước 4a — Lớp kết nối TLS 1.2+ Certificate Pinning
và Quản lý Xác thực Token (`agent.network`).

Sử dụng `http.server.ThreadingHTTPServer` + `ssl.SSLContext` chạy thật trên `127.0.0.1`
và sinh chứng chỉ X.509 động trong `tmp_path` bằng thư viện `cryptography`:
- 1 cặp Root CA + Server cert hợp lệ có SAN `IP:127.0.0.1, DNS:localhost`.
- 1 cặp Rogue CA + Server cert giả mạo MITM.

Kiểm thử đủ 8 kịch bản bắt buộc:
1. TLS hợp lệ & Pinning thành công (xác nhận giao thức thực tế >= TLS 1.2).
2. Chặn MITM ở tầng TLS (Rogue cert -> ném `CertificatePinningError`, request không vào handler).
3. Chặn sửa trộm `root_ca.crt` / sai `root_ca_sha256.txt` (ném `CertificatePinningError` trước khi mở socket).
4. DPAPI `CURRENT_USER` & không lưu plaintext; sửa 1 byte trong file -> ném `CredentialStorageError`.
5. Luồng `enroll()` chuẩn: gọi `/api/v1/enroll`, lưu DPAPI, xác nhận `access_token` chỉ nằm trên RAM.
6. Xoay vòng Token & Đồng thời (Concurrent 401): 3 thread cùng gặp 401 -> chỉ gọi `/api/v1/auth/refresh`
   đúng 1 lần, xoay `refresh_token` trên đĩa, cả 3 thread đều nhận HTTP 200 ở lần thử lại.
7. Thu hồi thiết bị (403 `REVOKED`): ném `DeviceRevokedError`, không retry, xóa sạch tệp DPAPI và RAM.
8. Bền bỉ khi lỗi mạng (Transient 5xx / Connection Error): trả 503 hoặc sập kết nối -> KHÔNG xóa tệp DPAPI.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import sys
import threading
from typing import Any
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.network.auth_manager import (
    AuthManager,
    CredentialStorageError,
    DeviceRevokedError,
    DpapiSecretStore,
    ReEnrollmentRequiredError,
    get_device_fingerprint,
    main as auth_cli_main,
)
from agent.network.tls_client import (
    CertificatePinningError,
    build_pinned_ssl_context,
    check_tls_connection,
    create_async_httpx_client,
    create_httpx_client,
    normalize_sha256_pin,
    verify_root_ca_pin,
)


def _generate_ca_and_server_certs(
    out_dir: Path,
    prefix: str,
    common_name: str,
) -> dict[str, Path | str]:
    """
    Sinh động cặp chứng chỉ (Root CA + Server Cert có SAN `IP:127.0.0.1, DNS:localhost`)
    trong thư mục `out_dir` (thuộc `tmp_path` của pytest).
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)

    # 1. Sinh khóa và chứng chỉ Root CA
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids Test"),
        x509.NameAttribute(NameOID.COMMON_NAME, f"{common_name} Root CA"),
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

    # 2. Sinh khóa và chứng chỉ Server được ký bởi Root CA trên, có SAN IP:127.0.0.1 & DNS:localhost
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids Test"),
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

    ca_cert_path = out_dir / f"{prefix}_root_ca.crt"
    ca_pin_path = out_dir / f"{prefix}_root_ca_sha256.txt"
    server_cert_path = out_dir / f"{prefix}_server.crt"
    server_key_path = out_dir / f"{prefix}_server.key"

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


class _QuietThreadingHTTPSServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bỏ qua log lỗi socket khi client chủ động ngắt TLS handshake (test MITM)."""

    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Không in traceback ra stderr khi client từ chối chứng chỉ Rogue CA
        pass


class MockHttpsServerController:
    """
    Bộ điều khiển Mock HTTPS Server chạy thật trên `127.0.0.1` phục vụ 8 kịch bản kiểm thử.
    Mô phỏng chuẩn các endpoint theo `docs/api_contract_v1.md`:
    - `POST /api/v1/enroll`
    - `POST /api/v1/auth/refresh`
    - `GET /api/v1/policy`
    - `POST /api/v1/heartbeat`
    """

    def __init__(self, server_cert_path: Path, server_key_path: Path) -> None:
        self.server_cert_path = server_cert_path
        self.server_key_path = server_key_path
        self.lock = threading.Lock()

        # Bộ đếm & trạng thái kiểm thử
        self.total_handler_hits = 0
        self.enroll_calls: list[dict[str, Any]] = []
        self.refresh_call_count = 0
        self.policy_call_count = 0
        self.last_tls_version: str = ""

        # Token hợp lệ hiện tại trên Mock Server
        self.expected_enroll_code = "A7K9-M2P4"
        self.device_id = "12-550e8400-e29b-41d4-a716-446655440000"
        self.child_id = 3
        self.current_access_token = "jwt-access-initial-v1"
        self.current_refresh_token = "opaque-refresh-initial-v1"
        self.rotated_access_token = "jwt-access-rotated-v2"
        self.rotated_refresh_token = "opaque-refresh-rotated-v2"
        self.policy_secret = (
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        )

        # Cờ điều khiển kịch bản lỗi
        self.force_revoked_403 = False
        self.force_503_error = False

        # Rào chắn tùy chọn để đồng bộ nhiều thread cùng nhận 401 trước khi thread nào kịp refresh
        self.concurrent_401_barrier: threading.Barrier | None = None

        self._httpd: _QuietThreadingHTTPSServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def start(self) -> None:
        controller = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                # Giữ output pytest sạch sẽ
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

            def _record_hit(self) -> None:
                with controller.lock:
                    controller.total_handler_hits += 1
                    if isinstance(self.connection, ssl.SSLSocket):
                        controller.last_tls_version = self.connection.version() or ""

            def do_GET(self) -> None:
                self._record_hit()

                if self.path == "/api/v1/policy":
                    with controller.lock:
                        controller.policy_call_count += 1
                        is_revoked = controller.force_revoked_403
                        is_503 = controller.force_503_error
                        valid_access = controller.current_access_token
                        barrier = controller.concurrent_401_barrier

                    if is_503:
                        self._send_json(
                            503,
                            {
                                "error_code": "SERVICE_UNAVAILABLE",
                                "message": "Server temporarily overloaded",
                            },
                        )
                        return

                    if is_revoked:
                        self._send_json(
                            403,
                            {
                                "error_code": "REVOKED",
                                "message": "Device has been revoked by parent",
                            },
                        )
                        return

                    auth_header = self.headers.get("Authorization") or ""
                    if auth_header != f"Bearer {valid_access}":
                        if barrier is not None:
                            try:
                                barrier.wait(timeout=3.0)
                            except threading.BrokenBarrierError:
                                pass
                        self._send_json(
                            401,
                            {
                                "error_code": "TOKEN_EXPIRED",
                                "message": "Access token has expired",
                            },
                        )
                        return

                    self._send_json(
                        200,
                        {
                            "policy": {
                                "policy_id": 105,
                                "child_id": controller.child_id,
                                "policy_version": 5,
                            },
                            "signature": "mock_hmac_signature",
                            "tls_version": controller.last_tls_version,
                        },
                    )
                    return

                self._send_json(404, {"error_code": "NOT_FOUND", "message": "Not found"})

            def do_POST(self) -> None:
                self._record_hit()
                body = self._read_json_body()

                if self.path == "/api/v1/enroll":
                    with controller.lock:
                        controller.enroll_calls.append(body)

                    if body.get("enroll_code") != controller.expected_enroll_code:
                        self._send_json(
                            403,
                            {
                                "error_code": "INVALID_ENROLL_CODE",
                                "message": "Enroll code is invalid or expired",
                            },
                        )
                        return

                    self._send_json(
                        200,
                        {
                            "device_id": controller.device_id,
                            "child_id": controller.child_id,
                            "access_token": controller.current_access_token,
                            "access_expires_at": 1795538900,
                            "refresh_token": controller.current_refresh_token,
                            "refresh_expires_at": 1796142800,
                            "policy_secret": controller.policy_secret,
                            "server_time": 1795538000,
                        },
                    )
                    return

                if self.path == "/api/v1/auth/refresh":
                    with controller.lock:
                        controller.refresh_call_count += 1
                        expected_dev = controller.device_id
                        expected_ref = controller.current_refresh_token
                        new_acc = controller.rotated_access_token
                        new_ref = controller.rotated_refresh_token

                        if (
                            body.get("device_id") != expected_dev
                            or body.get("refresh_token") != expected_ref
                        ):
                            self._send_json(
                                401,
                                {
                                    "error_code": "INVALID_REFRESH_TOKEN",
                                    "message": "Refresh token expired or already rotated",
                                },
                            )
                            return

                        # Xoay vòng token trên Mock Server
                        controller.current_access_token = new_acc
                        controller.current_refresh_token = new_ref

                    self._send_json(
                        200,
                        {
                            "access_token": new_acc,
                            "access_expires_at": 1795539800,
                            "refresh_token": new_ref,
                            "refresh_expires_at": 1796149900,
                            "server_time": 1795538900,
                        },
                    )
                    return

                self._send_json(404, {"error_code": "NOT_FOUND", "message": "Not found"})

        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(
            certfile=str(self.server_cert_path),
            keyfile=str(self.server_key_path),
        )

        httpd = _QuietThreadingHTTPSServer(("127.0.0.1", 0), Handler)
        httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)
        self.port = int(httpd.server_address[1])
        self._httpd = httpd

        self._thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


@pytest.fixture
def pki_material(tmp_path: Path) -> dict[str, dict[str, Path | str]]:
    """
    Fixture sinh 2 bộ chứng chỉ độc lập trong `tmp_path`:
    - `trusted`: Root CA hợp lệ + Server cert có SAN `IP:127.0.0.1, DNS:localhost`.
    - `rogue`: Rogue CA giả mạo + Rogue Server cert có cùng SAN `IP:127.0.0.1, DNS:localhost` (mô phỏng MITM).
    """
    trusted = _generate_ca_and_server_certs(
        tmp_path / "trusted_pki",
        prefix="trusted",
        common_name="Familio Trusted",
    )
    rogue = _generate_ca_and_server_certs(
        tmp_path / "rogue_pki",
        prefix="rogue",
        common_name="Evil MITM",
    )
    return {"trusted": trusted, "rogue": rogue}


@pytest.fixture
def trusted_https_server(
    pki_material: dict[str, dict[str, Path | str]]
) -> MockHttpsServerController:
    """Khởi chạy Mock HTTPS Server hợp lệ trên `127.0.0.1`."""
    trusted = pki_material["trusted"]
    server = MockHttpsServerController(
        server_cert_path=Path(trusted["server_cert_path"]),
        server_key_path=Path(trusted["server_key_path"]),
    )
    server.start()
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def rogue_https_server(
    pki_material: dict[str, dict[str, Path | str]]
) -> MockHttpsServerController:
    """Khởi chạy Mock HTTPS Server giả mạo (MITM) dùng chứng chỉ ký bởi Rogue CA."""
    rogue = pki_material["rogue"]
    server = MockHttpsServerController(
        server_cert_path=Path(rogue["server_cert_path"]),
        server_key_path=Path(rogue["server_key_path"]),
    )
    server.start()
    try:
        yield server
    finally:
        server.stop()


# ==============================================================================
# KỊCH BẢN 1: TLS hợp lệ & Pinning thành công (giao thức thực tế >= TLS 1.2)
# ==============================================================================
def test_01_valid_tls_and_certificate_pinning_succeeds(
    pki_material: dict[str, dict[str, Path | str]],
    trusted_https_server: MockHttpsServerController,
) -> None:
    trusted = pki_material["trusted"]
    ca_cert_path = Path(trusted["ca_cert_path"])
    ca_pin_path = Path(trusted["ca_pin_path"])

    # 1. Kiểm tra chứng chỉ mặc định của repo (agent/certs/root_ca.crt) cũng khớp mã băm
    repo_pin_hash = verify_root_ca_pin()
    assert len(repo_pin_hash) == 64

    # Kiểm tra chuẩn hóa mã băm với tiền tố SHA256=, dấu : và chữ hoa
    colon_formatted = "  SHA256=" + ":".join(
        repo_pin_hash.upper()[i : i + 2] for i in range(0, 64, 2)
    ) + " \n"
    assert normalize_sha256_pin(colon_formatted) == repo_pin_hash

    # Kiểm tra cấu hình AsyncClient (follow_redirects=False)
    async_client = create_async_httpx_client(
        cert_path=ca_cert_path,
        pin_path=ca_pin_path,
    )
    assert async_client.follow_redirects is False

    # 2. Kiểm tra kết nối TLS tới Mock HTTPS Server hợp lệ
    tls_info = check_tls_connection(
        trusted_https_server.base_url,
        cert_path=ca_cert_path,
        pin_path=ca_pin_path,
    )
    assert tls_info["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert tls_info["pinned_root_ca_sha256"] == trusted["ca_sha256"]

    # 3. Gửi request HTTPS thực tế qua PinnedHttpxClient
    with create_httpx_client(
        cert_path=ca_cert_path,
        pin_path=ca_pin_path,
    ) as client:
        resp = client.get(
            f"{trusted_https_server.base_url}/api/v1/policy",
            headers={"Authorization": f"Bearer {trusted_https_server.current_access_token}"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["policy"]["policy_id"] == 105
        assert data["tls_version"] in ("TLSv1.2", "TLSv1.3")
        assert trusted_https_server.last_tls_version in ("TLSv1.2", "TLSv1.3")


# ==============================================================================
# KỊCH BẢN 2: Chặn MITM ở tầng TLS (Rogue Cert -> CertificatePinningError)
# ==============================================================================
def test_02_mitm_rogue_certificate_blocked_at_tls_layer(
    pki_material: dict[str, dict[str, Path | str]],
    rogue_https_server: MockHttpsServerController,
) -> None:
    trusted = pki_material["trusted"]
    ca_cert_path = Path(trusted["ca_cert_path"])
    ca_pin_path = Path(trusted["ca_pin_path"])

    # Client ghim Trusted Root CA nhưng kết nối tới Server dùng Rogue Cert
    with create_httpx_client(
        cert_path=ca_cert_path,
        pin_path=ca_pin_path,
    ) as client:
        with pytest.raises(CertificatePinningError):
            client.get(f"{rogue_https_server.base_url}/api/v1/policy")

    # Xác nhận request bị chặn cứng ngay ở tầng TLS handshake, KHÔNG đi vào handler của Server
    assert rogue_https_server.total_handler_hits == 0


# ==============================================================================
# KỊCH BẢN 3: Chặn sửa trộm file root_ca.crt / sai root_ca_sha256.txt
# ==============================================================================
def test_03_tampered_root_ca_or_pin_mismatch_fails_before_socket(
    tmp_path: Path,
    pki_material: dict[str, dict[str, Path | str]],
    trusted_https_server: MockHttpsServerController,
) -> None:
    trusted = pki_material["trusted"]
    rogue = pki_material["rogue"]

    # Trường hợp A: Tệp root_ca_sha256.txt chứa mã băm không khớp với root_ca.crt
    wrong_pin_file = tmp_path / "wrong_root_ca_sha256.txt"
    wrong_pin_file.write_text("0" * 64, encoding="utf-8")

    with patch("socket.socket.connect") as mock_connect:
        with pytest.raises(CertificatePinningError):
            build_pinned_ssl_context(
                cert_path=Path(trusted["ca_cert_path"]),
                pin_path=wrong_pin_file,
            )
        with pytest.raises(CertificatePinningError):
            create_httpx_client(
                cert_path=Path(trusted["ca_cert_path"]),
                pin_path=wrong_pin_file,
            )
        # Xác nhận lỗi ném ngay lập tức trước khi mở bất kỳ socket mạng nào
        mock_connect.assert_not_called()

    # Trường hợp B: Kẻ tấn công ghi đè file root_ca.crt bằng chứng chỉ Rogue CA
    tampered_cert_file = tmp_path / "tampered_root_ca.crt"
    tampered_cert_file.write_bytes(Path(rogue["ca_cert_path"]).read_bytes())

    with patch("socket.socket.connect") as mock_connect:
        with pytest.raises(CertificatePinningError):
            verify_root_ca_pin(
                cert_path=tampered_cert_file,
                pin_path=Path(trusted["ca_pin_path"]),
            )
        mock_connect.assert_not_called()

    assert trusted_https_server.total_handler_hits == 0


# ==============================================================================
# KỊCH BẢN 4: DPAPI CURRENT_USER & không lưu plaintext + phát hiện sửa 1 byte
# ==============================================================================
def test_04_dpapi_current_user_no_plaintext_and_tamper_detection(
    tmp_path: Path,
) -> None:
    # Kiểm tra hàm get_device_fingerprint() trả về SHA-256 hex 64 ký tự từ MachineGuid
    fp = get_device_fingerprint()
    assert isinstance(fp, str) and len(fp) == 64

    dpapi_file = tmp_path / "credentials.dpapi"
    store = DpapiSecretStore(file_path=dpapi_file)

    secret_refresh = "SUPER_SECRET_REFRESH_TOKEN_998877665544332211"
    secret_policy = "deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef"
    secret_access = "JWT_ACCESS_TOKEN_MUST_NEVER_TOUCH_DISK"

    store.save({
        "device_id": "12-550e8400-e29b-41d4-a716-446655440000",
        "refresh_token": secret_refresh,
        "policy_secret": secret_policy,
        "server_url": "https://127.0.0.1:8443",
        "child_id": 3,
        "access_token": secret_access,  # Phải bị loại bỏ tự động
    })

    assert dpapi_file.is_file()

    # 1. Đọc thẳng raw bytes trên ổ đĩa -> xác nhận KHÔNG chứa chuỗi plaintext nào
    raw_bytes = dpapi_file.read_bytes()
    assert secret_refresh.encode("utf-8") not in raw_bytes
    assert secret_policy.encode("utf-8") not in raw_bytes
    assert secret_access.encode("utf-8") not in raw_bytes
    assert b"refresh_token" not in raw_bytes
    assert b"policy_secret" not in raw_bytes

    # 2. Giải mã vòng tròn khớp dữ liệu gốc và không có access_token
    loaded = store.load()
    assert loaded is not None
    assert loaded["device_id"] == "12-550e8400-e29b-41d4-a716-446655440000"
    assert loaded["refresh_token"] == secret_refresh
    assert loaded["policy_secret"] == secret_policy
    assert loaded["server_url"] == "https://127.0.0.1:8443"
    assert "access_token" not in loaded

    # 3. Cố ý sửa 1 byte trong tệp DPAPI -> phải ném CredentialStorageError sạch sẽ
    corrupted = bytearray(raw_bytes)
    mid_idx = len(corrupted) // 2
    corrupted[mid_idx] ^= 0xFF
    dpapi_file.write_bytes(bytes(corrupted))

    with pytest.raises(CredentialStorageError):
        store.load()


# ==============================================================================
# KỊCH BẢN 5: Luồng enroll() chuẩn theo Hợp đồng 1
# ==============================================================================
def test_05_enroll_flow_saves_dpapi_without_access_token_on_disk(
    tmp_path: Path,
    pki_material: dict[str, dict[str, Path | str]],
    trusted_https_server: MockHttpsServerController,
) -> None:
    trusted = pki_material["trusted"]
    dpapi_file = tmp_path / "enroll_creds.dpapi"

    with AuthManager(
        server_url=trusted_https_server.base_url,
        dpapi_path=dpapi_file,
        cert_path=Path(trusted["ca_cert_path"]),
        pin_path=Path(trusted["ca_pin_path"]),
    ) as mgr:
        enroll_result = mgr.enroll(
            server_url=trusted_https_server.base_url,
            enroll_code="A7K9-M2P4",
            device_name="LAPTOP-MINH",
            os_version="Windows 11 23H2 x64",
            agent_version="1.0.0",
        )

        # Kiểm tra request gửi lên Server khớp 100% Hợp đồng 1 (Mục 2.1)
        assert len(trusted_https_server.enroll_calls) == 1
        sent_req = trusted_https_server.enroll_calls[0]
        assert sent_req["enroll_code"] == "A7K9-M2P4"
        assert sent_req["device_name"] == "LAPTOP-MINH"
        assert sent_req["os_version"] == "Windows 11 23H2 x64"
        assert sent_req["agent_version"] == "1.0.0"
        assert len(sent_req["device_fingerprint"]) == 64

        # Kiểm tra access_token nằm trên RAM
        assert mgr.access_token == trusted_https_server.current_access_token
        assert mgr.device_id == trusted_https_server.device_id
        assert enroll_result["device_id"] == trusted_https_server.device_id

        # Giải mã tệp DPAPI trên đĩa -> xác nhận KHÔNG có access_token trong payload
        decrypted_payload = mgr.secret_store.load()
        assert decrypted_payload is not None
        assert "access_token" not in decrypted_payload
        assert "access_expires_at" not in decrypted_payload
        assert decrypted_payload["device_id"] == trusted_https_server.device_id
        assert decrypted_payload["refresh_token"] == trusted_https_server.current_refresh_token
        assert decrypted_payload["policy_secret"] == trusted_https_server.policy_secret

        # Raw bytes trên đĩa cũng tuyệt đối không chứa access_token
        assert trusted_https_server.current_access_token.encode("utf-8") not in dpapi_file.read_bytes()

        # Kiểm tra CLI --status chỉ in device_id, tuyệt đối không rò rỉ token ra stdout
        rc = auth_cli_main(["--status", "--dpapi-path", str(dpapi_file)])
        assert rc == 0
        assert trusted_https_server.current_access_token not in repr(mgr)
        assert trusted_https_server.current_refresh_token not in repr(mgr)
        assert trusted_https_server.policy_secret not in repr(mgr)


# ==============================================================================
# KỊCH BẢN 6: Xoay vòng Token & Đồng thời (Concurrent 401 với 3 threads)
# ==============================================================================
def test_06_concurrent_401_triggers_single_refresh_and_rotates_token(
    tmp_path: Path,
    pki_material: dict[str, dict[str, Path | str]],
    trusted_https_server: MockHttpsServerController,
) -> None:
    trusted = pki_material["trusted"]
    dpapi_file = tmp_path / "concurrent_creds.dpapi"

    with AuthManager(
        server_url=trusted_https_server.base_url,
        dpapi_path=dpapi_file,
        cert_path=Path(trusted["ca_cert_path"]),
        pin_path=Path(trusted["ca_pin_path"]),
    ) as mgr:
        mgr.enroll(
            server_url=trusted_https_server.base_url,
            enroll_code="A7K9-M2P4",
            device_name="LAPTOP-CONCURRENT",
        )

        # Giả lập access_token trên RAM đã hết hạn (Server đã đổi sang token khác hoặc hết hạn)
        mgr._access_token = "expired-jwt-access-token-v0"

        # Đặt Barrier(3) trên Mock Server để cả 3 thread đều đồng thời nhận HTTP 401
        # ở lần gọi đầu tiên trước khi bất kỳ thread nào kịp gọi /api/v1/auth/refresh
        trusted_https_server.concurrent_401_barrier = threading.Barrier(3)
        start_barrier = threading.Barrier(3)

        def _worker() -> int:
            start_barrier.wait(timeout=5.0)
            resp = mgr.request("GET", "/api/v1/policy")
            return resp.status_code

        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = [executor.submit(_worker) for _ in range(3)]
            statuses = [f.result(timeout=10.0) for f in futures]

        # 1. Cả 3 thread đều nhận HTTP 200 ở lần thử lại
        assert statuses == [200, 200, 200]

        # 2. Mock Server chỉ nhận ĐÚNG 1 LẦN gọi POST /api/v1/auth/refresh
        assert trusted_https_server.refresh_call_count == 1

        # 3. Tổng số lần gọi GET /api/v1/policy là 6 (3 lần đầu trả 401 + 3 lần retry trả 200)
        assert trusted_https_server.policy_call_count == 6

        # 4. access_token trên RAM và refresh_token trên đĩa DPAPI đều đã xoay sang giá trị mới
        assert mgr.access_token == trusted_https_server.rotated_access_token
        stored_after = mgr.secret_store.load()
        assert stored_after is not None
        assert stored_after["refresh_token"] == trusted_https_server.rotated_refresh_token
        assert "access_token" not in stored_after

        # 5. Nếu chính /api/v1/auth/refresh trả về 401 (refresh_token hết hạn / bị thu hồi),
        # AuthManager phải xóa phiên DPAPI và ném ReEnrollmentRequiredError
        trusted_https_server.concurrent_401_barrier = None
        mgr._access_token = "expired-again-jwt"
        trusted_https_server.current_refresh_token = "server-invalidated-refresh-token"
        with pytest.raises(ReEnrollmentRequiredError):
            mgr.request("GET", "/api/v1/policy")
        assert not dpapi_file.exists()
        assert mgr.access_token is None


# ==============================================================================
# KỊCH BẢN 7: Thu hồi thiết bị (HTTP 403 REVOKED)
# ==============================================================================
def test_07_device_revoked_403_wipes_dpapi_and_ram_without_retry(
    tmp_path: Path,
    pki_material: dict[str, dict[str, Path | str]],
    trusted_https_server: MockHttpsServerController,
) -> None:
    trusted = pki_material["trusted"]
    dpapi_file = tmp_path / "revoked_creds.dpapi"

    with AuthManager(
        server_url=trusted_https_server.base_url,
        dpapi_path=dpapi_file,
        cert_path=Path(trusted["ca_cert_path"]),
        pin_path=Path(trusted["ca_pin_path"]),
    ) as mgr:
        mgr.enroll(
            server_url=trusted_https_server.base_url,
            enroll_code="A7K9-M2P4",
            device_name="LAPTOP-REVOKED",
        )
        assert dpapi_file.exists()
        assert mgr.access_token is not None

        # Bật cờ 403 REVOKED trên Mock Server
        trusted_https_server.force_revoked_403 = True
        calls_before = trusted_https_server.policy_call_count

        with pytest.raises(DeviceRevokedError):
            mgr.request("GET", "/api/v1/policy")

        # 1. Không retry khi nhận 403 REVOKED (chỉ gọi đúng 1 lần, không gọi refresh)
        assert trusted_https_server.policy_call_count == calls_before + 1
        assert trusted_https_server.refresh_call_count == 0

        # 2. Tệp DPAPI trên đĩa bị xóa sạch và RAM sạch token
        assert not dpapi_file.exists()
        assert mgr.access_token is None
        assert mgr.device_id is None
        assert mgr.policy_secret is None
        assert not mgr.is_enrolled


# ==============================================================================
# KỊCH BẢN 8: Bền bỉ khi lỗi mạng (Transient 5xx / Connection Error)
# ==============================================================================
def test_08_transient_503_and_connection_error_preserve_dpapi_credentials(
    tmp_path: Path,
    pki_material: dict[str, dict[str, Path | str]],
    trusted_https_server: MockHttpsServerController,
) -> None:
    trusted = pki_material["trusted"]
    dpapi_file = tmp_path / "resilient_creds.dpapi"

    with AuthManager(
        server_url=trusted_https_server.base_url,
        dpapi_path=dpapi_file,
        cert_path=Path(trusted["ca_cert_path"]),
        pin_path=Path(trusted["ca_pin_path"]),
    ) as mgr:
        mgr.enroll(
            server_url=trusted_https_server.base_url,
            enroll_code="A7K9-M2P4",
            device_name="LAPTOP-OFFLINE-RESILIENT",
        )
        assert dpapi_file.exists()
        initial_refresh_token = trusted_https_server.current_refresh_token

        # 1. Giả lập Server trả lỗi tạm thời HTTP 503 Service Unavailable
        trusted_https_server.force_503_error = True
        resp_503 = mgr.request("GET", "/api/v1/policy")
        assert resp_503.status_code == 503

        # Tệp DPAPI và dữ liệu xác thực vẫn phải còn nguyên vẹn
        assert dpapi_file.exists()
        loaded_after_503 = mgr.secret_store.load()
        assert loaded_after_503 is not None
        assert loaded_after_503["refresh_token"] == initial_refresh_token

        # 2. Giả lập Server sập kết nối hoàn toàn (Connection Error)
        trusted_https_server.stop()
        with pytest.raises(httpx.HTTPError):
            mgr.request("GET", "/api/v1/policy")

        # Tệp DPAPI cục bộ TUYỆT ĐỐI KHÔNG bị xóa để giữ khả năng chạy ngoại tuyến M5
        assert dpapi_file.exists()
        loaded_after_disconnect = mgr.secret_store.load()
        assert loaded_after_disconnect is not None
        assert loaded_after_disconnect["device_id"] == trusted_https_server.device_id
        assert loaded_after_disconnect["refresh_token"] == initial_refresh_token
        assert loaded_after_disconnect["policy_secret"] == trusted_https_server.policy_secret
