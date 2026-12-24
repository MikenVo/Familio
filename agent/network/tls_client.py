"""
Module kết nối TLS 1.2+ và Certificate Pinning cho Familio Agent (Bước 4a).

Đảm bảo:
- Xác minh mã băm SHA-256 (DER) của Root CA (`agent/certs/root_ca.crt`) khớp với
  mã băm đã ghim (`agent/certs/root_ca_sha256.txt`) bằng `hmac.compare_digest`
  trước khi mở bất kỳ kết nối mạng nào.
- Dựng `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` chỉ tin cậy duy nhất `root_ca.crt`
  (tuyệt đối không gọi `load_default_certs()`), khóa cứng `TLSv1_2+`,
  bật `CERT_REQUIRED` và `check_hostname = True` (hỗ trợ cả DNS và IP SAN).
- Khởi tạo `httpx.Client` / `httpx.AsyncClient` truyền thẳng `verify=ssl_context`,
  cấu hình `httpx.Timeout` tường minh, tắt `follow_redirects=False` và tự động
  chuyển mọi lỗi `ssl.SSLCertVerificationError` / `ssl.SSLError` sang
  `CertificatePinningError`.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
from pathlib import Path
import socket
import ssl
from typing import Any, Iterator
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import serialization
import httpx

# Đường dẫn mặc định tới chứng chỉ Root CA và tệp mã băm SHA-256 đã ghim (.runtime/certs/)
CERTS_DIR: Path = Path(__file__).resolve().parent.parent.parent / ".runtime" / "certs"
DEFAULT_ROOT_CA_CERT_PATH: Path = CERTS_DIR / "root_ca.crt"
DEFAULT_ROOT_CA_PIN_PATH: Path = CERTS_DIR / "root_ca_sha256.txt"

# Cấu hình Timeout tường minh cho mọi kết nối HTTP/HTTPS của Agent
DEFAULT_HTTPX_TIMEOUT = httpx.Timeout(
    connect=5.0,
    read=10.0,
    write=10.0,
    pool=5.0,
)

_HEX_DIGITS = frozenset("0123456789abcdef")


class CertificatePinningError(Exception):
    """
    Ngoại lệ ném ra khi:
    - Tệp chứng chỉ Root CA hoặc tệp mã băm SHA-256 bị thiếu / không đọc được.
    - Mã băm SHA-256 (DER) của `root_ca.crt` không khớp với `root_ca_sha256.txt`.
    - Quá trình TLS handshake thất bại do chứng chỉ Server không thuộc chuỗi tin cậy
      của Root CA đã ghim, sai SAN (IP/DNS), hết hạn hoặc giao thức < TLS 1.2.
    """


def normalize_sha256_pin(raw_pin: str) -> str:
    """
    Chuẩn hóa chuỗi mã băm SHA-256 kỳ vọng:
    - Loại bỏ khoảng trắng thừa ở đầu/cuối và bên trong chuỗi.
    - Loại bỏ tiền tố `SHA256=` hoặc `SHA-256=` (không phân biệt hoa/thường) nếu có.
    - Loại bỏ dấu `:` ngăn cách byte.
    - Chuyển về chữ thường và kiểm tra độ dài đúng 64 ký tự hex.
    """
    if not isinstance(raw_pin, str):
        raise CertificatePinningError("Mã băm Root CA kỳ vọng phải là kiểu chuỗi.")

    cleaned = raw_pin.strip()
    if not cleaned:
        raise CertificatePinningError("Tệp mã băm Root CA (root_ca_sha256.txt) bị rỗng.")

    upper_cleaned = cleaned.upper()
    for prefix in ("SHA256=", "SHA-256=", "SHA256:", "SHA-256:"):
        if upper_cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):].strip()
            break

    # Xóa mọi khoảng trắng và dấu hai chấm
    normalized = "".join(ch for ch in cleaned if not ch.isspace() and ch != ":").lower()

    if len(normalized) != 64 or any(ch not in _HEX_DIGITS for ch in normalized):
        raise CertificatePinningError(
            f"Định dạng mã băm SHA-256 trong root_ca_sha256.txt không hợp lệ "
            f"(cần đúng 64 ký tự hex, nhận được {len(normalized)} ký tự)."
        )

    return normalized


def compute_root_ca_der_sha256(cert_path: Path | str = DEFAULT_ROOT_CA_CERT_PATH) -> str:
    """
    Đọc chứng chỉ PEM từ `cert_path` bằng `cryptography.x509.load_pem_x509_certificate`,
    xuất sang định dạng DER (`Encoding.DER`) và trả về mã băm SHA-256 (64 ký tự hex thường).
    """
    path_obj = Path(cert_path)
    if not path_obj.is_file():
        raise CertificatePinningError(
            f"Không tìm thấy tệp chứng chỉ Root CA tại: {path_obj}"
        )

    try:
        pem_bytes = path_obj.read_bytes()
    except OSError as exc:
        raise CertificatePinningError(
            f"Không thể đọc tệp chứng chỉ Root CA ({path_obj}): {exc}"
        ) from exc

    if not pem_bytes.strip():
        raise CertificatePinningError(
            f"Tệp chứng chỉ Root CA ({path_obj}) bị rỗng."
        )

    try:
        cert = x509.load_pem_x509_certificate(pem_bytes)
        der_bytes = cert.public_bytes(serialization.Encoding.DER)
    except Exception as exc:
        raise CertificatePinningError(
            f"Chứng chỉ Root CA ({path_obj}) bị hỏng hoặc không đúng chuẩn X.509 PEM: {exc}"
        ) from exc

    return hashlib.sha256(der_bytes).hexdigest().lower()


def verify_root_ca_pin(
    cert_path: Path | str = DEFAULT_ROOT_CA_CERT_PATH,
    pin_path: Path | str | None = DEFAULT_ROOT_CA_PIN_PATH,
    *,
    expected_sha256: str | None = None,
) -> str:
    """
    Xác minh mã băm SHA-256 (DER) của `root_ca.crt` khớp với mã băm kỳ vọng trong
    `root_ca_sha256.txt` (hoặc `expected_sha256` nếu truyền trực tiếp).

    So sánh thời gian hằng số bằng `hmac.compare_digest`.
    Nếu sai lệch hoặc thiếu tệp -> ném `CertificatePinningError` ngay lập tức.
    Trả về chuỗi mã băm SHA-256 (64 ký tự hex thường) nếu hợp lệ.
    """
    actual_sha256 = compute_root_ca_der_sha256(cert_path)

    if expected_sha256 is not None:
        raw_expected = expected_sha256
    else:
        if pin_path is None:
            raise CertificatePinningError(
                "Phải cung cấp đường dẫn pin_path hoặc chuỗi expected_sha256."
            )
        pin_file = Path(pin_path)
        if not pin_file.is_file():
            raise CertificatePinningError(
                f"Không tìm thấy tệp mã băm Root CA tại: {pin_file}"
            )
        try:
            raw_expected = pin_file.read_text(encoding="utf-8")
        except OSError as exc:
            raise CertificatePinningError(
                f"Không thể đọc tệp mã băm Root CA ({pin_file}): {exc}"
            ) from exc

    expected_norm = normalize_sha256_pin(raw_expected)

    if not hmac.compare_digest(actual_sha256, expected_norm):
        raise CertificatePinningError(
            "Xác minh Certificate Pinning thất bại: mã băm SHA-256 (DER) của root_ca.crt "
            f"({actual_sha256}) không khớp với mã băm đã ghim ({expected_norm})."
        )

    return actual_sha256


def build_pinned_ssl_context(
    cert_path: Path | str = DEFAULT_ROOT_CA_CERT_PATH,
    pin_path: Path | str | None = DEFAULT_ROOT_CA_PIN_PATH,
    *,
    expected_sha256: str | None = None,
) -> ssl.SSLContext:
    """
    Khởi tạo `ssl.SSLContext` đã ghim cứng chứng chỉ Root CA nội bộ:
    - Kiểm tra `verify_root_ca_pin()` trước khi nạp chứng chỉ.
    - Dùng `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)`.
    - TUYỆT ĐỐI KHÔNG gọi `load_default_certs()` (cấm tin kho CA mặc định của Windows).
    - Chỉ nạp duy nhất `root_ca.crt` qua `ctx.load_verify_locations(cafile=...)`.
    - Khóa cứng `ctx.minimum_version = ssl.TLSVersion.TLSv1_2`.
    - Bật `ctx.verify_mode = ssl.CERT_REQUIRED` và `ctx.check_hostname = True`.
    """
    verify_root_ca_pin(
        cert_path=cert_path,
        pin_path=pin_path,
        expected_sha256=expected_sha256,
    )

    cert_file = Path(cert_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True

    try:
        ctx.load_verify_locations(cafile=str(cert_file))
    except (ssl.SSLError, OSError) as exc:
        raise CertificatePinningError(
            f"Không thể nạp chứng chỉ Root CA vào SSLContext ({cert_file}): {exc}"
        ) from exc

    return ctx


def _extract_ssl_error_from_chain(exc: BaseException) -> ssl.SSLError | None:
    """
    Duyệt chuỗi nhân quả (`__cause__`, `__context__`) của ngoại lệ để tìm
    `ssl.SSLCertVerificationError` hoặc `ssl.SSLError` gốc.
    """
    visited: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in visited:
        visited.add(id(current))
        if isinstance(current, (ssl.SSLCertVerificationError, ssl.SSLError)):
            return current
        next_exc = current.__cause__ if current.__cause__ is not None else current.__context__
        current = next_exc
    return None


def translate_to_pinning_error(exc: BaseException) -> CertificatePinningError | None:
    """
    Kiểm tra xem ngoại lệ `exc` (bao gồm `ssl.SSLError`, `httpx.ConnectError`,
    `httpcore.ConnectError`) có phải do lỗi xác thực chứng chỉ / TLS handshake hay không.
    Nếu đúng, trả về đối tượng `CertificatePinningError` với thông điệp rõ ràng;
    ngược lại trả về `None`.
    """
    if isinstance(exc, CertificatePinningError):
        return exc

    ssl_err = _extract_ssl_error_from_chain(exc)
    if ssl_err is not None:
        return CertificatePinningError(
            f"TLS handshake / Certificate Pinning thất bại: {ssl_err}"
        )

    if isinstance(exc, httpx.ConnectError):
        msg = str(exc)
        upper_msg = msg.upper()
        if any(
            token in upper_msg
            for token in (
                "CERTIFICATE_VERIFY_FAILED",
                "SSLCERTVERIFICATIONERROR",
                "[SSL:",
                "SSL:",
                "WRONG_VERSION_NUMBER",
                "TLSV1_ALERT",
                "UNSUPPORTED_PROTOCOL",
                "HANDSHAKE FAILURE",
            )
        ):
            return CertificatePinningError(
                f"TLS handshake / Certificate Pinning thất bại: {msg}"
            )

    return None


@contextmanager
def wrap_tls_errors() -> Iterator[None]:
    """
    Context manager tự động bắt và chuyển đổi mọi `ssl.SSLCertVerificationError` /
    `ssl.SSLError` (kể cả khi bị bọc trong `httpx.ConnectError`) sang `CertificatePinningError`.
    """
    try:
        yield
    except CertificatePinningError:
        raise
    except Exception as exc:
        pin_err = translate_to_pinning_error(exc)
        if pin_err is not None:
            raise pin_err from exc
        raise


class PinnedHttpxClient(httpx.Client):
    """
    Lớp bọc `httpx.Client` tích hợp sẵn Certificate Pinning:
    Mọi lỗi `ssl.SSLCertVerificationError` / `ssl.SSLError` phát sinh trong quá trình
    gửi request đều được chuyển đổi nhất quán thành `CertificatePinningError`.
    """

    def send(self, request: httpx.Request, *args: Any, **kwargs: Any) -> httpx.Response:
        with wrap_tls_errors():
            return super().send(request, *args, **kwargs)


class PinnedAsyncHttpxClient(httpx.AsyncClient):
    """
    Lớp bọc `httpx.AsyncClient` tích hợp sẵn Certificate Pinning:
    Mọi lỗi `ssl.SSLCertVerificationError` / `ssl.SSLError` phát sinh trong quá trình
    gửi request bất đồng bộ đều được chuyển đổi nhất quán thành `CertificatePinningError`.
    """

    async def send(
        self, request: httpx.Request, *args: Any, **kwargs: Any
    ) -> httpx.Response:
        try:
            return await super().send(request, *args, **kwargs)
        except CertificatePinningError:
            raise
        except Exception as exc:
            pin_err = translate_to_pinning_error(exc)
            if pin_err is not None:
                raise pin_err from exc
            raise


def create_httpx_client(
    *,
    base_url: str | httpx.URL = "",
    cert_path: Path | str = DEFAULT_ROOT_CA_CERT_PATH,
    pin_path: Path | str | None = DEFAULT_ROOT_CA_PIN_PATH,
    expected_sha256: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
    timeout: httpx.Timeout | float | None = DEFAULT_HTTPX_TIMEOUT,
    headers: dict[str, str] | None = None,
    **kwargs: Any,
) -> PinnedHttpxClient:
    """
    Khởi tạo `PinnedHttpxClient` (kế thừa `httpx.Client`):
    - Truyền thẳng `verify=ssl_context` đã ghim Root CA.
    - Cấu hình `httpx.Timeout` tường minh (`connect=5.0s, read=10.0s, write=10.0s, pool=5.0s`).
    - Khóa cứng `follow_redirects=False` để chống chuyển hướng rò rỉ header `Authorization`.
    - Chuyển mọi lỗi xác thực TLS/SSL sang `CertificatePinningError`.
    """
    ctx = (
        ssl_context
        if ssl_context is not None
        else build_pinned_ssl_context(
            cert_path=cert_path,
            pin_path=pin_path,
            expected_sha256=expected_sha256,
        )
    )
    resolved_timeout = (
        DEFAULT_HTTPX_TIMEOUT
        if timeout is None
        else (
            timeout
            if isinstance(timeout, httpx.Timeout)
            else httpx.Timeout(timeout)
        )
    )
    kwargs.pop("verify", None)
    kwargs.pop("follow_redirects", None)

    return PinnedHttpxClient(
        base_url=base_url,
        verify=ctx,
        timeout=resolved_timeout,
        follow_redirects=False,
        headers=headers,
        **kwargs,
    )


def create_async_httpx_client(
    *,
    base_url: str | httpx.URL = "",
    cert_path: Path | str = DEFAULT_ROOT_CA_CERT_PATH,
    pin_path: Path | str | None = DEFAULT_ROOT_CA_PIN_PATH,
    expected_sha256: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
    timeout: httpx.Timeout | float | None = DEFAULT_HTTPX_TIMEOUT,
    headers: dict[str, str] | None = None,
    **kwargs: Any,
) -> PinnedAsyncHttpxClient:
    """
    Khởi tạo `PinnedAsyncHttpxClient` (kế thừa `httpx.AsyncClient`):
    - Truyền thẳng `verify=ssl_context` đã ghim Root CA.
    - Cấu hình `httpx.Timeout` tường minh (`connect=5.0s, read=10.0s, write=10.0s, pool=5.0s`).
    - Khóa cứng `follow_redirects=False` để chống chuyển hướng rò rỉ header `Authorization`.
    - Chuyển mọi lỗi xác thực TLS/SSL sang `CertificatePinningError`.
    """
    ctx = (
        ssl_context
        if ssl_context is not None
        else build_pinned_ssl_context(
            cert_path=cert_path,
            pin_path=pin_path,
            expected_sha256=expected_sha256,
        )
    )
    resolved_timeout = (
        DEFAULT_HTTPX_TIMEOUT
        if timeout is None
        else (
            timeout
            if isinstance(timeout, httpx.Timeout)
            else httpx.Timeout(timeout)
        )
    )
    kwargs.pop("verify", None)
    kwargs.pop("follow_redirects", None)

    return PinnedAsyncHttpxClient(
        base_url=base_url,
        verify=ctx,
        timeout=resolved_timeout,
        follow_redirects=False,
        headers=headers,
        **kwargs,
    )


def check_tls_connection(
    server_url: str,
    *,
    cert_path: Path | str = DEFAULT_ROOT_CA_CERT_PATH,
    pin_path: Path | str | None = DEFAULT_ROOT_CA_PIN_PATH,
    expected_sha256: str | None = None,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """
    Kiểm tra kết nối TLS 1.2+ và xác thực Certificate Pinning trực tiếp tới `server_url`.
    Trả về dict chứa `server_url`, `host`, `port`, `tls_version`, `cipher`,
    `pinned_root_ca_sha256` nếu kết nối hợp lệ.
    Ném `CertificatePinningError` nếu mã băm Root CA sai hoặc Server dùng chứng chỉ lạ.
    """
    pinned_hash = verify_root_ca_pin(
        cert_path=cert_path,
        pin_path=pin_path,
        expected_sha256=expected_sha256,
    )
    ctx = build_pinned_ssl_context(
        cert_path=cert_path,
        pin_path=pin_path,
        expected_sha256=expected_sha256,
    )

    parsed = urlparse(server_url if "://" in server_url else f"https://{server_url}")
    host = parsed.hostname
    if not host:
        raise ValueError(f"URL máy chủ không hợp lệ: {server_url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 8443)

    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                tls_version = tls_sock.version() or ""
                cipher_info = tls_sock.cipher()
    except (ssl.SSLCertVerificationError, ssl.SSLError) as exc:
        raise CertificatePinningError(
            f"TLS handshake / Certificate Pinning tới {host}:{port} thất bại: {exc}"
        ) from exc

    if tls_version not in ("TLSv1.2", "TLSv1.3"):
        raise CertificatePinningError(
            f"Phiên bản giao thức TLS không đạt chuẩn TLS 1.2+: {tls_version!r}"
        )

    return {
        "server_url": server_url,
        "host": host,
        "port": port,
        "tls_version": tls_version,
        "cipher": cipher_info[0] if cipher_info else "",
        "pinned_root_ca_sha256": pinned_hash,
    }
