"""
Package giao tiếp mạng và bảo mật kênh truyền của Familio Agent (`agent.network`).
Bao gồm:
- `tls_client`: Xác thực TLS 1.2+ và Certificate Pinning (`root_ca.crt` + `root_ca_sha256.txt`).
- `auth_manager`: Định danh phần cứng `MachineGuid`, lưu trữ DPAPI (`CURRENT_USER`)
  và quản lý vòng đời xác thực JWT / Refresh Token theo Hợp đồng 1.
"""

from agent.network.auth_manager import (
    DEFAULT_AGENT_VERSION,
    DEFAULT_DPAPI_CREDENTIALS_PATH,
    AuthError,
    AuthManager,
    CredentialStorageError,
    DeviceRevokedError,
    DpapiSecretStore,
    ReEnrollmentRequiredError,
    get_device_fingerprint,
)
from agent.network.tls_client import (
    DEFAULT_HTTPX_TIMEOUT,
    DEFAULT_ROOT_CA_CERT_PATH,
    DEFAULT_ROOT_CA_PIN_PATH,
    CertificatePinningError,
    PinnedAsyncHttpxClient,
    PinnedHttpxClient,
    build_pinned_ssl_context,
    check_tls_connection,
    compute_root_ca_der_sha256,
    create_async_httpx_client,
    create_httpx_client,
    normalize_sha256_pin,
    translate_to_pinning_error,
    verify_root_ca_pin,
    wrap_tls_errors,
)

__all__ = [
    "AuthError",
    "AuthManager",
    "CertificatePinningError",
    "CredentialStorageError",
    "DEFAULT_AGENT_VERSION",
    "DEFAULT_DPAPI_CREDENTIALS_PATH",
    "DEFAULT_HTTPX_TIMEOUT",
    "DEFAULT_ROOT_CA_CERT_PATH",
    "DEFAULT_ROOT_CA_PIN_PATH",
    "DeviceRevokedError",
    "DpapiSecretStore",
    "PinnedAsyncHttpxClient",
    "PinnedHttpxClient",
    "ReEnrollmentRequiredError",
    "build_pinned_ssl_context",
    "check_tls_connection",
    "compute_root_ca_der_sha256",
    "create_async_httpx_client",
    "create_httpx_client",
    "get_device_fingerprint",
    "normalize_sha256_pin",
    "translate_to_pinning_error",
    "verify_root_ca_pin",
    "wrap_tls_errors",
]
