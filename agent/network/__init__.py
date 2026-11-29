"""
Package giao tiếp mạng và bảo mật kênh truyền của Familio Agent (`agent.network`).
Bao gồm:
- `tls_client`: Xác thực TLS 1.2+ và Certificate Pinning (`root_ca.crt` + `root_ca_sha256.txt`).
- `auth_manager`: Định danh phần cứng `MachineGuid`, lưu trữ DPAPI (`CURRENT_USER`)
  và quản lý vòng đời xác thực JWT / Refresh Token theo Hợp đồng 1.
- `command_dispatcher`: Điều phối 5 lệnh khẩn thực tế tới `LocalStorage` và 3 Enforcer
  có chống thực thi trùng (`processed_commands`).
- `sync_client`: Đồng bộ REST (`POST /heartbeat`, `GET /policy` kèm HMAC-SHA256 & nạp nóng,
  `POST /events/batch` kèm `idempotency_key`, chống chỉnh đồng hồ M6 & Fail-Open M5).
- `ws_client`: Luồng WebSocket nhận lệnh khẩn thời gian thực (`wss://.../api/v1/ws/agent`)
  với Exponential Backoff và xử lý mã đóng `4001` / `4003`.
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
from agent.network.command_dispatcher import (
    VALID_COMMAND_TYPES,
    CommandDispatcher,
    CommandDispatchResult,
)
from agent.network.sync_client import (
    DEFAULT_CLOCK_SKEW_THRESHOLD_SEC,
    MAX_EVENTS_PER_BATCH,
    SyncClient,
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
from agent.network.ws_client import (
    DEFAULT_BACKOFF_BASE_SEC,
    DEFAULT_BACKOFF_MAX_SEC,
    WS_CLOSE_DEVICE_REVOKED,
    WS_CLOSE_TOKEN_EXPIRED,
    WsClient,
    compute_exponential_backoff,
)

__all__ = [
    "AuthError",
    "AuthManager",
    "CertificatePinningError",
    "CommandDispatchResult",
    "CommandDispatcher",
    "CredentialStorageError",
    "DEFAULT_AGENT_VERSION",
    "DEFAULT_BACKOFF_BASE_SEC",
    "DEFAULT_BACKOFF_MAX_SEC",
    "DEFAULT_CLOCK_SKEW_THRESHOLD_SEC",
    "DEFAULT_DPAPI_CREDENTIALS_PATH",
    "DEFAULT_HTTPX_TIMEOUT",
    "DEFAULT_ROOT_CA_CERT_PATH",
    "DEFAULT_ROOT_CA_PIN_PATH",
    "DeviceRevokedError",
    "DpapiSecretStore",
    "MAX_EVENTS_PER_BATCH",
    "PinnedAsyncHttpxClient",
    "PinnedHttpxClient",
    "ReEnrollmentRequiredError",
    "SyncClient",
    "VALID_COMMAND_TYPES",
    "WS_CLOSE_DEVICE_REVOKED",
    "WS_CLOSE_TOKEN_EXPIRED",
    "WsClient",
    "build_pinned_ssl_context",
    "check_tls_connection",
    "compute_exponential_backoff",
    "compute_root_ca_der_sha256",
    "create_async_httpx_client",
    "create_httpx_client",
    "get_device_fingerprint",
    "normalize_sha256_pin",
    "translate_to_pinning_error",
    "verify_root_ca_pin",
    "wrap_tls_errors",
]
