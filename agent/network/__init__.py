"""
Package giao tiếp mạng và bảo mật kênh truyền của Familio Agent (`agent.network`).

Sử dụng cơ chế nạp trễ chuẩn **PEP 562** (`__getattr__` và `__dir__`) để hỗ trợ đồng thời:
- `from agent.network import AuthManager, SyncClient, WsClient, ...`
- `python -m agent.network.auth_manager` và `python -m agent.network.sync_runner`
mà không nạp sớm (eager import) module đích vào `sys.modules`, triệt tiêu hoàn toàn
cảnh báo `RuntimeWarning` của `runpy`.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent.network.auth_manager import (
        CRYPTPROTECT_LOCAL_MACHINE,
        CRYPTPROTECT_UI_FORBIDDEN,
        DEFAULT_AGENT_VERSION,
        DEFAULT_DPAPI_CREDENTIALS_PATH,
        DEFAULT_RATE_LIMIT_BACKOFF_SEC,
        DPAPI_SCOPE_CURRENT_USER,
        DPAPI_SCOPE_LOCAL_MACHINE,
        MAX_RETRY_AFTER_SEC,
        VALID_DPAPI_SCOPES,
        AuthError,
        AuthManager,
        CredentialStorageError,
        DeviceRevokedError,
        DpapiSecretStore,
        RateLimitedError,
        ReEnrollmentRequiredError,
        get_device_fingerprint,
        get_dpapi_metadata_path,
        normalize_dpapi_scope,
        parse_retry_after,
        read_dpapi_scope_metadata,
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
        DEFAULT_BACKOFF_JITTER_RATIO,
        DEFAULT_BACKOFF_MAX_SEC,
        WS_CLOSE_DEVICE_REVOKED,
        WS_CLOSE_TOKEN_EXPIRED,
        WsClient,
        compute_backoff_delay,
        compute_exponential_backoff,
    )

_TLS_CLIENT_EXPORTS: frozenset[str] = frozenset({
    "CertificatePinningError",
    "DEFAULT_HTTPX_TIMEOUT",
    "DEFAULT_ROOT_CA_CERT_PATH",
    "DEFAULT_ROOT_CA_PIN_PATH",
    "PinnedAsyncHttpxClient",
    "PinnedHttpxClient",
    "build_pinned_ssl_context",
    "check_tls_connection",
    "compute_root_ca_der_sha256",
    "create_async_httpx_client",
    "create_httpx_client",
    "normalize_sha256_pin",
    "translate_to_pinning_error",
    "verify_root_ca_pin",
    "wrap_tls_errors",
})

_AUTH_MANAGER_EXPORTS: frozenset[str] = frozenset({
    "AuthError",
    "AuthManager",
    "CRYPTPROTECT_LOCAL_MACHINE",
    "CRYPTPROTECT_UI_FORBIDDEN",
    "CredentialStorageError",
    "DEFAULT_AGENT_VERSION",
    "DEFAULT_DPAPI_CREDENTIALS_PATH",
    "DEFAULT_RATE_LIMIT_BACKOFF_SEC",
    "DPAPI_SCOPE_CURRENT_USER",
    "DPAPI_SCOPE_LOCAL_MACHINE",
    "DeviceRevokedError",
    "DpapiSecretStore",
    "MAX_RETRY_AFTER_SEC",
    "RateLimitedError",
    "ReEnrollmentRequiredError",
    "VALID_DPAPI_SCOPES",
    "get_device_fingerprint",
    "get_dpapi_metadata_path",
    "normalize_dpapi_scope",
    "parse_retry_after",
    "read_dpapi_scope_metadata",
})

_COMMAND_DISPATCHER_EXPORTS: frozenset[str] = frozenset({
    "CommandDispatchResult",
    "CommandDispatcher",
    "VALID_COMMAND_TYPES",
})

_SYNC_CLIENT_EXPORTS: frozenset[str] = frozenset({
    "DEFAULT_CLOCK_SKEW_THRESHOLD_SEC",
    "MAX_EVENTS_PER_BATCH",
    "SyncClient",
})

_WS_CLIENT_EXPORTS: frozenset[str] = frozenset({
    "DEFAULT_BACKOFF_BASE_SEC",
    "DEFAULT_BACKOFF_JITTER_RATIO",
    "DEFAULT_BACKOFF_MAX_SEC",
    "WS_CLOSE_DEVICE_REVOKED",
    "WS_CLOSE_TOKEN_EXPIRED",
    "WsClient",
    "compute_backoff_delay",
    "compute_exponential_backoff",
})

_SUBMODULES: frozenset[str] = frozenset({
    "auth_manager",
    "command_dispatcher",
    "sync_client",
    "sync_runner",
    "tls_client",
    "ws_client",
})

__all__ = sorted(
    _TLS_CLIENT_EXPORTS
    | _AUTH_MANAGER_EXPORTS
    | _COMMAND_DISPATCHER_EXPORTS
    | _SYNC_CLIENT_EXPORTS
    | _WS_CLIENT_EXPORTS
)


def __getattr__(name: str) -> Any:
    if name in _TLS_CLIENT_EXPORTS:
        from agent.network import tls_client

        return getattr(tls_client, name)
    if name in _AUTH_MANAGER_EXPORTS:
        from agent.network import auth_manager

        return getattr(auth_manager, name)
    if name in _COMMAND_DISPATCHER_EXPORTS:
        from agent.network import command_dispatcher

        return getattr(command_dispatcher, name)
    if name in _SYNC_CLIENT_EXPORTS:
        from agent.network import sync_client

        return getattr(sync_client, name)
    if name in _WS_CLIENT_EXPORTS:
        from agent.network import ws_client

        return getattr(ws_client, name)
    if name in _SUBMODULES:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__) | set(_SUBMODULES))
