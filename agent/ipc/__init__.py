"""
Package giao tiếp liên tiến trình cục bộ (`agent.ipc`) của Familio Agent (Bước 5).

Sử dụng cơ chế nạp trễ chuẩn **PEP 562** (`__getattr__` và `__dir__`) để hỗ trợ đồng thời:
- `from agent.ipc import IpcPipeServer, build_pipe_security_attributes, NamedPipeTrayClient, ...`
- `python -m agent.ipc.pipe_server` và `python -m agent.ipc.mock_tray_cli`
mà không nạp sớm module đích vào `sys.modules`, triệt tiêu hoàn toàn `RuntimeWarning` của `runpy`.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent.ipc.mock_tray_cli import (
        NamedPipeTrayClient,
        PipeClientError,
    )
    from agent.ipc.pipe_server import (
        ALLOWED_ACTIONS,
        DEFAULT_PIPE_MODE,
        DEFAULT_PIPE_NAME,
        DEFAULT_PIPE_OPEN_MODE,
        ERR_AUDIO_UNAVAILABLE,
        ERR_FORBIDDEN,
        ERR_INTERNAL_ERROR,
        ERR_INVALID_JSON,
        ERR_RATE_LIMITED,
        ERR_SERVER_UNREACHABLE,
        ERR_UNKNOWN_ACTION,
        EXTRA_TIME_MAX_MINUTES,
        EXTRA_TIME_MAX_REASON_LEN,
        EXTRA_TIME_MIN_MINUTES,
        EXTRA_TIME_RATE_LIMIT_SEC,
        FORBIDDEN_ACTIONS,
        FORCE_SYNC_RATE_LIMIT_SEC,
        MAX_MESSAGE_BYTES,
        PIPE_BUFFER_SIZE,
        PIPE_REJECT_REMOTE_CLIENTS,
        VALID_IPC_COMMAND_ACTIONS,
        VALID_IPC_EVENT_TYPES,
        IpcPipeServer,
        build_pipe_security_attributes,
        encode_ndjson,
        format_iso_utc7,
    )

_PIPE_SERVER_EXPORTS: frozenset[str] = frozenset({
    "ALLOWED_ACTIONS",
    "DEFAULT_PIPE_MODE",
    "DEFAULT_PIPE_NAME",
    "DEFAULT_PIPE_OPEN_MODE",
    "ERR_AUDIO_UNAVAILABLE",
    "ERR_FORBIDDEN",
    "ERR_INTERNAL_ERROR",
    "ERR_INVALID_JSON",
    "ERR_RATE_LIMITED",
    "ERR_SERVER_UNREACHABLE",
    "ERR_UNKNOWN_ACTION",
    "EXTRA_TIME_MAX_MINUTES",
    "EXTRA_TIME_MAX_REASON_LEN",
    "EXTRA_TIME_MIN_MINUTES",
    "EXTRA_TIME_RATE_LIMIT_SEC",
    "FORBIDDEN_ACTIONS",
    "FORCE_SYNC_RATE_LIMIT_SEC",
    "IpcPipeServer",
    "MAX_MESSAGE_BYTES",
    "PIPE_BUFFER_SIZE",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "VALID_IPC_COMMAND_ACTIONS",
    "VALID_IPC_EVENT_TYPES",
    "build_pipe_security_attributes",
    "encode_ndjson",
    "format_iso_utc7",
})

_MOCK_TRAY_EXPORTS: frozenset[str] = frozenset({
    "NamedPipeTrayClient",
    "PipeClientError",
})

_SUBMODULES: frozenset[str] = frozenset({
    "mock_tray_cli",
    "pipe_server",
})

__all__ = sorted(_PIPE_SERVER_EXPORTS | _MOCK_TRAY_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _PIPE_SERVER_EXPORTS:
        from agent.ipc import pipe_server

        return getattr(pipe_server, name)
    if name in _MOCK_TRAY_EXPORTS:
        from agent.ipc import mock_tray_cli

        return getattr(mock_tray_cli, name)
    if name in _SUBMODULES:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__) | set(_SUBMODULES))
