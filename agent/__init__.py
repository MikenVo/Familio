"""
Package chính của Familio Agent (`agent`).

Sử dụng cơ chế nạp trễ chuẩn **PEP 562** (`__getattr__` và `__dir__`) để hỗ trợ đồng thời:
- `from agent import FamilioAgentDaemon`
- `python -m agent` và `python -m agent.main`
mà không nạp sớm `agent.main` vào `sys.modules`, triệt tiêu hoàn toàn `RuntimeWarning` của `runpy`.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent.main import (
        DEFAULT_DNS_PORT_REAL,
        DEFAULT_DNS_PORT_SAFE,
        DEFAULT_SHUTDOWN_TIMEOUT_SEC,
        DEFAULT_SYNC_INTERVAL_SEC,
        DEFAULT_TICK_INTERVAL_SEC,
        FamilioAgentDaemon,
    )

_MAIN_EXPORTS: frozenset[str] = frozenset({
    "DEFAULT_DNS_PORT_REAL",
    "DEFAULT_DNS_PORT_SAFE",
    "DEFAULT_SHUTDOWN_TIMEOUT_SEC",
    "DEFAULT_SYNC_INTERVAL_SEC",
    "DEFAULT_TICK_INTERVAL_SEC",
    "FamilioAgentDaemon",
})

_SUBMODULES: frozenset[str] = frozenset({
    "config",
    "enforcer",
    "ipc",
    "main",
    "network",
    "security",
    "service",
    "storage",
})

__all__ = sorted(_MAIN_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _MAIN_EXPORTS:
        from agent import main as agent_main

        return getattr(agent_main, name)
    if name in _SUBMODULES:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__) | set(_SUBMODULES))
