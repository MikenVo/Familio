"""
Package Windows Service (`LocalSystem`), SCM Recovery và Nhật ký chạy nền cho Familio Agent (`agent.service`).

Sử dụng cơ chế nạp trễ chuẩn **PEP 562** (`__getattr__` và `__dir__`) để hỗ trợ đồng thời:
- `from agent.service import FamilioWindowsService, ServiceConfig, configure_scm_recovery, ...`
- `python -m agent.service --help | install | start | stop | restart | status | uninstall`
mà không nạp sớm module con vào `sys.modules`, triệt tiêu hoàn toàn `RuntimeWarning` của `runpy`.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent.service.config import (
        DEFAULT_SERVICE_CONFIG_PATH,
        DEFAULT_SERVICE_DPAPI_SCOPE,
        FORBIDDEN_SECRET_KEYS,
        PROJECT_ROOT,
        SERVICE_CONFIG_SCHEMA_KEYS,
        ServiceConfig,
        ServiceConfigError,
        load_service_config,
        save_service_config,
    )
    from agent.service.logging_setup import (
        DEFAULT_LOG_BACKUP_COUNT,
        DEFAULT_LOG_MAX_BYTES,
        DEFAULT_SERVICE_LOG_FILENAME,
        SERVICE_LOG_DATEFMT,
        SERVICE_LOG_FORMAT,
        SecretRedactingFilter,
        log_event_error,
        log_event_info,
        log_event_warning,
        redact_secrets,
        setup_service_logging,
        teardown_service_logging,
    )
    from agent.service.win_service import (
        DEFAULT_RECOVERY_ACTIONS,
        DEFAULT_RECOVERY_RESET_PERIOD_SEC,
        DEFAULT_START_WAIT_HINT_MS,
        DEFAULT_STOP_WAIT_HINT_MS,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        SERVICE_DESCRIPTION,
        SERVICE_DISPLAY_NAME,
        SERVICE_NAME,
        FamilioWindowsService,
        check_service_environment,
        configure_scm_recovery,
        get_service_python_class_string,
        get_service_status,
        install_service,
        is_admin_or_system,
        restart_service,
        start_service,
        stop_service,
        uninstall_service,
    )

_CONFIG_EXPORTS: frozenset[str] = frozenset({
    "DEFAULT_SERVICE_CONFIG_PATH",
    "DEFAULT_SERVICE_DPAPI_SCOPE",
    "FORBIDDEN_SECRET_KEYS",
    "PROJECT_ROOT",
    "SERVICE_CONFIG_SCHEMA_KEYS",
    "ServiceConfig",
    "ServiceConfigError",
    "load_service_config",
    "save_service_config",
})

_LOGGING_EXPORTS: frozenset[str] = frozenset({
    "DEFAULT_LOG_BACKUP_COUNT",
    "DEFAULT_LOG_MAX_BYTES",
    "DEFAULT_SERVICE_LOG_FILENAME",
    "SERVICE_LOG_DATEFMT",
    "SERVICE_LOG_FORMAT",
    "SecretRedactingFilter",
    "log_event_error",
    "log_event_info",
    "log_event_warning",
    "redact_secrets",
    "setup_service_logging",
    "teardown_service_logging",
})

_WIN_SERVICE_EXPORTS: frozenset[str] = frozenset({
    "DEFAULT_RECOVERY_ACTIONS",
    "DEFAULT_RECOVERY_RESET_PERIOD_SEC",
    "DEFAULT_START_WAIT_HINT_MS",
    "DEFAULT_STOP_WAIT_HINT_MS",
    "FamilioWindowsService",
    "SERVICE_CONFIG_FAILURE_ACTIONS_FLAG",
    "SERVICE_DESCRIPTION",
    "SERVICE_DISPLAY_NAME",
    "SERVICE_NAME",
    "check_service_environment",
    "configure_scm_recovery",
    "get_service_python_class_string",
    "get_service_status",
    "install_service",
    "is_admin_or_system",
    "restart_service",
    "start_service",
    "stop_service",
    "uninstall_service",
})

_SUBMODULES: frozenset[str] = frozenset({
    "config",
    "logging_setup",
    "win_service",
})

__all__ = sorted(_CONFIG_EXPORTS | _LOGGING_EXPORTS | _WIN_SERVICE_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _CONFIG_EXPORTS:
        from agent.service import config

        return getattr(config, name)
    if name in _LOGGING_EXPORTS:
        from agent.service import logging_setup

        return getattr(logging_setup, name)
    if name in _WIN_SERVICE_EXPORTS:
        from agent.service import win_service

        return getattr(win_service, name)
    if name in _SUBMODULES:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__) | set(_SUBMODULES))
