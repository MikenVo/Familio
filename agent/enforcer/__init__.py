"""
Package thực thi chính sách kiểm soát (enforcer) cho Familio Agent.
Sử dụng cơ chế nạp trễ (PEP 562 __getattr__) để hỗ trợ đồng thời cả
`from agent.enforcer import ScreenTimeEnforcer, AppController, EnforcerCoordinator`
và `python -m agent.enforcer.screentime` / `python -m agent.enforcer.app_controller`
mà không gây cảnh báo RuntimeWarning của runpy.
"""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent.enforcer.app_controller import (
        SYSTEM_WHITELIST_EXES,
        AppController,
        AppRule,
        EnforcerCoordinator,
        ExeHashCache,
        GroupBudgetConfig,
        ProcessSnapshot,
        SHA256Cache,
        discover_local_test_app_hashes,
        is_system_whitelisted,
        match_process_against_rules,
    )
    from agent.enforcer.screentime import (
        DEFAULT_TMP_TEST_DIR,
        FAIL_OPEN_THRESHOLD_SEC,
        MAX_TEST_LOCK_MIN,
        VK_MEDIA_STOP,
        WARNING_THRESHOLDS_SEC,
        ScreenTimeEnforcer,
        SystemAudioController,
        build_default_schedule_7x48,
        get_idle_duration_sec,
        get_schedule_slot,
        is_workstation_locked,
        lock_workstation,
        send_vk_media_stop,
        validate_test_lock_min,
    )

_SCREENTIME_EXPORTS: frozenset[str] = frozenset({
    "DEFAULT_TMP_TEST_DIR",
    "FAIL_OPEN_THRESHOLD_SEC",
    "MAX_TEST_LOCK_MIN",
    "VK_MEDIA_STOP",
    "WARNING_THRESHOLDS_SEC",
    "ScreenTimeEnforcer",
    "SystemAudioController",
    "build_default_schedule_7x48",
    "get_idle_duration_sec",
    "get_schedule_slot",
    "is_workstation_locked",
    "lock_workstation",
    "send_vk_media_stop",
    "validate_test_lock_min",
})

_APP_CONTROLLER_EXPORTS: frozenset[str] = frozenset({
    "SYSTEM_WHITELIST_EXES",
    "AppController",
    "AppRule",
    "EnforcerCoordinator",
    "ExeHashCache",
    "GroupBudgetConfig",
    "ProcessSnapshot",
    "SHA256Cache",
    "discover_local_test_app_hashes",
    "is_system_whitelisted",
    "match_process_against_rules",
})

__all__ = sorted(_SCREENTIME_EXPORTS | _APP_CONTROLLER_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _SCREENTIME_EXPORTS:
        from agent.enforcer import screentime

        return getattr(screentime, name)
    if name in _APP_CONTROLLER_EXPORTS:
        from agent.enforcer import app_controller

        return getattr(app_controller, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
