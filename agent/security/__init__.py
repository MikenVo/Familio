"""
Package bảo mật hệ thống tệp và phân quyền Windows cho Familio Agent (`agent.security`).

Sử dụng cơ chế nạp trễ chuẩn **PEP 562** (`__getattr__` và `__dir__`) để tránh
nạp sớm module con vào `sys.modules` và triệt tiêu hoàn toàn `RuntimeWarning` khi
chạy `python -m agent.security.<module>`.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent.security.acl import (
        SID_ADMINS,
        SID_SYSTEM,
        SID_USERS,
        apply_data_dir_acl,
        apply_ipc_token_acl,
        is_admin_or_system,
    )
    from agent.security.fs_acl import (
        ALLOWED_HARDENED_SIDS,
        DEFAULT_DATA_DIR,
        DEFAULT_LOG_DIR,
        DIR_INHERIT_FLAGS,
        FORBIDDEN_NON_ADMIN_SIDS,
        SENSITIVE_FILE_NAMES,
        SID_ADMINS_STR,
        SID_ANONYMOUS_STR,
        SID_AUTHENTICATED_USERS_STR,
        SID_EVERYONE_STR,
        SID_GUESTS_STR,
        SID_SYSTEM_STR,
        SID_USERS_STR,
        build_hardened_dacl,
        harden_directory_acl,
        harden_file_acl,
        inspect_acl,
        restore_inherited_acl,
        verify_directory_acl,
        verify_file_acl,
    )

_FS_ACL_EXPORTS: frozenset[str] = frozenset({
    "ALLOWED_HARDENED_SIDS",
    "DEFAULT_DATA_DIR",
    "DEFAULT_LOG_DIR",
    "DIR_INHERIT_FLAGS",
    "FORBIDDEN_NON_ADMIN_SIDS",
    "SENSITIVE_FILE_NAMES",
    "SID_ADMINS_STR",
    "SID_ANONYMOUS_STR",
    "SID_AUTHENTICATED_USERS_STR",
    "SID_EVERYONE_STR",
    "SID_GUESTS_STR",
    "SID_SYSTEM_STR",
    "SID_USERS_STR",
    "build_hardened_dacl",
    "harden_directory_acl",
    "harden_file_acl",
    "inspect_acl",
    "restore_inherited_acl",
    "verify_directory_acl",
    "verify_file_acl",
})

_ACL_LEGACY_EXPORTS: frozenset[str] = frozenset({
    "SID_ADMINS",
    "SID_SYSTEM",
    "SID_USERS",
    "apply_data_dir_acl",
    "apply_ipc_token_acl",
    "is_admin_or_system",
})

_SUBMODULES: frozenset[str] = frozenset({
    "acl",
    "fs_acl",
})

__all__ = sorted(_FS_ACL_EXPORTS | _ACL_LEGACY_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _FS_ACL_EXPORTS:
        from agent.security import fs_acl

        return getattr(fs_acl, name)
    if name in _ACL_LEGACY_EXPORTS:
        from agent.security import acl

        return getattr(acl, name)
    if name in _SUBMODULES:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__) | set(_SUBMODULES))
