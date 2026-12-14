"""
Module khóa cứng NTFS ACL cho thư mục dữ liệu và tệp cấu hình nhạy cảm của Familio Agent (Bước 7).

Sử dụng trực tiếp Windows Security API (`win32security` / `ntsecuritycon`) thay vì lệnh shell:
- Thiết lập **Protected DACL** (`DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION`),
  ngắt hoàn toàn kế thừa quyền từ thư mục cha (ví dụ `C:\\ProgramData`) và không sao chép ACE kế thừa
  của `Users` / `Authenticated Users` / `Everyone`.
- Chỉ cấp duy nhất `FILE_ALL_ACCESS` (kèm cờ `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` trên thư mục)
  cho đúng 2 đối tượng đặc quyền:
  + `NT AUTHORITY\\SYSTEM` (`WinLocalSystemSid`, `S-1-5-18`)
  + `BUILTIN\\Administrators` (`WinBuiltinAdministratorsSid`, `S-1-5-32-544`)
- Áp dụng cho cả thư mục dữ liệu (`C:\\ProgramData\\Familio`), thư mục con `logs/` và các tệp nhạy cảm
  bên trong (`ogk_agent.db`, `ogk_agent.db-wal`, `ogk_agent.db-shm`, `auth_credentials.dpapi`, `service_config.json`).
"""

from __future__ import annotations

from collections.abc import Iterable
import logging
from pathlib import Path
from typing import Any

import ntsecuritycon
import pywintypes
import win32security
import winerror

from agent.config import DATA_DIR, LOG_DIR

logger = logging.getLogger(__name__)

# Đường dẫn thư mục dữ liệu và nhật ký mặc định
DEFAULT_DATA_DIR: Path = DATA_DIR
DEFAULT_LOG_DIR: Path = LOG_DIR

# Danh sách tệp cấu hình / dữ liệu nhạy cảm cần khóa cứng ACL nếu hiện diện trong thư mục dữ liệu
SENSITIVE_FILE_NAMES: tuple[str, ...] = (
    "ogk_agent.db",
    "ogk_agent.db-wal",
    "ogk_agent.db-shm",
    "auth_credentials.dpapi",
    "auth_credentials.dpapi.meta.json",
    "service_config.json",
)

# Chuỗi SID chuẩn Windows (không phụ thuộc ngôn ngữ hệ điều hành)
SID_SYSTEM_STR: str = "S-1-5-18"
SID_ADMINS_STR: str = "S-1-5-32-544"
SID_USERS_STR: str = "S-1-5-32-545"
SID_AUTHENTICATED_USERS_STR: str = "S-1-5-11"
SID_EVERYONE_STR: str = "S-1-1-0"
SID_GUESTS_STR: str = "S-1-5-32-546"
SID_ANONYMOUS_STR: str = "S-1-5-7"

ALLOWED_HARDENED_SIDS: frozenset[str] = frozenset({
    SID_SYSTEM_STR,
    SID_ADMINS_STR,
})

FORBIDDEN_NON_ADMIN_SIDS: frozenset[str] = frozenset({
    SID_USERS_STR,
    SID_AUTHENTICATED_USERS_STR,
    SID_EVERYONE_STR,
    SID_GUESTS_STR,
    SID_ANONYMOUS_STR,
})

DIR_INHERIT_FLAGS: int = (
    win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
)


def _create_well_known_sid(sid_type: int) -> Any:
    return win32security.CreateWellKnownSid(sid_type, None)


def build_hardened_dacl(*, is_directory: bool = True) -> Any:
    """
    Khởi tạo đối tượng `win32security.ACL` chuẩn sản phẩm:
    chỉ chứa đúng 2 `ACCESS_ALLOWED_ACE` cấp `FILE_ALL_ACCESS` cho
    `SYSTEM` (`WinLocalSystemSid`) và `Administrators` (`WinBuiltinAdministratorsSid`).

    - Với thư mục (`is_directory=True`): bật cờ `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE`
      để mọi tệp/thư mục con mới tạo đều kế thừa đúng chính sách bảo vệ này.
    - Với tệp đơn lẻ (`is_directory=False`): cờ kế thừa bằng `0`.
    """
    dacl = win32security.ACL()
    sid_system = _create_well_known_sid(win32security.WinLocalSystemSid)
    sid_admins = _create_well_known_sid(win32security.WinBuiltinAdministratorsSid)
    ace_flags = DIR_INHERIT_FLAGS if is_directory else 0

    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION,
        ace_flags,
        ntsecuritycon.FILE_ALL_ACCESS,
        sid_system,
    )
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION,
        ace_flags,
        ntsecuritycon.FILE_ALL_ACCESS,
        sid_admins,
    )
    return dacl


def _apply_protected_dacl(target: Path, *, is_directory: bool) -> None:
    """Áp dụng Protected DACL lên một thư mục hoặc tệp bằng `SetNamedSecurityInfo`."""
    dacl = build_hardened_dacl(is_directory=is_directory)
    sec_info = (
        win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION
    )
    win32security.SetNamedSecurityInfo(
        str(target),
        win32security.SE_FILE_OBJECT,
        sec_info,
        None,
        None,
        dacl,
        None,
    )


def harden_file_acl(path: Path | str) -> None:
    """
    Khóa cứng NTFS Protected DACL cho một tệp nhạy cảm đơn lẻ:
    tắt kế thừa quyền từ thư mục cha và chỉ cấp `FILE_ALL_ACCESS` cho `SYSTEM` & `Administrators`.
    """
    target = Path(path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp cần khóa ACL: {target}")
    if target.is_dir():
        raise IsADirectoryError(f"Đường dẫn là thư mục, vui lòng dùng harden_directory_acl: {target}")
    _apply_protected_dacl(target, is_directory=False)


def harden_directory_acl(
    path: Path | str = DEFAULT_DATA_DIR,
    *,
    create_logs_subdir: bool = True,
    sensitive_files: Iterable[str | Path] | None = None,
) -> None:
    """
    Tạo và khóa cứng NTFS Protected DACL cho thư mục dữ liệu (mặc định `C:\\ProgramData\\Familio`),
    thư mục con `logs` và các tệp cấu hình/dữ liệu nhạy cảm bên trong.

    Quy trình đảm bảo an toàn:
    1. Tạo `path` và `path / "logs"` nếu chưa tồn tại.
    2. Áp Protected DACL cho các tệp nhạy cảm hiện có (`ogk_agent.db`, `auth_credentials.dpapi`,
       `service_config.json`, ...) và thư mục `logs/`.
    3. Áp Protected DACL cho chính thư mục `path` (tắt kế thừa từ `C:\\ProgramData`,
       chỉ cấp `FILE_ALL_ACCESS` + `OI|CI` cho `SYSTEM` và `Administrators`).
    """
    target_dir = Path(path).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    logs_dir = target_dir / "logs"
    if create_logs_subdir:
        logs_dir.mkdir(parents=True, exist_ok=True)

    # Thu thập danh sách tệp nhạy cảm hiện có trong thư mục để khóa cứng trước khi khóa thư mục cha
    files_to_harden: list[Path] = []
    seen: set[Path] = set()

    for name in SENSITIVE_FILE_NAMES:
        candidate = target_dir / name
        if candidate.is_file() and candidate not in seen:
            files_to_harden.append(candidate)
            seen.add(candidate)

    if sensitive_files is not None:
        for item in sensitive_files:
            p = Path(item)
            if not p.is_absolute():
                p = target_dir / p
            p = p.resolve()
            if p.is_file() and p not in seen:
                files_to_harden.append(p)
                seen.add(p)

    for file_path in files_to_harden:
        _apply_protected_dacl(file_path, is_directory=False)

    if create_logs_subdir and logs_dir.is_dir():
        _apply_protected_dacl(logs_dir, is_directory=True)

    _apply_protected_dacl(target_dir, is_directory=True)
    logger.debug(
        "Đã khóa cứng NTFS Protected DACL cho %s (files=%d, logs=%s).",
        target_dir,
        len(files_to_harden),
        create_logs_subdir,
    )


def inspect_acl(
    path: Path | str = DEFAULT_DATA_DIR,
    *,
    expect_directory: bool | None = None,
) -> dict[str, Any]:
    """
    Đọc và phân tích chi tiết NTFS DACL của một thư mục hoặc tệp bằng `GetNamedSecurityInfo`.
    Trả về dict chứa trạng thái Protected DACL, danh sách ACE và kết luận `is_valid`.

    Lưu ý kỹ thuật Windows NTFS: gọi thẳng `GetNamedSecurityInfo` thay vì dựa hoàn toàn vào
    `Path.exists()` / `os.stat()` để vẫn đọc được DACL của thư mục con/tệp nhạy cảm khi
    thư mục cha đã khóa chặt `FILE_LIST_DIRECTORY` đối với người dùng không nâng quyền.
    """
    target = Path(path)
    result: dict[str, Any] = {
        "path": str(target),
        "exists": False,
        "is_directory": bool(expect_directory),
        "is_protected": False,
        "has_system_full": False,
        "has_admins_full": False,
        "forbidden_sids": [],
        "unexpected_sids": [],
        "non_allow_ace_count": 0,
        "aces": [],
        "is_valid": False,
    }

    try:
        sd = win32security.GetNamedSecurityInfo(
            str(target),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION,
        )
    except pywintypes.error as exc:
        if exc.winerror in (
            winerror.ERROR_FILE_NOT_FOUND,
            winerror.ERROR_PATH_NOT_FOUND,
        ):
            return result
        raise

    result["exists"] = True
    if expect_directory is not None:
        is_dir = bool(expect_directory)
    else:
        try:
            is_dir = target.is_dir()
        except OSError:
            is_dir = False
    result["is_directory"] = is_dir

    control, _rev = sd.GetSecurityDescriptorControl()
    is_protected = bool(control & win32security.SE_DACL_PROTECTED)
    result["is_protected"] = is_protected

    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        return result

    forbidden_found: list[str] = []
    unexpected_found: list[str] = []
    aces_info: list[dict[str, Any]] = []
    has_system_full = False
    has_admins_full = False
    non_allow_count = 0

    for idx in range(dacl.GetAceCount()):
        (ace_type, ace_flags), access_mask, ace_sid = dacl.GetAce(idx)
        sid_str = win32security.ConvertSidToStringSid(ace_sid)
        aces_info.append({
            "sid": sid_str,
            "ace_type": int(ace_type),
            "ace_flags": int(ace_flags),
            "access_mask": int(access_mask),
        })

        if sid_str in FORBIDDEN_NON_ADMIN_SIDS and sid_str not in forbidden_found:
            forbidden_found.append(sid_str)

        if ace_type != win32security.ACCESS_ALLOWED_ACE_TYPE:
            non_allow_count += 1
            continue

        if sid_str not in ALLOWED_HARDENED_SIDS:
            if sid_str not in unexpected_found:
                unexpected_found.append(sid_str)
            continue

        has_full_access = (
            (access_mask & ntsecuritycon.FILE_ALL_ACCESS) == ntsecuritycon.FILE_ALL_ACCESS
        )
        has_inherit_flags = (
            (ace_flags & DIR_INHERIT_FLAGS) == DIR_INHERIT_FLAGS
            if is_dir
            else True
        )

        if has_full_access and has_inherit_flags:
            if sid_str == SID_SYSTEM_STR:
                has_system_full = True
            elif sid_str == SID_ADMINS_STR:
                has_admins_full = True

    result["has_system_full"] = has_system_full
    result["has_admins_full"] = has_admins_full
    result["forbidden_sids"] = forbidden_found
    result["unexpected_sids"] = unexpected_found
    result["non_allow_ace_count"] = non_allow_count
    result["aces"] = aces_info
    result["is_valid"] = (
        is_protected
        and has_system_full
        and has_admins_full
        and not forbidden_found
        and not unexpected_found
        and non_allow_count == 0
    )
    return result


def verify_directory_acl(path: Path | str = DEFAULT_DATA_DIR) -> bool:
    """
    Kiểm tra thư mục đã được khóa cứng Protected DACL đúng chuẩn:
    - Tồn tại và bật `SE_DACL_PROTECTED`.
    - Có đầy đủ ACE `FILE_ALL_ACCESS` (`OI|CI`) cho `SYSTEM` và `Administrators`.
    - Không tồn tại bất kỳ ACE nào cho `Users`, `Authenticated Users`, `Everyone`
      hoặc bất kỳ SID ngoài danh sách cho phép.
    """
    target = Path(path)
    try:
        if target.exists() and not target.is_dir():
            return False
    except OSError:
        # Thư mục cha đã khóa FILE_LIST_DIRECTORY với user thường -> kiểm tra trực tiếp qua GetNamedSecurityInfo
        pass
    return bool(inspect_acl(target, expect_directory=True)["is_valid"])


def verify_file_acl(path: Path | str) -> bool:
    """Kiểm tra tệp nhạy cảm đã được khóa cứng Protected DACL đúng chuẩn."""
    target = Path(path)
    try:
        if target.exists() and not target.is_file():
            return False
    except OSError:
        pass
    return bool(inspect_acl(target, expect_directory=False)["is_valid"])


def restore_inherited_acl(path: Path | str) -> None:
    """
    Gỡ cờ Protected DACL và bật lại kế thừa quyền từ thư mục cha.
    Hữu ích khi dọn dẹp thư mục tạm trong môi trường kiểm thử không nâng quyền UAC.
    """
    target = Path(path)
    empty_dacl = win32security.ACL()
    try:
        win32security.SetNamedSecurityInfo(
            str(target),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
            | win32security.UNPROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            empty_dacl,
            None,
        )
    except pywintypes.error as exc:
        if exc.winerror in (
            winerror.ERROR_FILE_NOT_FOUND,
            winerror.ERROR_PATH_NOT_FOUND,
        ):
            return
        raise
