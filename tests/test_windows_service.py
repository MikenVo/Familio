"""
Bộ kiểm thử tự động cho Bước 7 — Windows Service (`LocalSystem`), SCM Recovery,
Khóa NTFS ACL (`agent/security/fs_acl.py`), DPAPI `LocalMachine`,
Service Config (`service_config.json`) và Hệ thống Log chạy nền.

Chạy 100% an toàn trong `pytest` trên `tmp_path` (KHÔNG cài đặt hay chỉnh sửa
Windows Service thật trên máy phát triển; mock lớp SCM cho luồng install/recovery).

Bao phủ đủ 6 kịch bản bắt buộc:
1. NTFS ACL thật trên `tmp_path`: `harden_directory_acl` + `verify_directory_acl`,
   Protected DACL, chỉ có `SYSTEM` & `Administrators` (`FILE_ALL_ACCESS`), không có
   `Users` / `Authenticated Users` / `Everyone`.
2. DPAPI `LocalMachine` Roundtrip & Tamper + bảo toàn tương thích ngược `CurrentUser`.
3. Service Config (đường dẫn tuyệt đối, schema validation, cấm bí mật) & Rotating Logger UTF-8.
4. Cấu hình SCM Recovery chuẩn thực tế (`ResetPeriod=86400`, `5000ms -> 15000ms -> 60000ms`,
   `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG = True`).
5. Vòng đời `SvcDoRun` -> `SvcStop` / `SvcShutdown` nối với `FamilioAgentDaemon` thật
   (`offline=True, safe_mode=True`, pipe ngẫu nhiên): kiểm tra thứ tự trạng thái SCM
   (`START_PENDING -> RUNNING -> STOP_PENDING -> STOPPED`), dừng sạch `< 3s` và kịch bản crash.
6. CLI không `RuntimeWarning` & an toàn `cp1252`: `python -W error::RuntimeWarning -m agent.service --help`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any
from unittest.mock import patch
import uuid

import ntsecuritycon
import pytest
import win32event
import win32security
import win32service
import winerror

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent.security as security_pkg
import agent.service as service_pkg
from agent.main import FamilioAgentDaemon
from agent.network.auth_manager import (
    CredentialStorageError,
    DpapiSecretStore,
    DPAPI_SCOPE_CURRENT_USER,
    DPAPI_SCOPE_LOCAL_MACHINE,
    read_dpapi_scope_metadata,
)
from agent.security.fs_acl import (
    DIR_INHERIT_FLAGS,
    SID_ADMINS_STR,
    SID_AUTHENTICATED_USERS_STR,
    SID_EVERYONE_STR,
    SID_SYSTEM_STR,
    SID_USERS_STR,
    harden_directory_acl,
    inspect_acl,
    restore_inherited_acl,
    verify_directory_acl,
    verify_file_acl,
)
from agent.service.config import (
    ServiceConfig,
    ServiceConfigError,
    load_service_config,
    save_service_config,
)
from agent.service.logging_setup import (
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
    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_DISPLAY_NAME,
    SERVICE_NAME,
    FamilioWindowsService,
    configure_scm_recovery,
    install_service,
)


def _make_svc_test_pipe_name() -> str:
    return rf"\\.\pipe\FamilioAgent_SvcTest_{uuid.uuid4().hex[:12]}"


# =============================================================================
# 1. NTFS ACL THẬT TRÊN tmp_path (Protected DACL: chỉ SYSTEM & Administrators)
# =============================================================================


def test_01_ntfs_acl_hardening_and_verification_on_tmp_path(tmp_path: Path) -> None:
    """
    Gọi `harden_directory_acl(tmp_dir)` trên thư mục NTFS thật thuộc `tmp_path`:
    - Xác nhận `verify_directory_acl(tmp_dir)` trả `True` và thư mục con `logs/` cũng đạt chuẩn.
    - Xác nhận `SE_DACL_PROTECTED` bật, có đúng 2 ACE `SYSTEM` & `Administrators`
      với `FILE_ALL_ACCESS` và cờ `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE`.
    - Xác nhận KHÔNG có ACE cho `Users`, `Authenticated Users`, `Everyone`.
    - Xác nhận các tệp nhạy cảm (`ogk_agent.db`, `auth_credentials.dpapi`, `service_config.json`)
      bên trong cũng được khóa Protected DACL.
    - Xác nhận thư mục có ACE cho `Users` / `Everyone` bị `verify_directory_acl` từ chối (`False`).
    """
    tmp_dir = tmp_path / "FamilioProgramData"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    sensitive_files = [
        tmp_dir / "ogk_agent.db",
        tmp_dir / "auth_credentials.dpapi",
        tmp_dir / "service_config.json",
    ]
    for fpath in sensitive_files:
        fpath.write_text("dummy", encoding="utf-8")

    # Thư mục đối chứng có quyền Everyone -> verify_directory_acl phải trả False
    insecure_dir = tmp_path / "InsecureDir"
    insecure_dir.mkdir(parents=True, exist_ok=True)
    insecure_dacl = win32security.ACL()
    insecure_dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION,
        DIR_INHERIT_FLAGS,
        ntsecuritycon.FILE_ALL_ACCESS,
        win32security.CreateWellKnownSid(win32security.WinLocalSystemSid, None),
    )
    insecure_dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION,
        DIR_INHERIT_FLAGS,
        ntsecuritycon.FILE_ALL_ACCESS,
        win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid, None),
    )
    insecure_dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION,
        DIR_INHERIT_FLAGS,
        ntsecuritycon.FILE_GENERIC_READ,
        win32security.CreateWellKnownSid(win32security.WinWorldSid, None),
    )
    win32security.SetNamedSecurityInfo(
        str(insecure_dir),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        insecure_dacl,
        None,
    )

    try:
        assert verify_directory_acl(insecure_dir) is False
        insecure_info = inspect_acl(insecure_dir, expect_directory=True)
        assert SID_EVERYONE_STR in insecure_info["forbidden_sids"]

        # Khóa cứng thư mục chính + logs/ + các tệp nhạy cảm
        harden_directory_acl(tmp_dir)

        assert verify_directory_acl(tmp_dir) is True
        assert verify_directory_acl(tmp_dir / "logs") is True

        info = inspect_acl(tmp_dir, expect_directory=True)
        assert info["exists"] is True
        assert info["is_protected"] is True
        assert info["has_system_full"] is True
        assert info["has_admins_full"] is True
        assert info["forbidden_sids"] == []
        assert info["unexpected_sids"] == []

        sids = {ace["sid"] for ace in info["aces"]}
        assert sids == {SID_SYSTEM_STR, SID_ADMINS_STR}
        assert SID_USERS_STR not in sids
        assert SID_AUTHENTICATED_USERS_STR not in sids
        assert SID_EVERYONE_STR not in sids

        for ace in info["aces"]:
            assert (ace["access_mask"] & ntsecuritycon.FILE_ALL_ACCESS) == ntsecuritycon.FILE_ALL_ACCESS
            assert (ace["ace_flags"] & DIR_INHERIT_FLAGS) == DIR_INHERIT_FLAGS

        # Kiểm tra các tệp nhạy cảm bên trong cũng đã được khóa cứng Protected DACL
        for fpath in sensitive_files:
            assert verify_file_acl(fpath) is True
    finally:
        # Khôi phục kế thừa ACL để pytest dọn dẹp tmp_path an toàn ngay cả khi chạy non-elevated
        restore_inherited_acl(insecure_dir)
        restore_inherited_acl(tmp_dir)
        restore_inherited_acl(tmp_dir / "logs")
        for fpath in sensitive_files:
            restore_inherited_acl(fpath)


# =============================================================================
# 2. DPAPI LocalMachine ROUNDTRIP, TAMPER DETECTION & TƯƠNG THÍCH NGƯỢC
# =============================================================================


def test_02_dpapi_local_machine_roundtrip_tamper_and_current_user_compat(
    tmp_path: Path,
) -> None:
    """
    Kiểm chứng:
    - Lưu & đọc credential với `dpapi_scope="local_machine"` trên `tmp_path` thành công.
    - Tuyệt đối không có plaintext token hay `access_token` trên ổ đĩa.
    - Sửa 1 byte trong tệp bị từ chối với `CredentialStorageError`.
    - Cô lập giữa 2 phạm vi (`current_user` không giải mã được tệp `local_machine`).
    - Phạm vi mặc định `current_user` cũ vẫn hoạt động nguyên vẹn 100%.
    """
    lm_file = tmp_path / "service_creds.dpapi"
    lm_store = DpapiSecretStore(
        file_path=lm_file,
        dpapi_scope=DPAPI_SCOPE_LOCAL_MACHINE,
    )
    assert lm_store.dpapi_scope == DPAPI_SCOPE_LOCAL_MACHINE
    assert "LOCAL_MACHINE" in repr(lm_store)

    secret_refresh = "LM_REFRESH_TOKEN_SUPER_SECRET_77889900"
    secret_policy = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    secret_access = "LM_ACCESS_TOKEN_MUST_NEVER_BE_WRITTEN"

    lm_store.save({
        "device_id": "svc-dev-001",
        "refresh_token": secret_refresh,
        "policy_secret": secret_policy,
        "server_url": "https://172.16.0.33:8443",
        "child_id": 7,
        "access_token": secret_access,
    })

    assert lm_file.is_file()
    raw_bytes = lm_file.read_bytes()
    assert secret_refresh.encode("utf-8") not in raw_bytes
    assert secret_policy.encode("utf-8") not in raw_bytes
    assert secret_access.encode("utf-8") not in raw_bytes
    assert b"refresh_token" not in raw_bytes

    # Metadata phạm vi tồn tại và không chứa bất kỳ bí mật nào
    assert read_dpapi_scope_metadata(lm_file) == DPAPI_SCOPE_LOCAL_MACHINE
    meta_file = lm_file.with_name(f"{lm_file.name}.meta.json")
    assert meta_file.is_file()
    meta_text = meta_file.read_text(encoding="utf-8")
    assert secret_refresh not in meta_text
    assert secret_policy not in meta_text
    assert secret_access not in meta_text

    # Roundtrip giải mã khớp 100%
    loaded = lm_store.load()
    assert loaded is not None
    assert loaded["device_id"] == "svc-dev-001"
    assert loaded["refresh_token"] == secret_refresh
    assert loaded["policy_secret"] == secret_policy
    assert loaded["server_url"] == "https://172.16.0.33:8443"
    assert loaded["child_id"] == 7
    assert "access_token" not in loaded

    # Cửa hàng phạm vi current_user không giải mã được tệp local_machine
    cu_reader = DpapiSecretStore(
        file_path=lm_file,
        dpapi_scope=DPAPI_SCOPE_CURRENT_USER,
    )
    with pytest.raises(CredentialStorageError):
        cu_reader.load()

    # Sửa 1 byte tệp local_machine -> ném CredentialStorageError
    corrupted = bytearray(raw_bytes)
    corrupted[len(corrupted) // 2] ^= 0xFF
    lm_file.write_bytes(bytes(corrupted))
    with pytest.raises(CredentialStorageError):
        lm_store.load()

    # Xác nhận phạm vi mặc định current_user vẫn hoạt động nguyên vẹn
    cu_file = tmp_path / "user_creds.dpapi"
    cu_store = DpapiSecretStore(file_path=cu_file)
    assert cu_store.dpapi_scope == DPAPI_SCOPE_CURRENT_USER
    cu_store.save(
        device_id="cu-dev-001",
        refresh_token="CU_REFRESH_TOKEN_123456",
        policy_secret="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    cu_loaded = cu_store.load()
    assert cu_loaded is not None
    assert cu_loaded["device_id"] == "cu-dev-001"
    assert cu_loaded["refresh_token"] == "CU_REFRESH_TOKEN_123456"
    assert not cu_file.with_name(f"{cu_file.name}.meta.json").exists()

    # Kiểm tra tham số dpapi_scope không hợp lệ bị từ chối
    with pytest.raises(ValueError):
        DpapiSecretStore(file_path=cu_file, dpapi_scope="invalid_scope")


# =============================================================================
# 3. SERVICE CONFIG & ROTATING LOGGER UTF-8 (KHÔNG LỘ BÍ MẬT)
# =============================================================================


def test_03_service_config_and_rotating_logger_no_secret_leak(tmp_path: Path) -> None:
    """
    Kiểm chứng:
    - `save_service_config` / `load_service_config` lưu đầy đủ đường dẫn tuyệt đối,
      mặc định `dpapi_scope="local_machine"`, rơi về mặc định an toàn khi thiếu trường,
      và từ chối tuyệt đối mọi trường bí mật (`access_token`, `refresh_token`, `policy_secret`).
    - `setup_service_logging` xoay vòng tệp UTF-8 đúng `backupCount` và tự động che bí mật
      (không rò rỉ token ra tệp log hay Windows Event Log).
    """
    cfg_path = tmp_path / "cfg" / "service_config.json"
    cfg = ServiceConfig(
        project_root=".",
        server_url="https://172.16.0.33:8443",
        offline=False,
        safe_mode=True,
        interval=30.0,
        tick_interval=0.5,
        pipe_name=_make_svc_test_pipe_name(),
        db_path=str(tmp_path / "ogk_agent.db"),
        dpapi_path=str(tmp_path / "auth_credentials.dpapi"),
        cert_path=str(tmp_path / "root_ca.crt"),
        pin_path=str(tmp_path / "root_ca_sha256.txt"),
        dns_port=5353,
        log_dir=str(tmp_path / "logs"),
        verbose=True,
    )

    saved_path = save_service_config(cfg, path=cfg_path, harden_acl=False)
    assert saved_path == cfg_path.resolve()

    loaded = load_service_config(cfg_path)
    assert loaded.dpapi_scope == DPAPI_SCOPE_LOCAL_MACHINE
    assert Path(loaded.project_root).is_absolute()
    assert Path(loaded.db_path).is_absolute()
    assert Path(loaded.dpapi_path).is_absolute()
    assert Path(loaded.cert_path).is_absolute()
    assert loaded.pin_path is not None and Path(loaded.pin_path).is_absolute()
    assert Path(loaded.log_dir).is_absolute()
    assert loaded.dns_port == 5353
    assert loaded.verbose is True

    # Thiếu trường trong JSON -> rơi về mặc định an toàn
    partial_path = tmp_path / "partial_config.json"
    partial_path.write_text(json.dumps({"offline": True}), encoding="utf-8")
    partial_loaded = load_service_config(partial_path)
    assert partial_loaded.offline is True
    assert partial_loaded.dpapi_scope == DPAPI_SCOPE_LOCAL_MACHINE
    assert partial_loaded.interval == 60.0
    assert partial_loaded.tick_interval == 1.0

    # Cố ý chèn khóa bí mật vào service_config.json -> bị từ chối ngay
    for secret_key in ("access_token", "refresh_token", "policy_secret"):
        bad_path = tmp_path / f"bad_{secret_key}.json"
        bad_path.write_text(json.dumps({secret_key: "LEAKED_VALUE"}), encoding="utf-8")
        with pytest.raises(ServiceConfigError):
            load_service_config(bad_path)

    # Kiểm thử RotatingFileHandler UTF-8 + xoay vòng + che bí mật
    log_dir = tmp_path / "svc_logs"
    unique_logger_name = f"familio.test.rotating.{uuid.uuid4().hex[:8]}"
    test_logger, handler = setup_service_logging(
        log_dir=log_dir,
        filename="agent_service.log",
        max_bytes=1024,
        backup_count=3,
        verbose=True,
        logger_name=unique_logger_name,
    )
    secret_acc = "SUPER_SECRET_ACCESS_XYZ123"
    secret_ref = "SUPER_SECRET_REFRESH_ABC456"
    secret_pol = "SUPER_SECRET_POLICY_999888"

    try:
        for i in range(45):
            test_logger.info(
                "Nhật ký tiếng Việt UTF-8 dòng %02d | access_token=%s | refresh_token=%s | "
                "policy_secret=%s | Authorization: Bearer %s",
                i,
                secret_acc,
                secret_ref,
                secret_pol,
                secret_acc,
            )
        handler.flush()
    finally:
        teardown_service_logging(test_logger, handler)

    log_files = sorted(log_dir.glob("agent_service.log*"))
    # Tệp chính + tối đa 3 tệp xoay vòng (tổng tối đa 4 tệp, phải có ít nhất 2 tệp chứng tỏ đã xoay vòng)
    assert 2 <= len(log_files) <= 4
    assert (log_dir / "agent_service.log").is_file()
    assert (log_dir / "agent_service.log.1").is_file()

    combined_logs = "\n".join(p.read_text(encoding="utf-8") for p in log_files)
    assert "Nhật ký tiếng Việt UTF-8" in combined_logs
    assert "[REDACTED]" in combined_logs
    assert secret_acc not in combined_logs
    assert secret_ref not in combined_logs
    assert secret_pol not in combined_logs

    # Kiểm tra bộ bọc Windows Event Log không crash ngoài SCM và che bí mật
    assert secret_acc not in redact_secrets(f"Bearer {secret_acc} policy_secret={secret_pol}")
    log_event_info("Kiểm thử Event Log Info ngoài SCM (an toàn)")
    log_event_warning("Kiểm thử Event Log Warning ngoài SCM (an toàn)")
    log_event_error("Kiểm thử Event Log Error ngoài SCM (an toàn)")


# =============================================================================
# 4. CẤU HÌNH SCM RECOVERY CHUẨN THỰC TẾ (MOCK SCM — KHÔNG ĐỤNG DỊCH VỤ THẬT)
# =============================================================================


class _FakeScmModule:
    SC_MANAGER_ALL_ACCESS = win32service.SC_MANAGER_ALL_ACCESS
    SC_MANAGER_CONNECT = win32service.SC_MANAGER_CONNECT
    SERVICE_CHANGE_CONFIG = win32service.SERVICE_CHANGE_CONFIG
    SERVICE_START = win32service.SERVICE_START
    SERVICE_QUERY_STATUS = win32service.SERVICE_QUERY_STATUS
    SERVICE_QUERY_CONFIG = win32service.SERVICE_QUERY_CONFIG
    SERVICE_CONFIG_FAILURE_ACTIONS = win32service.SERVICE_CONFIG_FAILURE_ACTIONS
    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG = SERVICE_CONFIG_FAILURE_ACTIONS_FLAG
    SERVICE_AUTO_START = win32service.SERVICE_AUTO_START
    SERVICE_DEMAND_START = win32service.SERVICE_DEMAND_START
    SC_ACTION_RESTART = win32service.SC_ACTION_RESTART

    def __init__(self) -> None:
        self.opened_scm: list[tuple[Any, Any, int]] = []
        self.opened_services: list[tuple[Any, str, int]] = []
        self.config2_calls: list[tuple[Any, int, Any]] = []
        self.closed_handles: list[Any] = []

    def OpenSCManager(self, machine: Any, db: Any, access: int) -> str:
        self.opened_scm.append((machine, db, access))
        return "FAKE_SCM_HANDLE"

    def OpenService(self, hscm: Any, name: str, access: int) -> str:
        self.opened_services.append((hscm, name, access))
        return f"FAKE_SVC_HANDLE:{name}"

    def ChangeServiceConfig2(self, hs: Any, info_level: int, info: Any) -> None:
        self.config2_calls.append((hs, info_level, info))

    def CloseServiceHandle(self, handle: Any) -> None:
        self.closed_handles.append(handle)


class _FakeServiceUtilModule:
    def __init__(self) -> None:
        self.install_calls: list[dict[str, Any]] = []

    def InstallService(
        self,
        pythonClassString: str,
        serviceName: str,
        displayName: str,
        *,
        startType: int | None = None,
        userName: str | None = None,
        password: str | None = None,
        description: str | None = None,
    ) -> None:
        self.install_calls.append({
            "pythonClassString": pythonClassString,
            "serviceName": serviceName,
            "displayName": displayName,
            "startType": startType,
            "userName": userName,
            "password": password,
            "description": description,
        })


def test_04_scm_recovery_configuration_and_mocked_install(tmp_path: Path) -> None:
    """
    Xác minh:
    - `configure_scm_recovery` truyền đúng `ResetPeriod=86400`, chuỗi hành động
      `((SC_ACTION_RESTART, 5000), (SC_ACTION_RESTART, 15000), (SC_ACTION_RESTART, 60000))`
      và bật `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG = True`.
    - `install_service` (với mock SCM) đăng ký tài khoản `LocalSystem` (`userName=None`),
      mặc định `SERVICE_AUTO_START`, ghi `service_config.json` đường dẫn tuyệt đối và áp SCM Recovery.
    """
    fake_scm = _FakeScmModule()
    summary = configure_scm_recovery(SERVICE_NAME, scm_module=fake_scm)

    assert summary["service_name"] == SERVICE_NAME
    assert summary["reset_period_sec"] == 86400
    assert summary["actions"] == (
        (win32service.SC_ACTION_RESTART, 5000),
        (win32service.SC_ACTION_RESTART, 15000),
        (win32service.SC_ACTION_RESTART, 60000),
    )
    assert summary["failure_actions_on_non_crash"] is True

    # Kiểm tra quyền mở handle dịch vụ đủ SERVICE_CHANGE_CONFIG | SERVICE_START
    assert len(fake_scm.opened_services) == 1
    _hscm, svc_name, svc_access = fake_scm.opened_services[0]
    assert svc_name == SERVICE_NAME
    assert (svc_access & win32service.SERVICE_CHANGE_CONFIG) == win32service.SERVICE_CHANGE_CONFIG
    assert (svc_access & win32service.SERVICE_START) == win32service.SERVICE_START

    # Kiểm tra chính xác 2 lệnh gọi ChangeServiceConfig2
    assert len(fake_scm.config2_calls) == 2
    _hs1, level1, payload1 = fake_scm.config2_calls[0]
    assert level1 == win32service.SERVICE_CONFIG_FAILURE_ACTIONS
    assert payload1["ResetPeriod"] == DEFAULT_RECOVERY_RESET_PERIOD_SEC == 86400
    assert tuple(payload1["Actions"]) == DEFAULT_RECOVERY_ACTIONS == (
        (win32service.SC_ACTION_RESTART, 5000),
        (win32service.SC_ACTION_RESTART, 15000),
        (win32service.SC_ACTION_RESTART, 60000),
    )

    _hs2, level2, payload2 = fake_scm.config2_calls[1]
    assert level2 == SERVICE_CONFIG_FAILURE_ACTIONS_FLAG
    assert payload2 is True

    # Handle dịch vụ và SCM đều phải được đóng sạch
    assert "FAKE_SCM_HANDLE" in fake_scm.closed_handles
    assert f"FAKE_SVC_HANDLE:{SERVICE_NAME}" in fake_scm.closed_handles

    # Kiểm tra luồng install_service trọn vẹn (mock SCM, không đụng Windows Service thật)
    fake_scm_install = _FakeScmModule()
    fake_svcutil = _FakeServiceUtilModule()
    cfg_file = tmp_path / "install_data" / "service_config.json"

    res = install_service(
        startup="auto",
        server_url="https://172.16.0.33:8443",
        offline=False,
        safe_mode=True,
        db_path=tmp_path / "install_data" / "ogk_agent.db",
        dpapi_path=tmp_path / "install_data" / "auth_credentials.dpapi",
        log_dir=tmp_path / "install_data" / "logs",
        config_path=cfg_file,
        data_dir=tmp_path / "install_data",
        scm_module=fake_scm_install,
        serviceutil_module=fake_svcutil,
        skip_env_check=True,
        harden_acl=False,
    )

    assert res["account"] == "LocalSystem"
    assert res["startup"] == "auto"
    assert cfg_file.is_file()
    assert len(fake_svcutil.install_calls) == 1
    inst = fake_svcutil.install_calls[0]
    assert inst["serviceName"] == SERVICE_NAME
    assert inst["displayName"] == SERVICE_DISPLAY_NAME
    assert inst["startType"] == win32service.SERVICE_AUTO_START
    assert inst["userName"] is None  # LocalSystem
    assert inst["password"] is None
    assert len(fake_scm_install.config2_calls) == 2


# =============================================================================
# 5. VÒNG ĐỜI SvcDoRun -> SvcStop / SvcShutdown NỐI VỚI FamilioAgentDaemon THẬT
# =============================================================================


class _TestableFamilioWindowsService(FamilioWindowsService):
    """
    Lớp con kế thừa 100% logic vòng đời thật của `FamilioWindowsService`, chỉ thay
    lớp đăng ký handle SCM (`RegisterServiceCtrlHandler` & `ReportServiceStatus`)
    để ghi lại chính xác trình tự trạng thái báo cáo lên SCM trong `pytest`.
    """

    def __init__(
        self,
        config_path: Path,
        *,
        daemon_cls: type[FamilioAgentDaemon] = FamilioAgentDaemon,
    ) -> None:
        # Không gọi win32serviceutil.ServiceFramework.__init__ (vốn cần SCM thật)
        self.ssh = None
        self.checkPoint = 0
        self.hWaitStop = win32event.CreateEvent(None, True, False, None)
        self._stop_reason = "stop"
        self._daemon = None
        self._service_logger = None
        self._log_handler = None
        self._config_path = config_path
        self._daemon_cls = daemon_cls
        self._last_error = None

        self.reported_statuses: list[dict[str, Any]] = []
        self.running_event = threading.Event()

    def ReportServiceStatus(
        self,
        serviceStatus: int,
        waitHint: int = 5000,
        win32ExitCode: int = 0,
        svcExitCode: int = 0,
    ) -> None:
        self.reported_statuses.append({
            "status": int(serviceStatus),
            "wait_hint": int(waitHint),
            "win32_exit_code": int(win32ExitCode),
            "svc_exit_code": int(svcExitCode),
        })
        if serviceStatus == win32service.SERVICE_RUNNING:
            self.running_event.set()


@pytest.mark.parametrize("stop_method", ["SvcStop", "SvcShutdown"])
def test_05_service_lifecycle_svcdorun_to_stop_and_shutdown(
    tmp_path: Path,
    stop_method: str,
) -> None:
    """
    Khởi chạy vòng đời `SvcDoRun` nối với `FamilioAgentDaemon` thật (`offline=True, safe_mode=True`,
    Named Pipe ngẫu nhiên, DNS cổng 0) -> kiểm tra cả 2 tín hiệu `SvcStop` và `SvcShutdown`:
    - `GetAcceptedControls()` bật cả `SERVICE_ACCEPT_STOP` và `SERVICE_ACCEPT_SHUTDOWN`.
    - Thứ tự trạng thái SCM chính xác: `START_PENDING -> RUNNING -> STOP_PENDING -> STOPPED`.
    - Dừng sạch `< 3 giây`, không còn luồng nền sống sót và ghi log vào `agent_service.log`.
    """
    cfg_path = tmp_path / f"service_config_{stop_method}.json"
    log_dir = tmp_path / f"logs_{stop_method}"
    cfg = ServiceConfig(
        offline=True,
        safe_mode=True,
        interval=60.0,
        tick_interval=0.2,
        pipe_name=_make_svc_test_pipe_name(),
        db_path=str(tmp_path / f"agent_{stop_method}.db"),
        dpapi_path=str(tmp_path / f"creds_{stop_method}.dpapi"),
        dns_port=0,
        log_dir=str(log_dir),
        verbose=False,
    )
    save_service_config(cfg, path=cfg_path, harden_acl=False)

    svc = _TestableFamilioWindowsService(config_path=cfg_path)
    accepted = svc.GetAcceptedControls()
    assert (accepted & win32service.SERVICE_ACCEPT_STOP) == win32service.SERVICE_ACCEPT_STOP
    assert (accepted & win32service.SERVICE_ACCEPT_SHUTDOWN) == win32service.SERVICE_ACCEPT_SHUTDOWN

    thread_exc: list[BaseException] = []

    def _run_service() -> None:
        try:
            svc.SvcRun()
        except BaseException as exc:
            thread_exc.append(exc)

    svc_thread = threading.Thread(target=_run_service, name=f"TestSvc-{stop_method}")
    svc_thread.start()

    try:
        assert svc.running_event.wait(timeout=5.0), (
            f"FamilioWindowsService không đạt trạng thái SERVICE_RUNNING trong 5s "
            f"(statuses={svc.reported_statuses}, exc={thread_exc})."
        )
        assert svc._daemon is not None
        assert svc._daemon.is_running is True

        # Gửi tín hiệu dừng (SvcStop hoặc SvcShutdown) và đo thời gian dừng sạch
        t0 = time.monotonic()
        getattr(svc, stop_method)()
        svc_thread.join(timeout=4.0)
        elapsed = time.monotonic() - t0

        assert not svc_thread.is_alive(), f"SvcDoRun không kết thúc sau {stop_method}."
        assert not thread_exc, f"SvcDoRun phát sinh ngoại lệ không mong muốn: {thread_exc}"
        assert elapsed < 3.0, f"Thời gian dừng dịch vụ quá chậm ({elapsed:.2f}s >= 3.0s)."
    finally:
        if svc_thread.is_alive():
            svc.SvcStop()
            svc_thread.join(timeout=3.0)

    status_sequence = [entry["status"] for entry in svc.reported_statuses]
    assert status_sequence == [
        win32service.SERVICE_START_PENDING,
        win32service.SERVICE_RUNNING,
        win32service.SERVICE_STOP_PENDING,
        win32service.SERVICE_STOPPED,
    ]
    assert svc.reported_statuses[0]["wait_hint"] > 0
    assert svc.reported_statuses[-1]["win32_exit_code"] == 0
    assert svc.reported_statuses[-1]["svc_exit_code"] == 0

    assert svc._daemon is not None
    assert svc._daemon.is_running is False
    assert svc._daemon.get_alive_threads() == []

    log_file = log_dir / "agent_service.log"
    assert log_file.is_file()
    log_text = log_file.read_text(encoding="utf-8")
    assert "SERVICE_RUNNING" in log_text
    assert stop_method in log_text


def test_05b_service_unhandled_crash_reports_nonzero_for_scm_recovery(
    tmp_path: Path,
) -> None:
    """
    Xác minh khi `SvcDoRun` gặp ngoại lệ không bắt được:
    - Ghi traceback (đã che bí mật) vào Rotating Log và Windows Event Log.
    - Báo `SERVICE_STOPPED` với mã lỗi khác 0 (`ERROR_SERVICE_SPECIFIC_ERROR`, `svcExitCode=1`)
      và ném lại ngoại lệ để kích hoạt SCM Recovery.
    """
    cfg_path = tmp_path / "crash_config.json"
    log_dir = tmp_path / "crash_logs"
    save_service_config(
        ServiceConfig(
            offline=True,
            safe_mode=True,
            pipe_name=_make_svc_test_pipe_name(),
            db_path=str(tmp_path / "crash.db"),
            dpapi_path=str(tmp_path / "crash.dpapi"),
            dns_port=0,
            log_dir=str(log_dir),
        ),
        path=cfg_path,
        harden_acl=False,
    )

    class _CrashingDaemon(FamilioAgentDaemon):
        def start(self) -> _CrashingDaemon:
            raise RuntimeError("Simulated crash with access_token=SECRET_SHOULD_BE_REDACTED")

    svc = _TestableFamilioWindowsService(config_path=cfg_path, daemon_cls=_CrashingDaemon)
    event_errors: list[str] = []

    with patch(
        "agent.service.win_service.log_event_error",
        side_effect=lambda msg: event_errors.append(msg) or True,
    ):
        with pytest.raises(RuntimeError, match="Simulated crash"):
            svc.SvcDoRun()

    status_sequence = [entry["status"] for entry in svc.reported_statuses]
    assert status_sequence == [
        win32service.SERVICE_START_PENDING,
        win32service.SERVICE_STOPPED,
    ]
    assert svc.reported_statuses[-1]["win32_exit_code"] == winerror.ERROR_SERVICE_SPECIFIC_ERROR
    assert svc.reported_statuses[-1]["svc_exit_code"] == 1
    assert len(event_errors) >= 1
    assert "SECRET_SHOULD_BE_REDACTED" not in event_errors[0]

    log_text = (log_dir / "agent_service.log").read_text(encoding="utf-8")
    assert "SCM Recovery" in log_text
    assert "SECRET_SHOULD_BE_REDACTED" not in log_text


# =============================================================================
# 6. CLI KHÔNG RuntimeWarning & AN TOÀN cp1252 + PEP 562 LAZY EXPORTS
# =============================================================================


def test_06_cli_no_runtime_warning_cp1252_safe_and_pep562_exports() -> None:
    """
    Kiểm chứng:
    - `python -W error::RuntimeWarning -m agent.service --help` thoát với `returncode == 0`
      cả trong môi trường UTF-8 lẫn `PYTHONIOENCODING=cp1252`.
    - `python -W error::RuntimeWarning -m agent.service install --help`,
      `python -W error::RuntimeWarning -m agent.network.auth_manager --help` và
      `python -W error::RuntimeWarning -m agent.main --help` đều sạch 0 `RuntimeWarning`.
    - Các package `agent.service` và `agent.security` hỗ trợ PEP 562 lazy exports đầy đủ.
    """
    commands = [
        [sys.executable, "-W", "error::RuntimeWarning", "-m", "agent.service", "--help"],
        [sys.executable, "-W", "error::RuntimeWarning", "-m", "agent.service", "install", "--help"],
        [sys.executable, "-W", "error::RuntimeWarning", "-m", "agent.network.auth_manager", "--help"],
        [sys.executable, "-W", "error::RuntimeWarning", "-m", "agent.main", "--help"],
    ]

    for extra_env in ({}, {"PYTHONIOENCODING": "cp1252"}):
        env = dict(os.environ)
        env.update(extra_env)
        for cmd in commands:
            proc = subprocess.run(
                cmd,
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=15,
                check=False,
            )
            assert proc.returncode == 0, (
                f"Lệnh {' '.join(cmd)} thất bại (env={extra_env}, rc={proc.returncode}): "
                f"stderr={proc.stderr!r}"
            )
            assert "RuntimeWarning" not in proc.stderr
            assert "UnicodeEncodeError" not in proc.stderr

    # Kiểm tra PEP 562 lazy import trên agent.service và agent.security
    assert service_pkg.FamilioWindowsService is FamilioWindowsService
    assert service_pkg.ServiceConfig is ServiceConfig
    assert service_pkg.configure_scm_recovery is configure_scm_recovery
    assert "FamilioWindowsService" in dir(service_pkg)

    assert security_pkg.harden_directory_acl is harden_directory_acl
    assert security_pkg.verify_directory_acl is verify_directory_acl
    assert "harden_directory_acl" in dir(security_pkg)
