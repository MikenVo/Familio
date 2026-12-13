"""
Module quản lý tệp cấu hình Windows Service (`C:\\ProgramData\\Familio\\service_config.json`) cho Bước 7.

Đảm bảo chuẩn sản phẩm thực tế (LocalSystem):
- Resolve toàn bộ đường dẫn thành đường dẫn tuyệt đối tại thời điểm `install` để
  Windows Service chạy dưới tài khoản `LocalSystem` (không có `PATH` người dùng)
  không bao giờ gặp `FileNotFoundError` hay `ModuleNotFoundError`.
- Kiểm soát schema chặt chẽ:
  + Các trường thiếu sẽ tự động rơi về giá trị mặc định an toàn (`dpapi_scope="local_machine"` cho Service).
  + Các trường sai kiểu dữ liệu hoặc vượt biên sẽ ném `ServiceConfigError`.
  + TUYỆT ĐỐI KHÔNG cho phép lưu `access_token`, `refresh_token`, `policy_secret` hay `enroll_code`.
- Ghi nguyên tử (`.tmp` -> `fsync` -> `os.replace`) và hỗ trợ khóa cứng NTFS ACL ngay sau khi lưu.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import threading
from typing import Any

from agent.config import DATA_DIR, DB_PATH, LOG_DIR
from agent.ipc.pipe_server import DEFAULT_PIPE_NAME
from agent.main import (
    DEFAULT_SYNC_INTERVAL_SEC,
    DEFAULT_TICK_INTERVAL_SEC,
    DEFAULT_TRAY_GRACE_SEC,
)
from agent.network.auth_manager import (
    DEFAULT_DPAPI_CREDENTIALS_PATH,
    DPAPI_SCOPE_LOCAL_MACHINE,
    VALID_DPAPI_SCOPES,
    normalize_dpapi_scope,
)
from agent.network.tls_client import (
    DEFAULT_ROOT_CA_CERT_PATH,
    DEFAULT_ROOT_CA_PIN_PATH,
)

# Đường dẫn thư mục gốc dự án Familio (dùng để nạp vào sys.path khi chạy LocalSystem)
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent.parent

# Đường dẫn mặc định của tệp cấu hình dịch vụ Windows
DEFAULT_SERVICE_CONFIG_PATH: Path = DATA_DIR / "service_config.json"

# Phạm vi DPAPI mặc định cho Windows Service LocalSystem
DEFAULT_SERVICE_DPAPI_SCOPE: str = DPAPI_SCOPE_LOCAL_MACHINE

# Tập khóa bí mật tuyệt đối nghiêm cấm xuất hiện trong service_config.json
FORBIDDEN_SECRET_KEYS: frozenset[str] = frozenset({
    "access_token",
    "refresh_token",
    "policy_secret",
    "enroll_code",
    "password",
    "secret",
})

# Danh sách chính xác các khóa thuộc schema hợp lệ
SERVICE_CONFIG_SCHEMA_KEYS: frozenset[str] = frozenset({
    "project_root",
    "server_url",
    "offline",
    "safe_mode",
    "interval",
    "tick_interval",
    "pipe_name",
    "db_path",
    "dpapi_path",
    "dpapi_scope",
    "cert_path",
    "pin_path",
    "dns_port",
    "log_dir",
    "allow_headless",
    "tray_grace_sec",
    "verbose",
})


class ServiceConfigError(ValueError):
    """Ngoại lệ ném ra khi tệp `service_config.json` không hợp lệ hoặc vi phạm bảo mật."""


def _resolve_abs_path(value: Path | str, *, field_name: str) -> str:
    if not isinstance(value, (str, Path)):
        raise ServiceConfigError(f"Trường '{field_name}' phải là chuỗi hoặc Path.")
    raw = str(value).strip()
    if not raw:
        raise ServiceConfigError(f"Trường '{field_name}' không được để trống.")
    return str(Path(raw).expanduser().resolve())


def _resolve_optional_abs_path(value: Path | str | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    return _resolve_abs_path(value, field_name=field_name)


def _validate_bool(value: Any, *, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ServiceConfigError(
            f"Trường '{field_name}' phải có kiểu boolean (True/False), nhận được: {type(value).__name__}."
        )
    return value


def _validate_positive_float(
    value: Any,
    *,
    field_name: str,
    minimum: float,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ServiceConfigError(
            f"Trường '{field_name}' phải là số thực, nhận được: {type(value).__name__}."
        )
    num = float(value)
    if num < minimum:
        raise ServiceConfigError(
            f"Trường '{field_name}' phải >= {minimum}, nhận được: {num}."
        )
    return num


def _validate_dns_port(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ServiceConfigError(
            f"Trường 'dns_port' phải là số nguyên (0..65535) hoặc null, nhận được: {type(value).__name__}."
        )
    if value < 0 or value > 65535:
        raise ServiceConfigError(
            f"Trường 'dns_port' phải nằm trong khoảng 0..65535, nhận được: {value}."
        )
    return int(value)


def _validate_server_url(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ServiceConfigError(
            f"Trường 'server_url' phải là chuỗi URL hoặc null, nhận được: {type(value).__name__}."
        )
    cleaned = value.strip()
    if not cleaned:
        return None
    if not (cleaned.startswith("https://") or cleaned.startswith("http://")):
        raise ServiceConfigError(
            f"Trường 'server_url' phải bắt đầu bằng 'https://' hoặc 'http://': {cleaned!r}"
        )
    return cleaned


def _validate_pipe_name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ServiceConfigError("Trường 'pipe_name' phải là chuỗi tên Named Pipe hợp lệ.")
    cleaned = value.strip()
    if not cleaned.startswith(r"\\.\pipe\\") and not cleaned.startswith(r"\\.\pipe"):
        raise ServiceConfigError(
            f"Trường 'pipe_name' phải có tiền tố '\\\\.\\pipe\\': {cleaned!r}"
        )
    return cleaned


@dataclass
class ServiceConfig:
    """
    Cấu hình runtime chuẩn hóa cho `FamilioWindowsService` (`C:\\ProgramData\\Familio\\service_config.json`).
    Toàn bộ đường dẫn tệp/thư mục đều được resolve thành đường dẫn tuyệt đối.
    """

    project_root: str = field(default_factory=lambda: str(PROJECT_ROOT.resolve()))
    server_url: str | None = None
    offline: bool = False
    safe_mode: bool = False
    interval: float = DEFAULT_SYNC_INTERVAL_SEC
    tick_interval: float = DEFAULT_TICK_INTERVAL_SEC
    pipe_name: str = DEFAULT_PIPE_NAME
    db_path: str = field(default_factory=lambda: str(DB_PATH.resolve()))
    dpapi_path: str = field(default_factory=lambda: str(DEFAULT_DPAPI_CREDENTIALS_PATH.resolve()))
    dpapi_scope: str = DEFAULT_SERVICE_DPAPI_SCOPE
    cert_path: str = field(default_factory=lambda: str(DEFAULT_ROOT_CA_CERT_PATH.resolve()))
    pin_path: str | None = field(default_factory=lambda: str(DEFAULT_ROOT_CA_PIN_PATH.resolve()))
    dns_port: int | None = None
    log_dir: str = field(default_factory=lambda: str(LOG_DIR.resolve()))
    allow_headless: bool = False
    tray_grace_sec: float = DEFAULT_TRAY_GRACE_SEC
    verbose: bool = False

    def __post_init__(self) -> None:
        self.project_root = _resolve_abs_path(self.project_root, field_name="project_root")
        self.server_url = _validate_server_url(self.server_url)
        self.offline = _validate_bool(self.offline, field_name="offline")
        self.safe_mode = _validate_bool(self.safe_mode, field_name="safe_mode")
        self.interval = _validate_positive_float(
            self.interval, field_name="interval", minimum=0.5
        )
        self.tick_interval = _validate_positive_float(
            self.tick_interval, field_name="tick_interval", minimum=0.1
        )
        self.pipe_name = _validate_pipe_name(self.pipe_name)
        self.db_path = _resolve_abs_path(self.db_path, field_name="db_path")
        self.dpapi_path = _resolve_abs_path(self.dpapi_path, field_name="dpapi_path")
        try:
            self.dpapi_scope = normalize_dpapi_scope(self.dpapi_scope)
        except ValueError as exc:
            raise ServiceConfigError(str(exc)) from exc
        if self.dpapi_scope not in VALID_DPAPI_SCOPES:
            raise ServiceConfigError(f"dpapi_scope không hợp lệ: {self.dpapi_scope!r}")
        self.cert_path = _resolve_abs_path(self.cert_path, field_name="cert_path")
        self.pin_path = _resolve_optional_abs_path(self.pin_path, field_name="pin_path")
        self.dns_port = _validate_dns_port(self.dns_port)
        self.log_dir = _resolve_abs_path(self.log_dir, field_name="log_dir")
        self.allow_headless = _validate_bool(
            self.allow_headless, field_name="allow_headless"
        )
        self.tray_grace_sec = _validate_positive_float(
            self.tray_grace_sec, field_name="tray_grace_sec", minimum=1.0
        )
        self.verbose = _validate_bool(self.verbose, field_name="verbose")

    def to_dict(self) -> dict[str, Any]:
        """Xuất cấu hình ra dict JSON-serializable, tuyệt đối chỉ gồm các khóa hợp lệ (không bí mật)."""
        return {
            "project_root": self.project_root,
            "server_url": self.server_url,
            "offline": self.offline,
            "safe_mode": self.safe_mode,
            "interval": self.interval,
            "tick_interval": self.tick_interval,
            "pipe_name": self.pipe_name,
            "db_path": self.db_path,
            "dpapi_path": self.dpapi_path,
            "dpapi_scope": self.dpapi_scope,
            "cert_path": self.cert_path,
            "pin_path": self.pin_path,
            "dns_port": self.dns_port,
            "log_dir": self.log_dir,
            "allow_headless": self.allow_headless,
            "tray_grace_sec": self.tray_grace_sec,
            "verbose": self.verbose,
        }

    def to_daemon_kwargs(self) -> dict[str, Any]:
        """Chuyển đổi trực tiếp sang tập tham số khởi tạo `FamilioAgentDaemon`."""
        return {
            "server_url": self.server_url,
            "offline": self.offline,
            "safe_mode": self.safe_mode,
            "interval_sec": self.interval,
            "tick_interval_sec": self.tick_interval,
            "pipe_name": self.pipe_name,
            "db_path": Path(self.db_path),
            "dpapi_path": Path(self.dpapi_path),
            "dpapi_scope": self.dpapi_scope,
            "cert_path": Path(self.cert_path),
            "pin_path": Path(self.pin_path) if self.pin_path is not None else None,
            "dns_port": self.dns_port,
            "require_tray": not self.allow_headless,
            "tray_grace_sec": self.tray_grace_sec,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ServiceConfig:
        """
        Parse và validate chặt chẽ một dict cấu hình.
        - Từ chối ngay nếu phát hiện trường bí mật cấm lưu (`access_token`, `refresh_token`, `policy_secret`, ...).
        - Nếu thiếu trường nào -> tự động dùng giá trị mặc định an toàn.
        - Nếu sai kiểu / giá trị vượt biên -> ném `ServiceConfigError`.
        """
        if not isinstance(raw, dict):
            raise ServiceConfigError("Nội dung service_config.json phải là một JSON object.")

        lowered_keys = {str(k).strip().lower() for k in raw.keys()}
        leaked = sorted(lowered_keys & FORBIDDEN_SECRET_KEYS)
        if leaked:
            raise ServiceConfigError(
                "Vi phạm chính sách bảo mật: không được phép lưu trường bí mật "
                f"({', '.join(leaked)}) vào service_config.json."
            )

        defaults = cls()
        kwargs: dict[str, Any] = defaults.to_dict()
        for key in SERVICE_CONFIG_SCHEMA_KEYS:
            if key in raw:
                val = raw[key]
                # Cho phép null với các trường tùy chọn; với các trường bắt buộc mà null -> fallback mặc định
                if val is None and key not in ("server_url", "pin_path", "dns_port"):
                    continue
                kwargs[key] = val

        return cls(**kwargs)


def save_service_config(
    config: ServiceConfig | dict[str, Any],
    path: Path | str = DEFAULT_SERVICE_CONFIG_PATH,
    *,
    harden_acl: bool = False,
) -> Path:
    """
    Ghi nguyên tử `service_config.json` (UTF-8, `.tmp` -> `fsync` -> `os.replace`).
    Tùy chọn khóa cứng NTFS Protected DACL cho tệp ngay sau khi ghi (`harden_acl=True`).
    """
    validated = (
        config if isinstance(config, ServiceConfig) else ServiceConfig.from_dict(config)
    )
    payload = validated.to_dict()

    # Bảo vệ 2 lớp: xác nhận không có bất kỳ khóa bí mật nào trước khi ghi xuống đĩa
    if set(payload.keys()) & FORBIDDEN_SECRET_KEYS:
        raise ServiceConfigError("Phát hiện khóa bí mật trong payload cấu hình dịch vụ.")

    target = Path(path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(
        f"{target.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    )
    json_bytes = (
        json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    ).encode("utf-8")

    try:
        with open(tmp_path, "wb") as f:
            f.write(json_bytes)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except OSError as exc:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise ServiceConfigError(
            f"Không thể ghi nguyên tử service_config.json ({target}): {exc}"
        ) from exc

    if harden_acl:
        from agent.security.fs_acl import harden_file_acl

        harden_file_acl(target)

    return target


def load_service_config(
    path: Path | str = DEFAULT_SERVICE_CONFIG_PATH,
    *,
    fallback_to_default: bool = False,
) -> ServiceConfig:
    """
    Đọc và validate tệp `service_config.json`.
    - Nếu `fallback_to_default=True` và tệp chưa tồn tại: trả về `ServiceConfig()` mặc định an toàn.
    - Nếu tệp bị hỏng JSON hoặc sai schema: ném `ServiceConfigError`.
    """
    target = Path(path)
    if not target.is_file():
        if fallback_to_default:
            return ServiceConfig()
        raise FileNotFoundError(f"Không tìm thấy tệp cấu hình dịch vụ: {target}")

    try:
        raw_text = target.read_text(encoding="utf-8")
        raw_obj = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ServiceConfigError(
            f"Không thể đọc hoặc phân tích JSON từ {target}: {exc}"
        ) from exc

    return ServiceConfig.from_dict(raw_obj)
