from enum import Enum
from datetime import datetime
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ParentSession:
    parent_id: int
    email: str
    full_name: str
    role: str
    expires_at: float
    csrf_token: str = field(repr=False)


@dataclass(frozen=True)
class ChildProfile:
    child_id: int
    name: str
    age_group: str = "6-11"


class DeviceStatus(Enum):
    ONLINE = "Trực tuyến"
    OFFLINE = "Ngoại tuyến"
    REVOKED = "Đã thu hồi"


@dataclass(frozen=True)
class EnrollmentCode:
    child_id: int
    expires_at: int
    code: str = field(repr=False)
    child_name: str = ""
    created_child: bool = False


@dataclass(frozen=True)
class RewardTask:
    task_id: int
    child_id: int
    title: str
    reward_min: int
    status: str = "PENDING"
    created_at: int = 0
    completed_at: int | None = None
    child_done_at: int | None = None


@dataclass(frozen=True)
class Device:
    device_id: str
    child_id: int
    device_name: str
    quota_used_sec: int
    os_version: str = "Windows 11"
    agent_version: str = "1.0"
    status: str = "ACTIVE"
    connection: DeviceStatus = DeviceStatus.ONLINE
    last_heartbeat_at: int | None = None
    tray_ui_alive: bool | None = None
    fail_open_active: bool | None = None
    hostname: str = ""
    pause_until: int = 0

    @property
    def heartbeat(self):
        if self.last_heartbeat_at is None:
            return "Chưa có dữ liệu"
        return datetime.fromtimestamp(self.last_heartbeat_at).strftime("%d/%m %H:%M")


class ApiError(Exception):
    def __init__(self, code: str, retry_after: int = 0):
        super().__init__(code)
        self.code = code
        self.retry_after = retry_after
