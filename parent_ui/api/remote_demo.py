"""In-memory P4 event source, scoped to one demo account."""
from dataclasses import dataclass
from enum import Enum
from time import time

from parent_ui.models import ApiError, DeviceStatus


class RequestStatus(Enum):
    PENDING = "Đang chờ"
    APPROVED = "Đã đồng ý"
    REJECTED = "Đã từ chối"


class CommandStatus(Enum):
    ACCEPTED = "Server Demo đã tiếp nhận"
    WAITING = "Đang chờ Agent Demo"
    APPLIED = "Agent Demo đã xác nhận"
    FAILED = "Lệnh thất bại"


@dataclass
class ExtraTimeRequest:
    id: int
    child_id: int
    device_id: str
    reason: str
    created_at: float
    minutes: int = 15
    status: RequestStatus = RequestStatus.PENDING


@dataclass
class RemoteCommand:
    device_id: str
    kind: str
    accepted_at: float
    status: CommandStatus = CommandStatus.ACCEPTED


@dataclass
class PauseSession:
    started_at: float
    expires_at: float


@dataclass
class Notification:
    text: str
    timestamp: float
    read: bool = False
    category: str = "activity"


@dataclass(frozen=True)
class AuditEvent:
    actor: str
    timestamp: float
    target: str
    action: str
    old_value: object
    new_value: object
    child_id: int | None = None
    role: str = "parent"
    ip: str | None = None


class RemoteDemo:
    def __init__(self, client):
        self.client = client
        self.owner = client.active_email
        self.requests = {}
        self.commands = {}
        self.locked = {}
        self.pauses = {}
        self.restored = set()
        self.notifications = client.messages.setdefault(self.owner, [])
        self.audit = []
        self.failure = None
        self.selected = {}
        devices = client.family()[1]
        if devices:
            self.new_request(devices[0].device_id)

    def check(self):
        if self.client.active_email != self.owner:
            raise ApiError("SESSION_EXPIRED")
        self.client.family()
        if self.failure:
            raise ApiError(self.failure)

    def device(self, device_id):
        self.check()
        for device in self.client.family()[1]:
            if device.device_id == device_id and device.connection != DeviceStatus.REVOKED:
                return device
        raise ApiError("ACCESS_DENIED")

    def record(self, target, action, old, new, actor=None):
        device_id = target.split("/")[0]
        child = next((d.child_id for d in self.client.families[self.owner][1] if d.device_id == device_id), None)
        self.audit.append(AuditEvent(actor or self.owner, time(), target, action, old, new, child,
                                     "system" if actor == "Đồng hồ Demo" else "parent"))

    def notify(self, text):
        self.notifications.insert(0, Notification(text, time()))

    def new_request(self, device_id):
        device = self.device(device_id)
        key = len(self.requests)+1
        req = ExtraTimeRequest(key, device.child_id, device_id, "Con muốn hoàn thành bài tập đang làm.", time())
        self.requests[key] = req
        self.notify(f"{device.device_name} · Có yêu cầu thêm 15 phút.")
        return req

    def for_child(self, child_id):
        return sorted((r for r in self.requests.values() if r.child_id == child_id),
                      key=lambda r:r.created_at, reverse=True)

    def decide(self, key, approve, elsewhere=False):
        self.check()
        req = self.requests[key]
        device = self.device(req.device_id)
        if req.status != RequestStatus.PENDING:
            raise ApiError("ALREADY_DONE")
        status = RequestStatus.APPROVED if approve else RequestStatus.REJECTED
        self.record(f"{device.device_id}/request/{key}", status.name, req.status.name, status.name,
                    "Phiên Demo khác" if elsewhere else None)
        req.status = status
        self.notify(f"{device.device_name} · {status.value} yêu cầu #{key}.")

    def command(self, device_id, lock):
        device = self.device(device_id)
        previous = self.commands.get(device_id)
        if previous and previous.status in (CommandStatus.ACCEPTED, CommandStatus.WAITING):
            raise ApiError("IN_PROGRESS")
        if self.locked.get(device_id, False) == lock:
            raise ApiError("ALREADY_DONE")
        kind = "LOCK" if lock else "UNLOCK"
        self.commands[device_id] = RemoteCommand(device_id, kind, time())
        self.record(device_id, kind, self.locked.get(device_id, False), "ACCEPTED")
        self.notify(f"{device.device_name} · Server Demo đã tiếp nhận {kind}.")

    def ack(self, device_id, ok):
        device = self.device(device_id)
        cmd = self.commands.get(device_id)
        if not cmd or cmd.status not in (CommandStatus.WAITING, CommandStatus.ACCEPTED):
            raise ApiError("NO_COMMAND")
        if device.connection != DeviceStatus.ONLINE:
            raise ApiError("OFFLINE")
        cmd.status = CommandStatus.APPLIED if ok else CommandStatus.FAILED
        if ok:
            self.locked[device_id] = cmd.kind == "LOCK"
        self.notify(f"{device.device_name} · {cmd.kind} · {cmd.status.value}.")

    def pause(self, device_id, minutes):
        device = self.device(device_id)
        if device.connection != DeviceStatus.ONLINE:
            raise ApiError("OFFLINE")
        if device_id in self.pauses or minutes not in (15,30,60,120):
            raise ApiError("IN_PROGRESS")
        now = time()
        self.pauses[device_id] = PauseSession(now, now+minutes*60)
        self.restored.discard(device_id)
        self.record(device_id, "START_PAUSE", None, now+minutes*60)
        self.notify(f"{device.device_name} · Bắt đầu tạm nghỉ {minutes} phút.")

    def end_pause(self, device_id):
        self.device(device_id)
        self.finish(device_id, False)

    def finish(self, device_id, automatic):
        pause = self.pauses.pop(device_id, None)
        if pause is None:
            raise ApiError("ALREADY_DONE")
        self.restored.add(device_id)
        self.record(device_id, "END_PAUSE", pause.expires_at, None, "Đồng hồ Demo" if automatic else None)
        self.notify(f"Thiết bị {device_id} · Kết thúc tạm nghỉ, khôi phục chính sách trong Demo.")

    def tick(self):
        changed = False
        now = time()
        for cmd in self.commands.values():
            if cmd.status == CommandStatus.ACCEPTED and now >= cmd.accepted_at+1:
                cmd.status = CommandStatus.WAITING
                changed = True
        for device_id,pause in list(self.pauses.items()):
            if now >= pause.expires_at:
                self.finish(device_id, True)
                changed = True
        return changed

    def description(self, device_id):
        lock = "Đã khóa" if self.locked.get(device_id) else "Đang mở khóa"
        if device_id in self.pauses:
            return lock + " · Đang tạm nghỉ"
        return lock + (" · Đã khôi phục chính sách" if device_id in self.restored else "")
