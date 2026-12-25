"""Read models and deterministic device-level history for the desktop demo."""
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
import json
import re

from parent_ui.services.categories import category_diff

ZONE = timezone(timedelta(hours=7))
DAYS = ("T2","T3","T4","T5","T6","T7","CN")


def today():
    return datetime.now(ZONE).date()


def stamp(ts):
    return datetime.fromtimestamp(ts, ZONE).strftime("%d/%m/%Y %H:%M")


@dataclass(frozen=True)
class UsageSample:
    day: date
    device_id: str
    child_id: int
    minutes: int
    groups: tuple
    apps: tuple


@dataclass
class UsageStatistics:
    start: date
    days: list
    groups: dict
    apps: dict
    devices: dict
    domains: list = field(default_factory=list)
    blocked_summary: dict = field(default_factory=dict)
    unlock_requests: list = field(default_factory=list)
    bonus_quota_min: int = 0
    effective_quota_min: int | None = None
    remaining_min: int | None = None

    @property
    def measured(self):
        return [m for m in self.days if m is not None]


def seed_history(devices, anchor):
    samples = []
    for idx, device in enumerate(devices):
        for ago in range(14):
            if device.child_id == 2 and ago > 0:
                continue
            day = anchor - timedelta(days=ago)
            minutes = device.quota_used_sec//60 if ago == 0 else (0, 45, 30, 70, 65, 75, 60)[day.weekday()]//(idx+1)
            groups = (("creative-lab",minutes//2),("study",minutes*3//4)) if minutes else ()
            apps = (("Trình duyệt",minutes//3,None),("Trình soạn thảo",minutes//2,"study"))
            samples.append(UsageSample(day,device.device_id,device.child_id,minutes,groups,apps))
    return samples


def weekly(samples, child_id, previous=False, device_id=None):
    now = today()
    start = now-timedelta(days=now.weekday() + 7*int(previous))
    report = UsageStatistics(start,[None]*7,{},{},{})
    for sample in samples:
        i = (sample.day-start).days
        if not 0 <= i < 7 or sample.child_id != child_id or device_id not in (None,sample.device_id):
            continue
        report.days[i] = (report.days[i] or 0)+sample.minutes
        report.devices[sample.device_id] = report.devices.get(sample.device_id,0)+sample.minutes
        for group, minutes in sample.groups:
            report.groups[group] = report.groups.get(group,0)+minutes
        for name, minutes, group in sample.apps:
            key = (name, sample.device_id, group)
            report.apps[key] = report.apps.get(key,0)+minutes
    return report


SENSITIVE = re.compile(r"password|passphrase|passwd|token|cookie|session|secret|hmac|signature|authorization|credential|csrf|pin_code|enroll.?code|api.?key|private.?key|^code$",re.I)


def sanitized(value):
    if isinstance(value, dict):
        return {k:("[Đã ẩn]" if SENSITIVE.search(k) else sanitized(v)) for k,v in value.items()}
    if isinstance(value,list):
        return [sanitized(v) for v in value]
    if isinstance(value,str):
        if value.lstrip().startswith(("{","[")):
            try:
                return sanitized(json.loads(value))
            except ValueError:
                return "[Dữ liệu có cấu trúc chưa đọc được]"
        if re.search(r"bearer\s+|(?:password|token|cookie|secret|session_id)\s*[:=]",value,re.I):
            return "[Đã ẩn]"
    return value


def changes(old, new, path=""):
    if old == new:
        return []
    if isinstance(old,dict) and isinstance(new,dict):
        lines = []
        for k in sorted(old.keys() | new.keys()):
            key = f"{path}.{k}" if path else k
            if k not in old or k not in new:
                lines.append(("Thêm " if k in new else "Bỏ ")+key)
            else:
                lines.extend(changes(old[k], new[k], key))
        return lines
    if path.endswith("group_budgets") and isinstance(old,list) and isinstance(new,list):
        if all(isinstance(g,dict) and "group_id" in g for g in old+new):
            return category_diff(old,new) or [path]
    if isinstance(old,list) and isinstance(new,list):
        lines = []
        for i in range(max(len(old),len(new))):
            key = f"{path}[{i}]"
            if i >= len(old) or i >= len(new):
                lines.append(("Thêm " if i >= len(old) else "Bỏ ")+key)
            else:
                lines.extend(changes(old[i],new[i],key))
        return lines
    return [f"{path or 'Giá trị'}: {json.dumps(old,ensure_ascii=False)} → {json.dumps(new,ensure_ascii=False)}"]


def filtered(events, query="", action=None, actor=None, since=0):
    return sorted((e for e in events if e.timestamp >= since and (not action or e.action == action)
                   and (not actor or e.actor == actor)
                   and query.casefold() in f"{e.actor} {e.action} {action_name(e)} {e.target}".casefold()),
                  key=lambda e:e.timestamp, reverse=True)

def action_name(event):
    if event.action == "DEMO_SECURITY":
        return str(event.new_value)
    return {
        "CREATE_CHILD": "Thêm hồ sơ bé",
        "UPDATE_CHILD": "Đổi tên hồ sơ bé",
        "RENAME_CHILD": "Đổi tên hồ sơ bé",
        "DELETE_CHILD": "Xóa hồ sơ bé",
        "CREATE_ENROLL_CODE": "Tạo mã ghép đôi",
        "ENROLL_DEVICE": "Ghép đôi thiết bị mới",
        "UPDATE_DEVICE": "Đổi tên thiết bị",
        "RENAME_DEVICE": "Đổi tên thiết bị",
        "DEMO_ENROLLED": "Ghép đôi thiết bị",
        "REVOKE_DEVICE": "Thu hồi thiết bị",
        "UPDATE_POLICY": "Cập nhật quy tắc sử dụng",
        "POLICY_UPDATE": "Cập nhật quy tắc sử dụng",
        "APPROVED": "Đồng ý xin thêm giờ",
        "REJECTED": "Từ chối xin thêm giờ",
        "UNLOCK_REQUEST_APPROVED": "Đồng ý xin thêm giờ",
        "UNLOCK_REQUEST_REJECTED": "Từ chối xin thêm giờ",
        "DECIDE_UNLOCK_REQUEST": "Xử lý yêu cầu xin thêm giờ",
        "DISPATCH_COMMAND": "Gửi điều khiển từ xa",
        "REMOTE_COMMAND": "Gửi điều khiển từ xa",
        "WIPE_CHILD_DATA": "Xóa lịch sử hoạt động của bé",
        "CHANGE_PASSWORD": "Đổi mật khẩu tài khoản",
        "INITIAL_PARENT_SETUP": "Thiết lập tài khoản phụ huynh",
        "CLOCK_SKEW_DETECTED": "Phát hiện thay đổi giờ hệ thống",
        "PARENT_VERIFY_DEVICE": "Xác thực phụ huynh trên máy bé",
        "PARENT_VERIFY_FAILED": "Nhập sai mật khẩu phụ huynh",
        "UNINSTALL_REQUESTED": "Yêu cầu gỡ cài đặt Familio",
        "CREATE_REWARD_TASK": "Tạo nhiệm vụ thưởng giờ",
        "CHILD_DONE_REWARD_TASK": "Con báo đã làm xong nhiệm vụ",
        "COMPLETE_REWARD_TASK": "Xác nhận & cộng giờ thưởng",
        "DELETE_REWARD_TASK": "Xóa nhiệm vụ thưởng giờ",
        "LOCK": "Khóa thiết bị",
        "UNLOCK": "Mở khóa thiết bị",
        "START_PAUSE": "Bật chế độ tạm nghỉ",
        "PAUSE_DEVICE": "Bật chế độ tạm nghỉ",
        "END_PAUSE": "Kết thúc tạm nghỉ",
        "RESUME_DEVICE": "Kết thúc tạm nghỉ",
    }.get(event.action, "Cập nhật hệ thống")
