from dataclasses import replace
from copy import deepcopy
from datetime import timedelta
from parent_ui.services.reports import sanitized, seed_history, today, weekly
from parent_ui.api.remote_demo import AuditEvent, Notification
from parent_ui.models.policy import Policy, validate
import hashlib
import secrets
import time
from enum import Enum
from math import ceil

from parent_ui.models import ApiError, ChildProfile, Device, DeviceStatus, EnrollmentCode, ParentSession, RewardTask


class Scenario(Enum):
    NORMAL = "Đăng nhập thành công"
    INVALID = "Sai thông tin đăng nhập"
    LOCKED = "Tài khoản tạm khóa"
    EXPIRE = "Hết phiên sau 5 giây"
    NETWORK = "Lỗi kết nối"
    LIMIT = "Giới hạn phiên"
    RATE = "Quá nhiều yêu cầu"


class MockClient:
    is_live = False

    def __init__(self, demo_family="multiple"):
        self.demo_family = demo_family
        self.scenario = Scenario.NORMAL
        self.failures = {}
        self.deadlines = {}
        self.accounts = {}
        self.remote_accounts = {}
        self.histories = {}
        self.messages = {}
        self.activity = {}
        self.policies = {}
        self.policy_audit = []
        self.policy_error = None
        self.families = {}
        self.tasks = {}
        self.active_email = None
        self.policy_error = None
        self.device_error = None

    def setup(self, name, email, password):
        salt = secrets.token_bytes(16)
        digest = hashlib.scrypt(password.encode(), salt=salt, n=2**13, r=8, p=1)
        self.accounts[email] = (name, salt, digest)

    def login(self, email, password):
        mode = self.scenario
        if mode == Scenario.NETWORK:
            raise ApiError("NETWORK")
        if mode == Scenario.LIMIT:
            self.security_event(email, "Vượt giới hạn phiên đăng nhập Demo")
            raise ApiError("SESSION_LIMIT")
        if mode == Scenario.RATE:
            raise ApiError("RATE_LIMIT", 30)
        now = time.monotonic()
        remaining = ceil(self.deadlines.get(email, 0) - now)
        if remaining > 0 or mode == Scenario.LOCKED:
            raise ApiError("ACCOUNT_LOCKED", max(remaining, 0) or 900)
        valid = True
        name = "Nguyễn Thị Lan"
        if email in self.accounts:
            name, salt, expected = self.accounts[email]
            actual = hashlib.scrypt(password.encode(), salt=salt, n=2**13, r=8, p=1)
            valid = secrets.compare_digest(actual, expected)
        if not valid or mode == Scenario.INVALID:
            self.security_event(email, "Đăng nhập thất bại")
            count = self.failures.get(email, 0) + 1
            self.failures[email] = count
            if count >= 5:
                self.failures.pop(email)
                self.deadlines[email] = now + 900
                self.security_event(email, "Tạm khóa đăng nhập 15 phút")
                raise ApiError("ACCOUNT_LOCKED", 900)
            raise ApiError("INVALID_CREDENTIALS")
        self.failures.pop(email, None)
        lifetime = 5 if mode == Scenario.EXPIRE else 43200
        self.active_email = email
        if email not in self.families:
            now = int(time.time())
            children = [ChildProfile(1, "Minh Anh"), ChildProfile(2, "Bảo Nam", "12-15")]
            devices = [Device("a", 1, "Máy tính", 1800, last_heartbeat_at=now, tray_ui_alive=True, fail_open_active=False),
                       Device("b", 1, "Máy tính bảng", 900, "Android 14", last_heartbeat_at=now-180),
                       Device("c", 2, "Điện thoại", 2340, "Android 13", connection=DeviceStatus.OFFLINE,
                              last_heartbeat_at=now-86400)]
            if self.demo_family == "empty":
                children, devices = [], []
            elif self.demo_family == "single":
                children, devices = children[:1], devices[:2]
            self.families[email] = (children, devices, {})
            self.histories[email] = seed_history(devices, today())
        self.security_event(email, "Đăng nhập thành công")
        return ParentSession(1, email, name, "parent", time.time() + lifetime, secrets.token_urlsafe())

    def setup_status(self):
        return True

    def logout(self):
        if self.active_email:
            self.families[self.active_email][2].clear()
        self.active_email = None
        self.policy_error = None
        self.device_error = None

    def family(self):
        if not self.active_email:
            raise ApiError("SESSION_EXPIRED")
        if self.device_error:
            raise ApiError(self.device_error)
        return self.families[self.active_email]

    def children(self):
        return list(self.family()[0])

    def devices(self, child_id):
        children, devices, _ = self.family()
        if not any(c.child_id == child_id for c in children):
            raise ApiError("ACCESS_DENIED")
        return [d for d in devices if d.child_id == child_id]

    def create_child(self, name, age_group="6-11"):
        children, _, _ = self.family()
        if not 1 <= len(name.strip()) <= 100:
            raise ApiError("INVALID_PROFILE")
        child = ChildProfile(max((c.child_id for c in children), default=0)+1, name.strip(), age_group or "6-11")
        children.append(child)
        self.record_activity(child.child_id, "CREATE_CHILD", child.name, None, {"name": child.name})
        return child

    def update_child(self, child_id, name):
        children, _, _ = self.family()
        clean = name.strip()
        if not 1 <= len(clean) <= 100:
            raise ApiError("INVALID_PROFILE")
        for i, c in enumerate(children):
            if c.child_id == child_id:
                updated = replace(c, name=clean)
                children[i] = updated
                self.record_activity(child_id, "UPDATE_CHILD", clean, {"name": c.name}, {"name": clean})
                return updated
        raise ApiError("ACCESS_DENIED")

    def delete_child(self, child_id, *, force=False):
        children, devices, _ = self.family()
        target = next((c for c in children if c.child_id == child_id), None)
        if target is None:
            raise ApiError("ACCESS_DENIED")
        active = [d for d in devices if d.child_id == child_id and d.connection != DeviceStatus.REVOKED]
        if active and not force:
            raise ApiError("CHILD_HAS_ACTIVE_DEVICES")
        children[:] = [c for c in children if c.child_id != child_id]
        devices[:] = [d for d in devices if d.child_id != child_id]
        self.record_activity(child_id, "DELETE_CHILD", target.name, {"name": target.name}, None)
        return {"ok": True, "child_id": child_id}

    def enroll_code(self, child_id, device_display_name=None):
        self.devices(child_id)
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        code = "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(2))
        enrollment = EnrollmentCode(child_id, int(time.time())+600, code)
        self.family()[2][code] = enrollment
        self.record_activity(child_id, "CREATE_ENROLL_CODE", str(child_id), None, {"expires_at":enrollment.expires_at})
        return enrollment

    def create_enroll_code_flexible(self, *, child_id=None, child_name=None, device_display_name=None):
        created_child = False
        cname = ""
        if child_id is None:
            if not child_name or not child_name.strip():
                raise ApiError("INVALID_PROFILE")
            c = self.create_child(child_name.strip())
            child_id = c.child_id
            cname = c.name
            created_child = True
        else:
            c = next((p for p in self.children() if p.child_id == child_id), None)
            cname = c.name if c else ""
        enr = self.enroll_code(child_id, device_display_name=device_display_name)
        return EnrollmentCode(child_id, enr.expires_at, enr.code, child_name=cname, created_child=created_child)

    def rename_device(self, device_id, display_name):
        _, devices, _ = self.family()
        for i, device in enumerate(devices):
            if device.device_id == device_id:
                new_name = display_name.strip() or device.hostname or device.device_name
                devices[i] = replace(device, device_name=new_name, hostname=device.hostname or device.device_name)
                self.record_activity(device.child_id, "UPDATE_DEVICE", device_id, device.device_name, new_name)
                return {"ok": True, "device_id": device_id, "display_name": new_name}
        raise ApiError("ACCESS_DENIED")

    def list_tasks(self, child_id):
        self.devices(child_id)
        return list(self.tasks.get((self.active_email, child_id), []))

    def create_task(self, child_id, title, reward_min):
        self.devices(child_id)
        bucket = self.tasks.setdefault((self.active_email, child_id), [])
        tid = max((t.task_id for t in bucket), default=0) + 1
        task = RewardTask(tid, child_id, title.strip(), int(reward_min), "PENDING", int(time.time()), None)
        bucket.insert(0, task)
        self.record_activity(child_id, "CREATE_REWARD_TASK", title.strip(), None, {"reward_min": int(reward_min)})
        return task

    def complete_task(self, task_id):
        self.family()
        for (em, cid), bucket in self.tasks.items():
            if em != self.active_email:
                continue
            for i, t in enumerate(bucket):
                if t.task_id == task_id:
                    if t.status == "COMPLETED":
                        raise ApiError("ALREADY_DONE")
                    done = replace(t, status="COMPLETED", completed_at=int(time.time()))
                    bucket[i] = done
                    self.record_activity(cid, "COMPLETE_REWARD_TASK", t.title, "PENDING", {"reward_min": t.reward_min})
                    return {"task_id": task_id, "status": "COMPLETED", "reward_min": t.reward_min}
        raise ApiError("ACCESS_DENIED")

    def delete_task(self, task_id):
        self.family()
        for (em, cid), bucket in self.tasks.items():
            if em != self.active_email:
                continue
            for i, t in enumerate(bucket):
                if t.task_id == task_id:
                    bucket.pop(i)
                    self.record_activity(cid, "DELETE_REWARD_TASK", t.title, t.status, None)
                    return {"ok": True, "task_id": task_id}
        raise ApiError("ACCESS_DENIED")

    def list_child_apps(self, child_id):
        self.devices(child_id)
        policy = self.get_policy(child_id).to_json()
        blocked_raw = (policy.get("app_control") or {}).get("blocked_apps", [])
        blocked = {
            (a.get("name") if isinstance(a, dict) else str(a)).strip().lower()
            for a in blocked_raw
            if a
        }
        base = (
            []
            if self.demo_family == "empty"
            else [
                {"exe_name": "chrome.exe", "display_name": "Google Chrome", "is_running": True},
                {"exe_name": "robloxplayerbeta.exe", "display_name": "Roblox", "is_running": True},
                {"exe_name": "winword.exe", "display_name": "Microsoft Word", "is_running": False},
            ]
        )
        out = []
        seen = set()
        for item in base:
            exe = item["exe_name"]
            seen.add(exe)
            out.append({**item, "blocked": exe in blocked, "manual": False})
        for exe in sorted(blocked - seen):
            out.append(
                {
                    "exe_name": exe,
                    "display_name": exe.removesuffix(".exe").replace("_", " ").title(),
                    "is_running": False,
                    "blocked": True,
                    "manual": True,
                }
            )
        return out

    def refresh_child_apps(self, child_id):
        self.devices(child_id)
        return {"ok": True, "child_id": child_id, "dispatched_command_ids": []}

    def simulate_pair(self, code):
        _, devices, codes = self.family()
        entry = codes.pop(code, None)
        if not entry or entry.expires_at <= time.time():
            raise ApiError("CODE_EXPIRED")
        device = Device(secrets.token_hex(8), entry.child_id, "Máy tính mới", 0,
                        last_heartbeat_at=int(time.time()), tray_ui_alive=True, fail_open_active=False)
        devices.insert(0, device)
        self.record_activity(device.child_id, "DEMO_ENROLLED", device.device_id, None, "ACTIVE")
        self.device_message(device, "Đã ghép đôi")
        return device

    def revoke(self, device_id):
        _, devices, _ = self.family()
        for i, device in enumerate(devices):
            if device.device_id == device_id:
                self.record_activity(device.child_id, "REVOKE_DEVICE", device_id, device.status, "REVOKED")
                self.device_message(device, "Đã thu hồi")
                devices[i] = replace(device, status="REVOKED", connection=DeviceStatus.REVOKED)
                return
        raise ApiError("ACCESS_DENIED")

    def get_policy(self, child_id):
        self.devices(child_id)
        key = self.active_email, child_id
        if key not in self.policies:
            self.policies[key] = {
                "child_id": child_id, "policy_id": 1, "policy_version": 1,
                "daily_quota_min": {"weekday": 120 if child_id == 1 else 90, "weekend": 150},
                "weekly_schedule": [[int(14 <= i < (42 if day < 5 else 44)) for i in range(48)] for day in range(7)],
                "app_control": {"mode": "BLOCKLIST", "allowed_apps": [], "blocked_apps": [],
                                "group_budgets": [{"group_id": "study", "daily_limit_min": None, "apps": []},
                                                  {"group_id": "games", "daily_limit_min": 45, "apps": []}] if child_id == 1 and self.demo_family != "empty" else []},
                "dns_control": {"blocked_domains": []}, "offline_fail_open_days": 4,
            }
        return Policy.from_json(self.policies[key])

    def update_policy(self, child_id, patch, expected_version):
        old = self.get_policy(child_id)
        if self.policy_error:
            raise ApiError(self.policy_error)
        if expected_version != old.version:
            raise ApiError("VERSION_CONFLICT")
        validate(patch)
        if set(patch) - {"daily_quota_min", "weekly_schedule", "app_control", "dns_control"}:
            raise ApiError("INVALID_PATCH")
        new = old.to_json()
        new.update(deepcopy(patch))
        new.update(policy_version=old.version + 1, policy_id=old.data["policy_id"] + 1,
                   updated_at=int(time.time()))
        self.policies[self.active_email, child_id] = new
        self.policy_audit.append(dict(actor=self.active_email, actor_role="parent", child_id=child_id,
                                      ip_address="127.0.0.1", created_at=new["updated_at"], action="UPDATE_POLICY",
                                      old_value_json=sanitized(old.to_json()), new_value_json=sanitized(new)))
        return Policy.from_json(new)

    def remote_demo(self):
        from parent_ui.api.remote_demo import RemoteDemo
        self.family()
        if self.active_email not in self.remote_accounts:
            self.remote_accounts[self.active_email] = RemoteDemo(self)
        demo = self.remote_accounts[self.active_email]
        demo.failure = None
        demo.tick()
        return demo

    def simulate_connection(self, child_id, device_id, online):
        self.devices(child_id)
        _, devices, _ = self.family()
        for index, device in enumerate(devices):
            if device.device_id == device_id and device.child_id == child_id and device.connection != DeviceStatus.REVOKED:
                if (device.connection == DeviceStatus.ONLINE) != online:
                    self.device_message(device, "Trực tuyến" if online else "Ngoại tuyến")
                devices[index] = replace(device, connection=DeviceStatus.ONLINE if online else DeviceStatus.OFFLINE)
                return
        raise ApiError("ACCESS_DENIED")

    def security_event(self, email, text):
        self.messages.setdefault(email, []).insert(0, Notification(text,time.time(),category="security"))
        self.activity.setdefault(email, []).append(AuditEvent(email,time.time(),"Tài khoản","DEMO_SECURITY",None,text))

    def device_message(self, device, text):
        self.messages[self.active_email].insert(0,Notification(f"{device.device_name} · {text}",time.time(),category="device"))

    def record_activity(self, child_id, action, target, old, new):
        self.activity[self.active_email].append(AuditEvent(self.active_email,time.time(),target,action,old,new,child_id))

    def usage(self, child_id, previous=False, device_id=None):
        self.devices(child_id)
        return weekly(self.histories[self.active_email],child_id,previous,device_id)

    def audit_events(self, child_id):
        if child_id is None:
            self.family()
        else:
            self.devices(child_id)
        email = self.active_email
        events = [e for e in self.activity[email] if e.child_id == child_id]
        remote = self.remote_accounts.get(email)
        if remote:
            events.extend(e for e in remote.audit if e.child_id == child_id)
        for row in self.policy_audit:
            if row["actor"] == email and row["child_id"] == child_id:
                events.append(AuditEvent(email,row["created_at"],str(child_id),row["action"],
                                         deepcopy(row["old_value_json"]),deepcopy(row["new_value_json"]),
                                         child_id,row["actor_role"],row["ip_address"]))
        return tuple(sorted(events,key=lambda e:e.timestamp,reverse=True))

    def change_demo_password(self, current, password, confirmation):
        self.family()
        account = self.accounts.get(self.active_email)
        if not account:
            raise ApiError("NO_PASSWORD")
        name,salt,expected = account
        actual = hashlib.scrypt(current.encode(),salt=salt,n=2**13,r=8,p=1)
        if not secrets.compare_digest(actual,expected):
            raise ApiError("INVALID_CREDENTIALS")
        if len(password)<10 or password != confirmation:
            raise ApiError("INVALID_NEW_PASSWORD")
        self.setup(name,self.active_email,password)
        self.security_event(self.active_email,"Đã đổi mật khẩu Demo")

    def export_report_csv(self, child_id, days=7):
        report = self.usage(child_id, previous=False)
        lines = ["day,minutes"]
        for i, mins in enumerate(report.days):
            day_str = (report.start + timedelta(days=i)).isoformat() if hasattr(report.start, "isoformat") else str(i)
            lines.append(f"{day_str},{mins if mins is not None else 0}")
        return "\ufeff" + "\n".join(lines) + "\n"

    def wipe_child_data(self, child_id):
        self.devices(child_id)
        samples = self.histories.get(self.active_email, [])
        before = len(samples)
        self.histories[self.active_email] = [s for s in samples if s.child_id != child_id]
        deleted = before - len(self.histories[self.active_email])
        self.record_activity(child_id, "WIPE_CHILD_DATA", str(child_id), {"deleted_events": deleted}, {"wiped": True})
        return {"ok": True, "child_id": child_id, "deleted_events": deleted, "wipe_commands": []}
