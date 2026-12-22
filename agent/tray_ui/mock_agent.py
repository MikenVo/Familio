"""Interactive TCP Mock Agent for Hợp đồng V2."""

from datetime import datetime, timedelta
import logging
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
from threading import Lock, Thread
from time import monotonic
from uuid import uuid4

from .ipc.base import ACTIONS, UTC7, Decoder, encode, error, reply, timestamp
from .ipc.tcp_client import ADDRESS

LOG = logging.getLogger(__name__)
HELP = """10/5/1 : cảnh báo số phút còn lại
lock   : ân hạn 60 giây trước khi khóa
group  : cảnh báo nhóm Trò chơi
block  : thông báo đóng Solitaire.exe
yes/no : duyệt/từ chối yêu cầu đang chờ lâu nhất
mute   : dừng media và tắt tiếng giả lập
restore: khôi phục tiếng giả lập
empty  : bật/tắt danh sách ứng dụng rỗng
server : bật/tắt lỗi kết nối Server
drop   : ngắt kết nối Tray UI
help   : xem lệnh
quit   : tắt Mock Agent"""


class MockAgent(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address=ADDRESS):
        super().__init__(address, Handler)
        self.lock = Lock()
        self.clients = set()
        self.started = monotonic()
        self.quota = 7200
        self.used_at_start = 3600
        self.pending = {}
        self.last_request = {}
        self.empty = False
        self.server_up = True
        self.was_muted = False
        self.last_reported_idle_sec = None

    def status(self):
        used = min(self.quota, self.used_at_start + monotonic() - self.started)
        remaining = max(0, self.quota - used)
        groups = {}
        for name, initial, limit in (("games", 1200, 2700), ("creative", 600, 3600), ("study", 1800, 7200)):
            groups[name] = {"used_sec": initial, "limit_sec": limit, "remaining_sec": limit - initial,
                            "exceeded": False, "kill_on_lock": name == "games"}
        return {"quota_date": datetime.now(UTC7).date().isoformat(), "daily_quota_sec": self.quota,
                "quota_used_sec": used, "quota_remaining_sec": remaining, "is_counting": remaining > 0,
                "is_idle": False, "is_locked_screen": False, "fail_open_active": False,
                "lock_active": False, "lock_remaining_sec": 0, "lock_reason": "", "next_allowed_time": None,
                "group_usage": groups, "active_monitored_apps": [] if self.empty else ["Solitaire.exe", "mspaint.exe"]}

    def respond(self, frame):
        frame_id, action = frame.get("id"), frame.get("action")
        payload = frame.get("payload")
        if not isinstance(frame_id, str) or not isinstance(action, str) or not isinstance(payload, dict):
            return error(frame_id if isinstance(frame_id, str) else "", "INVALID_JSON", "Yêu cầu không đúng cấu trúc.")
        if action not in ACTIONS:
            return error(frame_id, "UNKNOWN_ACTION", "Yêu cầu nằm ngoài Hợp đồng V2.")
        with self.lock:
            if action == "ping":
                return reply(frame_id, {"status": "alive"})
            if action == "get_status":
                return reply(frame_id, self.status())
            if action == "get_today_activity":
                return reply(frame_id, {
                    "quota_date": datetime.now(UTC7).strftime("%Y-%m-%d"),
                    "policy_version": 0,
                    "daily_quota_min": {"weekday": self.quota // 60, "weekend": self.quota // 60},
                    "weekly_schedule": None,
                    "apps": [],
                    "domains": [],
                })
            if action == "get_audit_logs":
                return reply(frame_id, {"audit_logs": []})
            if action == "verify_parent_password":
                if not self.server_up:
                    return error(frame_id, "SERVER_UNREACHABLE", "Agent chưa kết nối được máy chủ.")
                return reply(frame_id, {"ok": True, "verified": True, "purpose": payload.get("purpose", "manage")})
            if action == "report_activity":
                idle_sec = payload.get("idle_sec")
                if not isinstance(idle_sec, (int, float)) or isinstance(idle_sec, bool) or idle_sec < 0:
                    return error(frame_id, "INVALID_JSON", "idle_sec phải là số không âm.")
                self.last_reported_idle_sec = float(idle_sec)
                return reply(frame_id, {"accepted": True, "idle_sec": float(idle_sec)})
            if action == "enroll":
                server_url = str(payload.get("server_url") or "").strip().rstrip("/")
                enroll_code = str(payload.get("enroll_code") or "").strip().upper()
                if not (server_url.startswith("https://") or server_url.startswith("http://")) or len(enroll_code.replace("-", "")) != 8:
                    return error(frame_id, "INVALID_JSON", "Địa chỉ máy chủ hoặc mã ghép đôi không hợp lệ.")
                if not self.server_up:
                    return error(frame_id, "SERVER_UNREACHABLE", "Agent chưa kết nối được máy chủ.")
                if enroll_code in {"BAD0-0000", "EXPD-0000"}:
                    return error(frame_id, "FORBIDDEN", "Mã ghép đôi không hợp lệ hoặc đã hết hạn.")
                return reply(frame_id, {
                    "enrolled": True,
                    "device_id": f"mock-{enroll_code.lower()}",
                    "child_id": 3,
                    "server_url": server_url,
                    "message": "Đã ghép đôi thiết bị thành công.",
                })
            if action == "request_extra_time":
                minutes, reason = payload.get("requested_minutes"), payload.get("reason")
                if type(minutes) is not int or not 5 <= minutes <= 120 or not isinstance(reason, str) or len(reason) > 200:
                    return error(frame_id, "INVALID_JSON", "Nhập 5–120 phút và lý do tối đa 200 ký tự.")
            interval = 60 if action == "request_extra_time" else 10
            now = monotonic()
            if now - self.last_request.get(action, float("-inf")) < interval:
                return error(frame_id, "RATE_LIMITED", f"Vui lòng chờ {interval} giây giữa hai lần gửi.")
            if not self.server_up:
                return error(frame_id, "SERVER_UNREACHABLE", "Agent chưa kết nối được máy chủ.")
            self.last_request[action] = now
            if action == "force_sync":
                return reply(frame_id, {"synced": True, "policy_version": 12,
                                        "message": "Đã cập nhật chính sách mới nhất."})
            request_id = f"ext-{uuid4().hex[:8]}"
            self.pending[request_id] = minutes
            return reply(frame_id, {"request_id": request_id, "status": "pending",
                                    "message": "Đã gửi yêu cầu. Đang chờ phụ huynh duyệt."})

    def broadcast(self, frame):
        with self.lock:
            clients = tuple(self.clients)
        for client in clients:
            try:
                client.send(frame)
            except OSError:
                LOG.info("Mất kết nối một Tray UI")

    def event(self, kind, **payload):
        self.broadcast({"kind": "event", "type": kind, "timestamp": timestamp(), "payload": payload})

    def command(self, action, **payload):
        self.broadcast({"kind": "command", "id": f"{action}-{uuid4().hex}", "action": action,
                        "timestamp": timestamp(), "payload": payload})

    def resolve(self, approved):
        with self.lock:
            if not self.pending:
                print("Chưa có yêu cầu chờ duyệt.")
                return
            request_id = next(iter(self.pending))
            minutes = self.pending.pop(request_id)
            if approved:
                self.quota += minutes * 60
        message = f"Phụ huynh đã cấp thêm {minutes} phút." if approved else "Phụ huynh đã từ chối yêu cầu."
        self.event("extra_time_result", request_id=request_id, approved=approved,
                   granted_minutes=minutes if approved else 0, message=message)

    def drop_clients(self):
        with self.lock:
            clients = tuple(self.clients)
        for client in clients:
            try:
                client.request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def console(self, key):
        if key in {"10", "5", "1"}:
            minutes = int(key)
            with self.lock:
                self.used_at_start = max(0, self.quota - minutes * 60)
                self.started = monotonic()
            self.event("quota_warning", remaining_min=minutes,
                       message=f"Bạn còn {minutes} phút sử dụng. Hãy lưu bài làm.")
        elif key == "lock":
            tomorrow = (datetime.now(UTC7) + timedelta(days=1)).replace(hour=7, minute=0, second=0, microsecond=0)
            self.event("lock_countdown", grace_sec=60, reason="quota_exceeded",
                       next_allowed_time=tomorrow.isoformat(), message="Hãy lưu bài trước khi máy khóa.")
        elif key == "group":
            self.event("group_warning", group="games", grace_sec=60,
                       message="Nhóm Trò chơi đã hết hạn mức và sẽ đóng sau 60 giây.")
        elif key == "block":
            self.event("app_blocked", app_name="Solitaire.exe", reason="group_budget_exceeded",
                       message="Agent đã đóng ứng dụng.")
        elif key == "web":
            self.event("blocked_domain", domain="tiktok.com", reason="blocked_category",
                       category="social_media",
                       message="Trang web tiktok.com đã bị chặn do thuộc danh mục 'Mạng xã hội'.")
        elif key in {"yes", "no"}:
            self.resolve(key == "yes")
        elif key == "mute":
            self.command("audio_mute", send_media_stop=True)
        elif key == "restore":
            self.command("audio_restore", was_muted=self.was_muted)
        elif key in {"empty", "server"}:
            with self.lock:
                if key == "empty":
                    self.empty = not self.empty
                else:
                    self.server_up = not self.server_up
        elif key == "drop":
            self.drop_clients()
        else:
            print(HELP)


class Handler(BaseRequestHandler):
    def setup(self):
        self.request.settimeout(0.5)
        self.send_lock = Lock()
        with self.server.lock:
            self.server.clients.add(self)

    def finish(self):
        with self.server.lock:
            self.server.clients.discard(self)

    def send(self, frame):
        with self.send_lock:
            self.request.sendall(encode(frame))

    def handle(self):
        decoder = Decoder()
        while True:
            try:
                data = self.request.recv(8192)
            except TimeoutError:
                continue
            except OSError:
                return
            if not data:
                return
            try:
                for frame in decoder.feed(data):
                    if frame.get("kind") == "request":
                        if frame.get("action") != "get_status":
                            LOG.info("Request %s", frame.get("action"))
                        self.send(self.server.respond(frame))
                    elif frame.get("kind") == "response":
                        LOG.info("Tray response %s", frame)
                        payload = frame.get("payload")
                        if frame.get("ok") and isinstance(payload, dict) and isinstance(payload.get("was_muted"), bool):
                            with self.server.lock:
                                self.server.was_muted = payload["was_muted"]
                    else:
                        self.send(error("", "FORBIDDEN", "Loại bản tin không được phép."))
            except ValueError:
                try:
                    self.send(error("", "INVALID_JSON", "Bản tin không đúng NDJSON hoặc quá 64 KB."))
                except OSError:
                    pass
                return
            except OSError:
                return


def main():
    logging.basicConfig(level=logging.INFO)
    with MockAgent() as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        print(f"Mock Agent · {ADDRESS[0]}:{ADDRESS[1]}\n{HELP}")
        try:
            while (key := input("familio> ").strip().lower()) != "quit":
                if key:
                    server.console(key)
        except (EOFError, KeyboardInterrupt):
            pass
        finally:
            server.shutdown()
            server.drop_clients()
            thread.join()


if __name__ == "__main__":
    main()
