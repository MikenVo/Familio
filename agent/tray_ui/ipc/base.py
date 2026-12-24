"""NDJSON framing shared by both transports and the mock."""

from datetime import datetime, timedelta, timezone
import json
from typing import Protocol

MAX_FRAME = 64 * 1024
ACTIONS = frozenset({
    "get_status",
    "get_today_activity",
    "get_audit_logs",
    "get_reward_tasks",
    "mark_reward_task_done",
    "request_extra_time",
    "force_sync",
    "ping",
    "report_activity",
    "tray_heartbeat",
    "enroll",
    "verify_parent_password",
})
RECONNECT_SEC = 3.0
POLL_SEC = 1.5
ACTIVITY_POLL_SEC = 5.0
UTC7 = timezone(timedelta(hours=7))


class Transport(Protocol):
    def receive(self) -> bytes | None:
        """Return bytes, None when idle, or b'' on EOF."""

    def send(self, data: bytes) -> None: ...

    def close(self) -> None: ...


def timestamp() -> str:
    return datetime.now(UTC7).isoformat(timespec="seconds")


def encode(frame: dict) -> bytes:
    data = (json.dumps(frame, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    if len(data) > MAX_FRAME:
        raise ValueError("Bản tin vượt quá 64 KB")
    return data


def _invalid_number(value: str):
    raise ValueError(f"Số JSON không hợp lệ: {value}")


class Decoder:
    def __init__(self):
        self.buffer = bytearray()

    def feed(self, chunk: bytes):
        self.buffer.extend(chunk)
        while (end := self.buffer.find(b"\n")) >= 0:
            if end >= MAX_FRAME:
                raise ValueError("Bản tin vượt quá 64 KB")
            frame = json.loads(self.buffer[:end].decode("utf-8"), parse_constant=_invalid_number)
            del self.buffer[:end + 1]
            if not isinstance(frame, dict):
                raise ValueError("Bản tin phải là đối tượng JSON")
            yield frame
        if len(self.buffer) >= MAX_FRAME:
            raise ValueError("Bản tin vượt quá 64 KB")


def reply(frame_id: str, payload: dict) -> dict:
    return {"kind": "response", "id": frame_id, "ok": True, "payload": payload}


def error(frame_id: str, code: str, message: str) -> dict:
    return {"kind": "response", "id": frame_id, "ok": False,
            "error": {"code": code, "message": message}}
