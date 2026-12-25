"""Own the live connection and its request queue outside the Qt event loop."""

import ctypes
import logging
import math
from queue import Empty, Queue
import sys
from threading import Event, Lock, Thread
from time import monotonic
from uuid import uuid4

from PySide6.QtCore import QObject, Signal

from .base import (
    ACTIONS,
    ACTIVITY_POLL_SEC,
    POLL_SEC,
    RECONNECT_SEC,
    Decoder,
    encode,
    error,
    reply,
    timestamp,
)

LOG = logging.getLogger(__name__)


def get_windows_idle_sec() -> float | None:
    """Return user idle duration in seconds on Windows via GetLastInputInfo (Hybrid Idle)."""
    if sys.platform != "win32":
        return None
    try:
        class _LastInputInfo(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        lii = _LastInputInfo()
        lii.cbSize = ctypes.sizeof(_LastInputInfo)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            return None
        tick_now = ctypes.windll.kernel32.GetTickCount() & 0xFFFFFFFF
        elapsed_ms = (tick_now - (lii.dwTime & 0xFFFFFFFF)) & 0xFFFFFFFF
        return max(0.0, float(elapsed_ms) / 1000.0)
    except Exception:
        return None


class AgentClient(QObject):
    connection_changed = Signal(bool)
    response = Signal(str, object)
    event_received = Signal(object)

    def __init__(self, connect, audio, idle_provider=None):
        super().__init__()
        self._connect = connect
        self._audio = audio
        self._idle_provider = (
            idle_provider
            if idle_provider is not None
            else (get_windows_idle_sec if sys.platform == "win32" else None)
        )
        self._queue = Queue()
        self._connected = False
        self._lock = Lock()
        self._stop = Event()
        self._thread = Thread(target=self._run, name="familio-ipc", daemon=True)

    def start(self):
        if not self._thread.is_alive():
            self._thread.start()

    def close(self):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=0.5)

    def request(self, action, payload=None):
        if action not in ACTIONS:
            raise ValueError(f"Yêu cầu ngoài Hợp đồng V2: {action}")
        with self._lock:
            if not self._connected:
                return False
            self._queue.put_nowait((action, payload or {}))
        return True

    @staticmethod
    def _send(transport, pending, action, payload):
        frame_id = uuid4().hex
        transport.send(encode({"kind": "request", "id": frame_id, "action": action,
                               "timestamp": timestamp(), "payload": payload}))
        timeout_sec = (
            15
            if action in (
                "enroll",
                "verify_parent_password",
                "get_audit_logs",
                "get_reward_tasks",
                "mark_reward_task_done",
                "request_extra_time",
                "force_sync",
            )
            else 4
        )
        pending[frame_id] = (action, monotonic() + timeout_sec)

    def _command(self, frame):
        frame_id, action = frame.get("id"), frame.get("action")
        if not isinstance(frame_id, str) or not frame_id:
            raise ValueError("Lệnh Agent thiếu id")
        payload = frame.get("payload")
        field = {"audio_mute": "send_media_stop", "audio_restore": "was_muted"}.get(action)
        if field is None:
            return error(frame_id, "UNKNOWN_ACTION", "Lệnh Agent ngoài hợp đồng.")
        if not isinstance(payload, dict) or not isinstance(payload.get(field), bool):
            return error(frame_id, "INVALID_JSON", f"Thiếu giá trị boolean {field}.")
        try:
            value = payload[field]
            if action == "audio_mute":
                previous = self._audio.mute_and_stop(value)
                return reply(frame_id, {"was_muted": previous, "is_muted": True})
            self._audio.restore(value)
            return reply(frame_id, {"is_muted": value})
        except Exception:
            LOG.exception("Không thể điều khiển âm thanh")
            return error(frame_id, "AUDIO_UNAVAILABLE", "Không thể điều khiển thiết bị âm thanh.")

    def _session(self, transport, pending):
        decoder = Decoder()
        next_poll = 0.0
        next_activity = 0.0
        activity_supported = self._idle_provider is not None
        while not self._stop.is_set():
            now = monotonic()
            if any(now >= deadline for _, deadline in pending.values()):
                raise TimeoutError("Không thể kết nối lúc này. Vui lòng thử lại sau.")
            if now >= next_poll and not any(action == "get_status" for action, _ in pending.values()):
                self._send(transport, pending, "get_status", {})
                next_poll = now + POLL_SEC
            if (
                activity_supported
                and self._connected
                and now >= next_activity
                and not any(action == "report_activity" for action, _ in pending.values())
            ):
                try:
                    idle_val = self._idle_provider()
                except Exception:
                    idle_val = None
                if isinstance(idle_val, (int, float)) and not isinstance(idle_val, bool):
                    idle_f = float(idle_val)
                    if not math.isnan(idle_f) and not math.isinf(idle_f) and idle_f >= 0.0:
                        self._send(transport, pending, "report_activity", {"idle_sec": round(idle_f, 2)})
                next_activity = now + ACTIVITY_POLL_SEC
            try:
                action, payload = self._queue.get_nowait()
            except Empty:
                pass
            else:
                try:
                    self._send(transport, pending, action, payload)
                except Exception:
                    self._request_interrupted(action)
                    raise
            chunk = transport.receive()
            if chunk is None:
                self._stop.wait(0.05)
                continue
            if not chunk:
                raise ConnectionError("Kết nối tạm ngắt")
            for frame in decoder.feed(chunk):
                kind = frame.get("kind")
                if kind == "command":
                    transport.send(encode(self._command(frame)))
                elif kind == "event" and isinstance(frame.get("payload"), dict):
                    self.event_received.emit(frame)
                elif kind == "response":
                    frame_id = frame.get("id")
                    if not isinstance(frame_id, str) or frame_id not in pending:
                        continue
                    if not isinstance(frame.get("ok"), bool):
                        raise ValueError("Phản hồi thiếu trường ok")
                    body = "payload" if frame["ok"] else "error"
                    if not isinstance(frame.get(body), dict):
                        raise ValueError(f"Phản hồi thiếu đối tượng {body}")
                    action, _ = pending.pop(frame_id)
                    if (
                        action == "report_activity"
                        and not frame["ok"]
                        and frame["error"].get("code") == "UNKNOWN_ACTION"
                    ):
                        activity_supported = False
                        continue
                    if action == "get_status" and frame["ok"] and not self._connected:
                        with self._lock:
                            self._connected = True
                        self.connection_changed.emit(True)
                    self.response.emit(action, frame)

    def _request_interrupted(self, action):
        if action not in {"get_status", "ping", "report_activity"}:
            self.response.emit(action, error(
                "", "DISCONNECTED", "Không thể kết nối lúc này. Vui lòng thử lại sau.",
            ))

    def _run(self):
        while not self._stop.is_set():
            pending = {}
            try:
                transport = self._connect()
                try:
                    self._session(transport, pending)
                finally:
                    transport.close()
            except Exception as exc:
                LOG.info("IPC Familio: %s", exc)
            finally:
                with self._lock:
                    was_connected = self._connected
                    self._connected = False
                if was_connected:
                    self.connection_changed.emit(False)
                for action, _ in pending.values():
                    self._request_interrupted(action)
                while not self._queue.empty():
                    action, _ = self._queue.get_nowait()
                    self._request_interrupted(action)
            self._stop.wait(RECONNECT_SEC)
