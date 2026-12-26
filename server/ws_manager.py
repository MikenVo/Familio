"""
Quản lý kết nối WebSocket (Agent & Parent) & cơ chế Dual Delivery cho OGK-Server.
Tuân thủ mục 3 của docs/api_contract_v1.md và kênh push real-time /api/v1/ws/parent.
"""

import asyncio
from dataclasses import dataclass
import json
import time
from typing import Any

from fastapi import WebSocket

try:
    from database import get_connection
except ImportError:
    from server.database import get_connection


@dataclass(frozen=True)
class _ParentSocketMeta:
    parent_id: int
    session_id_hash: str
    role: str
    linked_child_id: int | None


class ConnectionManager:
    """Lưu giữ các kết nối WebSocket đang online theo device_id (Agent) và parent_id/session/child-view (Parentio)."""

    def __init__(self) -> None:
        self._active: dict[str, WebSocket] = {}
        self._parent_sockets: dict[int, set[WebSocket]] = {}
        self._admin_sockets: set[WebSocket] = set()
        self._child_view_sockets: dict[int, set[WebSocket]] = {}
        self._session_sockets: dict[str, set[WebSocket]] = {}
        self._parent_meta: dict[WebSocket, _ParentSocketMeta] = {}
        self._ack_waiters: dict[int, list[asyncio.Event]] = {}

    # --- Agent WebSocket connections ---

    def register(self, device_id: str, websocket: WebSocket) -> WebSocket | None:
        prev = self._active.get(device_id)
        self._active[device_id] = websocket
        return prev if prev is not websocket else None

    async def connect_device(self, device_id: str, websocket: WebSocket) -> None:
        """Đăng ký socket mới cho thiết bị và đóng sạch socket cũ nếu thiết bị reconnect."""
        prev = self.register(device_id, websocket)
        if prev is not None:
            try:
                await prev.close(code=1000)
            except Exception:
                pass

    def disconnect_device(self, device_id: str, websocket: WebSocket) -> bool:
        """
        Chỉ xóa socket khỏi `_active` và trả True (để phát `device_offline`)
        khi socket đang đóng chính là socket hiện tại của `device_id`.
        """
        if self._active.get(device_id) is websocket:
            self._active.pop(device_id, None)
            return True
        return False

    def unregister(self, device_id: str, websocket: WebSocket) -> bool:
        return self.disconnect_device(device_id, websocket)

    def is_online(self, device_id: str) -> bool:
        return device_id in self._active

    async def send_command_ws(self, device_id: str, command_msg: dict[str, Any]) -> bool:
        """Gửi gói COMMAND qua WebSocket nếu thiết bị đang online. Trả về True nếu gửi thành công."""
        ws = self._active.get(device_id)
        if ws is None:
            return False
        try:
            await ws.send_json(command_msg)
            return True
        except Exception:
            self.disconnect_device(device_id, ws)
            return False

    async def send_agent_event(self, device_id: str, event_msg: dict[str, Any]) -> bool:
        """Gửi gói EVENT thông báo tức thời tới Agent đang online (ví dụ từ chối xin thêm giờ)."""
        ws = self._active.get(device_id)
        if ws is None:
            return False
        try:
            await ws.send_json(event_msg)
            return True
        except Exception:
            self.disconnect_device(device_id, ws)
            return False

    async def close_device(self, device_id: str, code: int = 4003) -> bool:
        """Đóng ngay kết nối WebSocket đang mở của thiết bị (ví dụ khi bị REVOKED -> mã 4003)."""
        ws = self._active.pop(device_id, None)
        if ws is None:
            return False
        try:
            await ws.close(code=code)
        except Exception:
            pass
        return True

    # --- Async command ACK waiters (for non-blocking /refresh) ---

    def register_command_waiter(self, command_id: int) -> asyncio.Event:
        ev = asyncio.Event()
        self._ack_waiters.setdefault(int(command_id), []).append(ev)
        return ev

    def unregister_command_waiter(self, command_id: int, ev: asyncio.Event) -> None:
        waiters = self._ack_waiters.get(int(command_id))
        if waiters is not None:
            try:
                waiters.remove(ev)
            except ValueError:
                pass
            if not waiters:
                self._ack_waiters.pop(int(command_id), None)

    def notify_command_ack(self, command_id: int) -> None:
        waiters = self._ack_waiters.get(int(command_id))
        if waiters:
            for ev in list(waiters):
                ev.set()

    # --- Parent WebSocket connections (/api/v1/ws/parent) ---

    def register_parent(
        self,
        parent_id: int,
        role: str,
        websocket: WebSocket,
        *,
        session_id_hash: str = "",
        linked_child_id: int | None = None,
    ) -> None:
        pid = int(parent_id)
        cid = int(linked_child_id) if linked_child_id is not None else None
        meta = _ParentSocketMeta(
            parent_id=pid,
            session_id_hash=str(session_id_hash or ""),
            role=str(role or "parent"),
            linked_child_id=cid,
        )
        self._parent_meta[websocket] = meta
        self._parent_sockets.setdefault(pid, set()).add(websocket)
        if meta.role == "admin":
            self._admin_sockets.add(websocket)
        if meta.role == "child-view" and cid is not None:
            self._child_view_sockets.setdefault(cid, set()).add(websocket)
        if meta.session_id_hash:
            self._session_sockets.setdefault(meta.session_id_hash, set()).add(websocket)

    def _remove_parent_socket(self, websocket: WebSocket, fallback_parent_id: int | None = None) -> None:
        meta = self._parent_meta.pop(websocket, None)
        pid = meta.parent_id if meta is not None else (int(fallback_parent_id) if fallback_parent_id is not None else None)
        if pid is not None:
            sockets = self._parent_sockets.get(pid)
            if sockets is not None:
                sockets.discard(websocket)
                if not sockets:
                    self._parent_sockets.pop(pid, None)
        else:
            for k in list(self._parent_sockets.keys()):
                self._parent_sockets[k].discard(websocket)
                if not self._parent_sockets[k]:
                    self._parent_sockets.pop(k, None)

        self._admin_sockets.discard(websocket)

        if meta is not None and meta.linked_child_id is not None:
            csocks = self._child_view_sockets.get(meta.linked_child_id)
            if csocks is not None:
                csocks.discard(websocket)
                if not csocks:
                    self._child_view_sockets.pop(meta.linked_child_id, None)
        else:
            for k in list(self._child_view_sockets.keys()):
                self._child_view_sockets[k].discard(websocket)
                if not self._child_view_sockets[k]:
                    self._child_view_sockets.pop(k, None)

        if meta is not None and meta.session_id_hash:
            ssocks = self._session_sockets.get(meta.session_id_hash)
            if ssocks is not None:
                ssocks.discard(websocket)
                if not ssocks:
                    self._session_sockets.pop(meta.session_id_hash, None)
        else:
            for k in list(self._session_sockets.keys()):
                self._session_sockets[k].discard(websocket)
                if not self._session_sockets[k]:
                    self._session_sockets.pop(k, None)

    def unregister_parent(self, parent_id: int, websocket: WebSocket) -> None:
        self._remove_parent_socket(websocket, fallback_parent_id=parent_id)

    async def close_session_sockets(self, session_id_hash: str, code: int = 4001) -> int:
        """Đóng ngay toàn bộ WebSocket /api/v1/ws/parent thuộc session_id_hash vừa đăng xuất."""
        if not session_id_hash:
            return 0
        targets = list(self._session_sockets.get(session_id_hash, set()))
        closed = 0
        for ws in targets:
            self._remove_parent_socket(ws)
            try:
                await ws.close(code=code)
            except Exception:
                pass
            closed += 1
        return closed

    async def close_other_parent_sessions(
        self,
        parent_id: int,
        keep_session_id_hash: str,
        code: int = 4001,
    ) -> int:
        """Đóng ngay toàn bộ WebSocket thuộc các phiên khác của cùng parent_id (giữ nguyên phiên hiện tại)."""
        pid = int(parent_id)
        targets: list[WebSocket] = []
        for ws in list(self._parent_sockets.get(pid, set())):
            meta = self._parent_meta.get(ws)
            if meta is None or meta.session_id_hash != keep_session_id_hash:
                targets.append(ws)
        closed = 0
        for ws in targets:
            self._remove_parent_socket(ws, fallback_parent_id=pid)
            try:
                await ws.close(code=code)
            except Exception:
                pass
            closed += 1
        return closed

    def parent_connection_count(self, parent_id: int | None = None) -> int:
        if parent_id is None:
            return sum(len(s) for s in self._parent_sockets.values())
        return len(self._parent_sockets.get(int(parent_id), set()))

    async def broadcast_parent_event(
        self,
        parent_id: int | None,
        event_msg: dict[str, Any],
        child_id: int | None = None,
    ) -> int:
        """Đẩy sự kiện JSON tức thời tới phiên Parent, Admin và tài khoản child-view gắn với child_id."""
        targets: set[WebSocket] = set(self._admin_sockets)
        if parent_id is not None:
            targets |= self._parent_sockets.get(int(parent_id), set())
        effective_child_id = child_id if child_id is not None else event_msg.get("child_id")
        if effective_child_id is not None:
            try:
                targets |= self._child_view_sockets.get(int(effective_child_id), set())
            except (TypeError, ValueError):
                pass
        if not targets:
            return 0

        delivered = 0
        dead: list[WebSocket] = []
        for ws in list(targets):
            try:
                await ws.send_json(event_msg)
                delivered += 1
            except Exception:
                dead.append(ws)

        for ws in dead:
            self._remove_parent_socket(ws)
        return delivered


ws_manager = ConnectionManager()


def resolve_parent_id_for_child(child_id: int) -> int | None:
    """Tra cứu parent_id sở hữu hồ sơ trẻ child_id."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT parent_id FROM children WHERE child_id = ?",
            (int(child_id),),
        ).fetchone()
    return int(row["parent_id"]) if row is not None else None


def resolve_owner_for_device(device_id: str) -> tuple[int | None, int | None, str]:
    """Tra cứu (parent_id, child_id, effective_device_name) của một thiết bị."""
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT d.child_id, d.device_name, d.display_name, c.parent_id
            FROM devices d
            LEFT JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            """,
            (device_id,),
        ).fetchone()
    if row is None:
        return None, None, device_id
    pid = int(row["parent_id"]) if row["parent_id"] is not None else None
    cid = int(row["child_id"]) if row["child_id"] is not None else None
    eff_name = (str(row["display_name"] or "").strip()) or str(row["device_name"] or device_id)
    return pid, cid, eff_name


async def dispatch_command(device_id: str, cmd_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """
    Cơ chế Dual Delivery:
    1. Lưu lệnh vào SQLite ở trạng thái PENDING.
    2. Đẩy ngay qua WebSocket nếu thiết bị đang online.
    Nếu thiết bị offline hoặc chưa ACK, lệnh sẽ tự động trả về trong Heartbeat kế tiếp.
    """
    now = int(time.time())
    payload_str = json.dumps(payload, ensure_ascii=False)
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO commands (device_id, type, payload_json, status, issued_at)
            VALUES (?, ?, ?, 'PENDING', ?)
            """,
            (device_id, cmd_type, payload_str, now),
        )
        command_id = cursor.lastrowid

    ws_payload = {
        "msg_type": "COMMAND",
        "command_id": command_id,
        "type": cmd_type,
        "payload": payload,
        "issued_at": now,
    }
    delivered_ws = await ws_manager.send_command_ws(device_id, ws_payload)
    return {"command_id": command_id, "delivered_ws": delivered_ws, "issued_at": now}


def mark_command_ack(device_id: str, command_id: int, status: str, executed_at: int, detail: str) -> bool:
    """Cập nhật trạng thái lệnh (EXECUTED / FAILED) sau khi nhận ACK từ đúng device_id."""
    with get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE commands
            SET status = ?, executed_at = ?, detail = ?
            WHERE command_id = ? AND device_id = ?
            """,
            (status, executed_at, detail, command_id, device_id),
        )
        return cursor.rowcount > 0
