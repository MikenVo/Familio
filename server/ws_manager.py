"""
Quản lý kết nối WebSocket (Agent & Parent) & cơ chế Dual Delivery cho OGK-Server.
Tuân thủ mục 3 của docs/api_contract_v1.md và kênh push real-time /api/v1/ws/parent.
"""

import json
import time
from typing import Any

from fastapi import WebSocket

from database import get_connection


class ConnectionManager:
    """Lưu giữ các kết nối WebSocket đang online theo device_id (Agent) và parent_id (Parentio)."""

    def __init__(self) -> None:
        self._active: dict[str, WebSocket] = {}
        self._parent_sockets: dict[int, set[WebSocket]] = {}
        self._admin_sockets: set[WebSocket] = set()

    # --- Agent WebSocket connections ---

    def register(self, device_id: str, websocket: WebSocket) -> None:
        self._active[device_id] = websocket

    def unregister(self, device_id: str, websocket: WebSocket) -> None:
        if self._active.get(device_id) is websocket:
            self._active.pop(device_id, None)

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
            self._active.pop(device_id, None)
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
            self._active.pop(device_id, None)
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

    # --- Parent WebSocket connections (/api/v1/ws/parent) ---

    def register_parent(self, parent_id: int, role: str, websocket: WebSocket) -> None:
        pid = int(parent_id)
        self._parent_sockets.setdefault(pid, set()).add(websocket)
        if role == "admin":
            self._admin_sockets.add(websocket)

    def unregister_parent(self, parent_id: int, websocket: WebSocket) -> None:
        pid = int(parent_id)
        sockets = self._parent_sockets.get(pid)
        if sockets is not None:
            sockets.discard(websocket)
            if not sockets:
                self._parent_sockets.pop(pid, None)
        self._admin_sockets.discard(websocket)

    def parent_connection_count(self, parent_id: int | None = None) -> int:
        if parent_id is None:
            return sum(len(s) for s in self._parent_sockets.values())
        return len(self._parent_sockets.get(int(parent_id), set()))

    async def broadcast_parent_event(
        self,
        parent_id: int | None,
        event_msg: dict[str, Any],
    ) -> int:
        """Đẩy sự kiện JSON tức thời tới mọi phiên Parentio đang mở của phụ huynh (và admin)."""
        targets: set[WebSocket] = set(self._admin_sockets)
        if parent_id is not None:
            targets |= self._parent_sockets.get(int(parent_id), set())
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
            self._admin_sockets.discard(ws)
            for pid in list(self._parent_sockets.keys()):
                self._parent_sockets[pid].discard(ws)
                if not self._parent_sockets[pid]:
                    self._parent_sockets.pop(pid, None)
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
