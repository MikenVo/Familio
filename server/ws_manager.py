"""
Quản lý kết nối WebSocket & cơ chế Dual Delivery cho OGK-Server.
Tuân thủ mục 3 của docs/api_contract_v1.md.
"""

import json
import time
from typing import Any

from fastapi import WebSocket

from database import get_connection


class ConnectionManager:
    """Lưu giữ các kết nối WebSocket đang online theo device_id."""

    def __init__(self) -> None:
        self._active: dict[str, WebSocket] = {}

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


ws_manager = ConnectionManager()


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
