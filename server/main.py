"""
OGK-Server (v1.0)
Chạy HTTPS/WSS trên cổng 8443.
"""

import asyncio
from contextlib import asynccontextmanager
import hashlib
import hmac
import json
import logging
import time
import uuid
from pathlib import Path
from typing import Any, Literal

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from auth import (
    create_access_token,
    create_policy_secret,
    create_refresh_token,
    get_current_device,
    hash_token,
    verify_device_id,
    verify_ws_token,
)
from database import get_connection, init_db
from ws_manager import dispatch_command, mark_command_ack, ws_manager

logger = logging.getLogger("ogk_server")
logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s: %(message)s")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="OGK-Server (OpenGuard Kids)", version="1.0.0", lifespan=lifespan)


# --- Custom Exception Handlers ---
@app.exception_handler(HTTPException)
async def http_exception_handler(_: Request, exc: HTTPException) -> JSONResponse:
    detail = exc.detail if isinstance(exc.detail, dict) else {"error_code": "HTTP_ERROR", "message": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content=detail)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content={"error_code": "VALIDATION_ERROR", "message": str(exc.errors())},
    )


# --- Pydantic Schemas ---
class EnrollRequest(BaseModel):
    enroll_code: str
    device_fingerprint: str
    device_name: str
    os_version: str
    agent_version: str


class RefreshRequest(BaseModel):
    device_id: str
    refresh_token: str


class HeartbeatRequest(BaseModel):
    device_id: str
    local_time: int
    policy_version: int
    status: Literal["ACTIVE", "IDLE", "LOCKED", "FAIL_OPEN"]
    quota_used_sec: int
    group_used_sec: dict[str, int]
    tray_ui_alive: bool
    clock_skew_detected_sec: int = 0
    fail_open_active: bool = False


class EventItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ts: int
    device_id: str
    child_id: int
    type: Literal[
        "app_start",
        "app_stop",
        "domain_query",
        "blocked_app",
        "blocked_domain",
        "quota_warning",
        "locked",
        "unlock_request",
        "override_granted",
    ]
    subject: str
    duration_sec: int
    policy_id: int


class EventsBatchRequest(BaseModel):
    idempotency_key: str
    events: list[EventItem] = Field(..., max_length=200)


class CommandAckRequest(BaseModel):
    status: Literal["EXECUTED", "FAILED"]
    executed_at: int
    detail: str = ""


# --- Helper ký HMAC-SHA256 cho Policy ---
def sign_policy(policy_obj: dict[str, Any], policy_secret: str) -> str:
    canonical = json.dumps(
        policy_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(bytes.fromhex(policy_secret), canonical, hashlib.sha256).hexdigest()


# --- 6 REST Endpoints ---
@app.post("/api/v1/enroll")
async def enroll(body: EnrollRequest) -> dict[str, Any]:
    now = int(time.time())
    with get_connection() as conn:
        code_row = conn.execute(
            "SELECT * FROM enroll_codes WHERE code = ?",
            (body.enroll_code,),
        ).fetchone()

        if code_row is None or code_row["used"] != 0 or code_row["expires_at"] < now:
            raise HTTPException(
                status_code=403,
                detail={"error_code": "INVALID_ENROLL_CODE", "message": "Enroll code is invalid or expired"},
            )

        child_id = int(code_row["child_id"])
        policy_secret = create_policy_secret()
        temp_id = f"pending-{uuid.uuid4()}"

        cursor = conn.execute(
            """
            INSERT INTO devices (
                device_id, child_id, device_fingerprint, device_name,
                os_version, agent_version, policy_secret, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
            """,
            (
                temp_id,
                child_id,
                body.device_fingerprint,
                body.device_name,
                body.os_version,
                body.agent_version,
                policy_secret,
                now,
            ),
        )
        seq_id = cursor.lastrowid
        device_id = f"{seq_id}-{uuid.uuid4()}"
        conn.execute("UPDATE devices SET device_id = ? WHERE seq_id = ?", (device_id, seq_id))
        conn.execute("UPDATE enroll_codes SET used = 1 WHERE code = ?", (body.enroll_code,))

        access_token, access_expires_at = create_access_token(device_id, child_id)
        refresh_token, refresh_expires_at = create_refresh_token()
        conn.execute(
            """
            INSERT INTO refresh_tokens (token_hash, device_id, expires_at, revoked)
            VALUES (?, ?, ?, 0)
            """,
            (hash_token(refresh_token), device_id, refresh_expires_at),
        )

    return {
        "device_id": device_id,
        "child_id": child_id,
        "access_token": access_token,
        "access_expires_at": access_expires_at,
        "refresh_token": refresh_token,
        "refresh_expires_at": refresh_expires_at,
        "policy_secret": policy_secret,
        "server_time": now,
    }


@app.post("/api/v1/auth/refresh")
async def refresh(body: RefreshRequest) -> dict[str, Any]:
    now = int(time.time())
    token_hash = hash_token(body.refresh_token)
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT rt.*, d.child_id, d.status AS device_status
            FROM refresh_tokens rt
            JOIN devices d ON rt.device_id = d.device_id
            WHERE rt.token_hash = ? AND rt.device_id = ?
            """,
            (token_hash, body.device_id),
        ).fetchone()

    if row is None or row["revoked"] != 0 or row["expires_at"] < now:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "REFRESH_TOKEN_INVALID", "message": "Refresh token is invalid or expired"},
        )
    if row["device_status"] == "REVOKED":
        raise HTTPException(
            status_code=403,
            detail={"error_code": "DEVICE_REVOKED", "message": "Device has been revoked"},
        )

    access_token, access_expires_at = create_access_token(body.device_id, int(row["child_id"]))
    return {
        "access_token": access_token,
        "access_expires_at": access_expires_at,
        "server_time": now,
    }


@app.post("/api/v1/heartbeat")
async def heartbeat(
    body: HeartbeatRequest,
    current_device: dict[str, Any] = Depends(get_current_device),
) -> dict[str, Any]:
    verify_device_id(body.device_id, current_device)
    now = int(time.time())

    if abs(body.clock_skew_detected_sec) > 120 or abs(body.local_time - now) > 120:
        logger.warning(
            "AUDIT clock_skew device_id=%s reported=%s actual_diff=%s",
            body.device_id,
            body.clock_skew_detected_sec,
            body.local_time - now,
        )

    with get_connection() as conn:
        conn.execute(
            """
            UPDATE devices
            SET last_heartbeat_at = ?, last_agent_status = ?, quota_used_sec = ?,
                tray_ui_alive = ?, fail_open_active = ?
            WHERE device_id = ?
            """,
            (
                now,
                body.status,
                body.quota_used_sec,
                1 if body.tray_ui_alive else 0,
                1 if body.fail_open_active else 0,
                body.device_id,
            ),
        )
        policy_row = conn.execute(
            """
            SELECT policy_version FROM policies
            WHERE child_id = ?
            ORDER BY policy_version DESC LIMIT 1
            """,
            (current_device["child_id"],),
        ).fetchone()
        latest_policy_version = int(policy_row["policy_version"]) if policy_row else 1

        cmd_rows = conn.execute(
            """
            SELECT command_id, type, payload_json, issued_at
            FROM commands
            WHERE device_id = ? AND status = 'PENDING'
            ORDER BY command_id ASC
            """,
            (body.device_id,),
        ).fetchall()

    pending_commands = [
        {
            "command_id": int(r["command_id"]),
            "type": r["type"],
            "payload": json.loads(r["payload_json"]),
            "issued_at": int(r["issued_at"]),
        }
        for r in cmd_rows
    ]
    return {
        "server_time": now,
        "latest_policy_version": latest_policy_version,
        "pending_commands": pending_commands,
    }


@app.get("/api/v1/policy")
async def get_policy(current_device: dict[str, Any] = Depends(get_current_device)) -> dict[str, Any]:
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT policy_id, child_id, policy_version, policy_json, updated_at
            FROM policies
            WHERE child_id = ?
            ORDER BY policy_version DESC LIMIT 1
            """,
            (current_device["child_id"],),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "POLICY_NOT_FOUND", "message": "No policy configured for child"},
        )

    policy_body = json.loads(row["policy_json"])
    policy_obj = {
        "policy_id": int(row["policy_id"]),
        "child_id": int(row["child_id"]),
        "policy_version": int(row["policy_version"]),
        "updated_at": int(row["updated_at"]),
        **policy_body,
    }
    return {
        "policy": policy_obj,
        "signature": sign_policy(policy_obj, current_device["policy_secret"]),
    }


@app.post("/api/v1/events/batch")
async def events_batch(
    body: EventsBatchRequest,
    current_device: dict[str, Any] = Depends(get_current_device),
) -> dict[str, Any]:
    for item in body.events:
        verify_device_id(item.device_id, current_device)

    now = int(time.time())
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT 1 FROM event_batches WHERE idempotency_key = ?",
            (body.idempotency_key,),
        ).fetchone()
        if existing is not None:
            return {"accepted": 0, "duplicate": True}

        conn.execute(
            """
            INSERT INTO event_batches (idempotency_key, device_id, accepted_count, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (body.idempotency_key, current_device["device_id"], len(body.events), now),
        )
        conn.executemany(
            """
            INSERT INTO events (batch_key, ts, device_id, child_id, type, subject, duration_sec, policy_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    body.idempotency_key,
                    e.ts,
                    e.device_id,
                    e.child_id,
                    e.type,
                    e.subject,
                    e.duration_sec,
                    e.policy_id,
                )
                for e in body.events
            ],
        )

    return {"accepted": len(body.events), "duplicate": False}


@app.post("/api/v1/commands/{command_id}/ack")
async def command_ack(
    command_id: int,
    body: CommandAckRequest,
    current_device: dict[str, Any] = Depends(get_current_device),
) -> dict[str, Any]:
    updated = mark_command_ack(
        device_id=current_device["device_id"],
        command_id=command_id,
        status=body.status,
        executed_at=body.executed_at,
        detail=body.detail,
    )
    if not updated:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "COMMAND_NOT_FOUND", "message": "Command not found for this device"},
        )
    return {"ok": True}


# --- Admin Endpoint: Dispatch lệnh khẩn (Dual Delivery đường 1 — nội bộ nhóm) ---
class AdminDispatchRequest(BaseModel):
    device_id: str
    type: Literal["LOCK", "UNLOCK", "ADD_TIME", "SYNC_POLICY", "WIPE_LOCAL_DATA"]
    payload: dict[str, Any] = {}


@app.post("/admin/dispatch")
async def admin_dispatch(body: AdminDispatchRequest) -> dict[str, Any]:
    """
    Endpoint nội bộ: bắn lệnh vào đúng tiến trình Server đang chạy
    để test Dual Delivery đường 1 (WebSocket < 5 giây).
    KHÔNG yêu cầu JWT — chỉ dùng trong LAN nội bộ nhóm.
    """
    result = await dispatch_command(body.device_id, body.type, body.payload)
    return result


# --- 1 WebSocket Endpoint (mục 3) ---
@app.websocket("/api/v1/ws/agent")
async def ws_agent(websocket: WebSocket) -> None:
    auth_header = websocket.headers.get("authorization", "")
    device, close_code = verify_ws_token(auth_header)
    if device is None:
        await websocket.close(code=close_code or 4001)
        return

    device_id = device["device_id"]
    await websocket.accept()
    ws_manager.register(device_id, websocket)
    try:
        while True:
            try:
                raw_text = await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
                msg = json.loads(raw_text)
                if msg.get("msg_type") == "ACK" and "command_id" in msg:
                    ack_status = msg.get("status", "EXECUTED")
                    if ack_status in ("EXECUTED", "FAILED"):
                        mark_command_ack(
                            device_id=device_id,
                            command_id=int(msg["command_id"]),
                            status=ack_status,
                            executed_at=int(msg.get("executed_at", time.time())),
                            detail=str(msg.get("detail", "")),
                        )
            except asyncio.TimeoutError:
                # Gửi PING theo đúng mục 3 hợp đồng (30 giây/lần)
                await websocket.send_json({"msg_type": "PING", "ts": int(time.time())})
                # Chờ PONG trong 10 giây — nếu timeout KHÔNG đóng kết nối,
                # chỉ log warning và tiếp tục vòng lặp (hợp đồng không yêu cầu Server đóng kết nối)
                try:
                    pong_text = await asyncio.wait_for(websocket.receive_text(), timeout=10.0)
                    pong_msg = json.loads(pong_text)
                    if pong_msg.get("msg_type") == "ACK" and "command_id" in pong_msg:
                        ack_status = pong_msg.get("status", "EXECUTED")
                        if ack_status in ("EXECUTED", "FAILED"):
                            mark_command_ack(
                                device_id=device_id,
                                command_id=int(pong_msg["command_id"]),
                                status=ack_status,
                                executed_at=int(pong_msg.get("executed_at", time.time())),
                                detail=str(pong_msg.get("detail", "")),
                            )
                except asyncio.TimeoutError:
                    # Không nhận PONG trong 10s → Agent không hồi đáp → đóng kết nối
                    # Agent sẽ tự reconnect theo Exponential Backoff (mục 3 contract)
                    logger.warning("WS PING/PONG timeout device=%s — đóng kết nối", device_id)
                    await websocket.close(code=1001)
                    break
                except json.JSONDecodeError:
                    pass  # Bỏ qua gói PONG sai định dạng
    except (WebSocketDisconnect, asyncio.TimeoutError, json.JSONDecodeError):
        pass
    finally:
        ws_manager.unregister(device_id, websocket)


if __name__ == "__main__":
    certs_dir = Path(__file__).parent / "certs"
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8443,
        ssl_keyfile=str(certs_dir / "server.key"),
        ssl_certfile=str(certs_dir / "server.crt"),
        reload=False,
    )
