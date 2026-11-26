"""
OGK-Server (Mock v1.0) - Tuân thủ docs/api_contract_v1.md
Chạy HTTPS/WSS trên cổng 8443.
"""

import asyncio
import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(title="OGK-Server (OpenGuard Kids)", version="1.0.0")

MOCK_DEVICE_ID = "12-550e8400-e29b-41d4-a716-446655440000"
MOCK_POLICY_SECRET = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


# --- Custom Exception Handlers (đúng format {error_code, message}) ---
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
    status: str
    quota_used_sec: int
    group_used_sec: dict[str, int]
    tray_ui_alive: bool
    clock_skew_detected_sec: int = 0
    fail_open_active: bool = False


class EventItem(BaseModel):
    ts: int
    device_id: str
    child_id: int
    type: str
    subject: str
    duration_sec: int
    policy_id: int


class EventsBatchRequest(BaseModel):
    idempotency_key: str
    events: list[EventItem] = Field(..., max_length=200)


class CommandAckRequest(BaseModel):
    status: str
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
async def enroll(_: EnrollRequest) -> dict[str, Any]:
    now = int(time.time())
    return {
        "device_id": MOCK_DEVICE_ID,
        "child_id": 3,
        "access_token": "mock_jwt_15m",
        "access_expires_at": now + 900,
        "refresh_token": "mock_opaque_token_7d",
        "refresh_expires_at": now + 604800,
        "policy_secret": MOCK_POLICY_SECRET,
        "server_time": now,
    }


@app.post("/api/v1/auth/refresh")
async def refresh(_: RefreshRequest) -> dict[str, Any]:
    now = int(time.time())
    return {
        "access_token": "mock_new_jwt_15m",
        "access_expires_at": now + 900,
        "server_time": now,
    }


@app.post("/api/v1/heartbeat")
async def heartbeat(_: HeartbeatRequest) -> dict[str, Any]:
    now = int(time.time())
    return {
        "server_time": now,
        "latest_policy_version": 5,
        "pending_commands": [],
    }


@app.get("/api/v1/policy")
async def get_policy() -> dict[str, Any]:
    now = int(time.time())
    weekday_row = [0] * 14 + [1] * 28 + [0] * 6
    weekend_row = [0] * 14 + [1] * 30 + [0] * 4
    policy_obj = {
        "policy_id": 105,
        "child_id": 3,
        "policy_version": 5,
        "updated_at": now - 100,
        "offline_fail_open_days": 4,
        "clock_skew_threshold_sec": 120,
        "daily_quota_min": {"weekday": 90, "weekend": 150},
        "weekly_schedule": [weekday_row] * 5 + [weekend_row] * 2,
        "app_control": {
            "mode": "BLOCKLIST",
            "blocked_apps": [
                {
                    "name": "game_x.exe",
                    "sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
                    "reason": "Trò chơi bị hạn chế",
                }
            ],
            "allowed_apps": [],
            "group_budgets": [
                {
                    "group_id": "study",
                    "daily_limit_min": None,
                    "apps": [
                        {
                            "name": "winword.exe",
                            "sha256": "d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3",
                        }
                    ],
                },
                {
                    "group_id": "games",
                    "daily_limit_min": 45,
                    "apps": [
                        {
                            "name": "robloxplayerbeta.exe",
                            "sha256": "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
                        }
                    ],
                },
            ],
        },
        "dns_control": {
            "enforce_safesearch": True,
            "blocked_categories": ["social_media", "inappropriate"],
            "blocked_domains": ["example-social.com", "example-blocked.test"],
            "allowed_domains": ["khanacademy.org"],
            "category_domains": {
                "education": ["khanacademy.org"],
                "entertainment": ["youtubekids.com"],
                "social_media": ["tiktok.com"],
                "games": ["roblox.com"],
                "inappropriate": ["test-inappropriate.example"],
                "uncategorized": [],
            },
        },
    }
    return {
        "policy": policy_obj,
        "signature": sign_policy(policy_obj, MOCK_POLICY_SECRET),
    }


@app.post("/api/v1/events/batch")
async def events_batch(body: EventsBatchRequest) -> dict[str, Any]:
    return {"accepted": len(body.events), "duplicate": False}


@app.post("/api/v1/commands/{command_id}/ack")
async def command_ack(command_id: int, _: CommandAckRequest) -> dict[str, Any]:
    _ = command_id
    return {"ok": True}


# --- 1 WebSocket Endpoint ---
@app.websocket("/api/v1/ws/agent")
async def ws_agent(websocket: WebSocket) -> None:
    auth_header = websocket.headers.get("authorization", "")
    if not auth_header.startswith("Bearer "):
        await websocket.close(code=4001)
        return

    await websocket.accept()
    try:
        while True:
            # Nhận ACK hoặc PONG từ Agent (timeout 30s để gửi PING định kỳ)
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
                _ = data
            except asyncio.TimeoutError:
                await websocket.send_json({"msg_type": "PING", "ts": int(time.time())})
    except WebSocketDisconnect:
        pass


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
