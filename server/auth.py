"""
Module xác thực JWT, Refresh Token & chống IDOR cho OGK-Server.
Tuân thủ mục 1.2, 1.3 và 4 của docs/api_contract_v1.md.
"""

import hashlib
import os
import secrets
import time
import uuid
from pathlib import Path
from typing import Any

import jwt
from fastapi import Header, HTTPException

from database import get_connection

ACCESS_TOKEN_TTL_SEC = 900       # 15 phút
REFRESH_TOKEN_TTL_SEC = 604800   # 7 ngày
JWT_ALGORITHM = "HS256"
JWT_SECRET_FILE = Path(__file__).parent / "certs" / "jwt_secret.key"


def _load_or_create_jwt_secret() -> str:
    """Đọc JWT secret từ env hoặc file certs/jwt_secret.key (bị .gitignore chặn)."""
    env_secret = os.getenv("OGK_JWT_SECRET")
    if env_secret:
        return env_secret
    if JWT_SECRET_FILE.exists():
        return JWT_SECRET_FILE.read_text(encoding="utf-8").strip()
    JWT_SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    new_secret = secrets.token_hex(32)
    JWT_SECRET_FILE.write_text(new_secret, encoding="utf-8")
    return new_secret


JWT_SECRET = _load_or_create_jwt_secret()


def hash_token(raw_token: str) -> str:
    """Băm SHA-256 refresh_token trước khi lưu hoặc tra cứu DB."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_access_token(device_id: str, child_id: int) -> tuple[str, int]:
    """Tạo JWT access_token hạn 15 phút với đủ claims sub, child_id, exp, jti."""
    now = int(time.time())
    expires_at = now + ACCESS_TOKEN_TTL_SEC
    payload = {
        "sub": device_id,
        "child_id": child_id,
        "exp": expires_at,
        "jti": str(uuid.uuid4()),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token, expires_at


def create_refresh_token() -> tuple[str, int]:
    """Tạo refresh_token ngẫu nhiên 256-bit (hex 64 ký tự) hạn 7 ngày."""
    now = int(time.time())
    return secrets.token_hex(32), now + REFRESH_TOKEN_TTL_SEC


def create_policy_secret() -> str:
    """Tạo policy_secret ngẫu nhiên 32 byte (hex 64 ký tự) riêng cho từng thiết bị."""
    return secrets.token_hex(32)


def _decode_jwt(token: str) -> dict[str, Any]:
    """Giải mã và kiểm tra chữ ký/hạn JWT."""
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "TOKEN_EXPIRED", "message": "Access token has expired"},
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "TOKEN_INVALID", "message": "Invalid access token"},
        ) from exc


def get_current_device(authorization: str = Header(default="")) -> dict[str, Any]:
    """Dependency xác thực JWT Bearer và kiểm tra trạng thái REVOKED của thiết bị."""
    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail={"error_code": "TOKEN_MISSING", "message": "Missing Bearer access token"},
        )
    token = authorization.removeprefix("Bearer ").strip()
    claims = _decode_jwt(token)
    device_id = claims.get("sub")
    if not isinstance(device_id, str) or not device_id:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "TOKEN_INVALID", "message": "Token missing sub claim"},
        )

    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM devices WHERE device_id = ?",
            (device_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "DEVICE_NOT_FOUND", "message": "Device does not exist"},
        )
    if row["status"] == "REVOKED":
        raise HTTPException(
            status_code=403,
            detail={"error_code": "DEVICE_REVOKED", "message": "Device has been revoked"},
        )
    return dict(row)


def verify_device_id(request_device_id: str, current_device: dict[str, Any]) -> None:
    """Chống IDOR: đối chiếu chính xác toàn bộ chuỗi device_id khớp với JWT sub."""
    if request_device_id != current_device["device_id"]:
        raise HTTPException(
            status_code=403,
            detail={"error_code": "DEVICE_MISMATCH", "message": "device_id does not match JWT sub"},
        )


def verify_ws_token(authorization: str) -> tuple[dict[str, Any] | None, int | None]:
    """Xác thực JWT cho WebSocket handshake. Trả về (device_dict, None) hoặc (None, ws_close_code)."""
    if not authorization.startswith("Bearer "):
        return None, 4001
    token = authorization.removeprefix("Bearer ").strip()
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None, 4001

    device_id = claims.get("sub")
    if not isinstance(device_id, str) or not device_id:
        return None, 4001

    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM devices WHERE device_id = ?",
            (device_id,),
        ).fetchone()

    if row is None:
        return None, 4001
    if row["status"] == "REVOKED":
        return None, 4003
    return dict(row), None
