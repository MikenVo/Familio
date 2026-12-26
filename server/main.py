"""
OGK-Server (v1.0)
Chạy HTTPS/WSS trên cổng 8443.
"""

import asyncio
from contextlib import asynccontextmanager
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import mimetypes
import os
import re
import secrets
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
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
from database import build_default_policy, get_connection, init_db
from auth_web import (
    check_login_lockout,
    clear_login_failures,
    create_web_session,
    get_current_parent,
    hash_password_scrypt,
    lookup_web_session,
    record_login_failure,
    require_parent_or_admin,
    revoke_other_sessions,
    revoke_web_session,
    verify_child_ownership,
    verify_password_scrypt,
)
try:
    from crypto_utils import decrypt_secret, encrypt_secret
except ImportError:
    from server.crypto_utils import decrypt_secret, encrypt_secret
from rate_limit import RateLimitMiddleware
from ws_manager import (
    dispatch_command,
    mark_command_ack,
    resolve_owner_for_device,
    resolve_parent_id_for_child,
    ws_manager,
)

logger = logging.getLogger("ogk_server")
logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s: %(message)s")


CLEANUP_INTERVAL_SEC = int(os.getenv("OGK_CLEANUP_INTERVAL_SEC", str(6 * 3600)))


def cleanup_old_events_90d() -> int:
    """Xóa tự động các sự kiện và batch quá 90 ngày theo mục F3."""
    cutoff = int(time.time()) - (90 * 86400)
    with get_connection() as conn:
        conn.execute(
            "DELETE FROM unlock_request_decisions WHERE event_id IN (SELECT id FROM events WHERE ts < ?)",
            (cutoff,),
        )
        cur = conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM event_batches WHERE created_at < ?", (cutoff,))
        return cur.rowcount


async def _periodic_cleanup_90d_loop() -> None:
    """Tác vụ nền định kỳ dọn dẹp dữ liệu quá 90 ngày theo mục F3."""
    interval = max(60, CLEANUP_INTERVAL_SEC)
    while True:
        await asyncio.sleep(interval)
        try:
            deleted = await asyncio.to_thread(cleanup_old_events_90d)
            if deleted > 0:
                logger.info("F3 retention cleanup: removed %d events older than 90 days", deleted)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("F3 periodic cleanup failed: %s", exc)


async def push_parent_event(
    *,
    event: str,
    title: str,
    message: str,
    category: str = "activity",
    child_id: int | None = None,
    device_id: str | None = None,
    parent_id: int | None = None,
    data: dict[str, Any] | None = None,
    ts: int | None = None,
) -> int:
    """Đẩy sự kiện real-time tới các phiên Parentio đang mở WebSocket /api/v1/ws/parent."""
    target_parent_id = parent_id
    target_child_id = child_id
    if target_parent_id is None and device_id:
        pid, cid, _ = resolve_owner_for_device(device_id)
        target_parent_id = pid
        if target_child_id is None:
            target_child_id = cid
    if target_parent_id is None and target_child_id is not None:
        target_parent_id = resolve_parent_id_for_child(target_child_id)

    payload = {
        "msg_type": "EVENT",
        "event": event,
        "category": category,
        "child_id": target_child_id,
        "device_id": device_id,
        "title": title,
        "message": message,
        "data": data or {},
        "ts": int(ts if ts is not None else time.time()),
    }
    return await ws_manager.broadcast_parent_event(
        target_parent_id,
        payload,
        child_id=target_child_id,
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    cleanup_old_events_90d()
    cleanup_task = asyncio.create_task(_periodic_cleanup_90d_loop())
    try:
        yield
    finally:
        cleanup_task.cancel()
        try:
            await cleanup_task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="OGK-Server (OpenGuard Kids)", version="1.0.0", lifespan=lifespan)
_default_cors = "http://localhost:5173,https://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,https://localhost:8443,https://127.0.0.1:8443"
_cors_origins = [o.strip() for o in os.getenv("OGK_CORS_ORIGINS", _default_cors).split(",") if o.strip()]
_COOKIE_SECURE = os.getenv("OGK_COOKIE_SECURE", "true").strip().lower() not in ("0", "false", "no")


def _normalize_origin(origin: str) -> str:
    raw = str(origin or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
    except ValueError:
        return ""
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return ""
    host = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        return ""
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}" if port is not None else f"{scheme}://{host}"


def _get_allowed_origins() -> set[str]:
    raw_origins = os.getenv("OGK_CORS_ORIGINS", _default_cors)
    allowed: set[str] = set()
    for item in raw_origins.split(","):
        norm = _normalize_origin(item)
        if norm:
            allowed.add(norm)
    return allowed


def _is_ws_origin_allowed(websocket: WebSocket) -> bool:
    """Kiểm tra header Origin cho /api/v1/ws/parent (chống CSWSH; cho phép non-browser không gửi Origin)."""
    origin = (websocket.headers.get("origin") or "").strip()
    if not origin:
        return True
    norm_origin = _normalize_origin(origin)
    if not norm_origin:
        return False
    parsed = urlparse(norm_origin)
    origin_host = (parsed.hostname or "").lower()
    if origin_host in ("localhost", "127.0.0.1", "::1"):
        return True
    req_host = (websocket.headers.get("host") or "").strip().lower()
    if req_host:
        if parsed.netloc.lower() == req_host:
            return True
        req_norm = _normalize_origin(f"{parsed.scheme}://{req_host}")
        if req_norm and req_norm == norm_origin:
            return True
    return norm_origin in _get_allowed_origins()
# Thêm RateLimitMiddleware trước CORSMiddleware để CORSMiddleware bọc ngoài cùng
# và vẫn gắn đầy đủ header CORS + Retry-After ngay cả khi bị trả về HTTP 429.
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token", "Authorization"],
    expose_headers=["Retry-After", "Content-Disposition"],
)


# --- Custom Exception Handlers ---
@app.exception_handler(HTTPException)
async def http_exception_handler(_: Request, exc: HTTPException) -> JSONResponse:
    detail = exc.detail if isinstance(exc.detail, dict) else {"error_code": "HTTP_ERROR", "message": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content=detail, headers=exc.headers)


DASHBOARD_DIR = (Path(__file__).resolve().parent.parent / "dashboard").resolve()
_DASHBOARD_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self' wss: https:; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    ),
}
_DASHBOARD_ALLOWED_EXTS = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".ttf": "font/ttf",
    ".woff2": "font/woff2",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
}


@app.get("/health")
async def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/", include_in_schema=False)
async def root_redirect() -> RedirectResponse:
    return RedirectResponse(url="/dashboard", status_code=307)


def _serve_dashboard_file(rel_path: str, *, no_cache: bool = False) -> Response:
    candidate = (DASHBOARD_DIR / rel_path).resolve()
    try:
        candidate.relative_to(DASHBOARD_DIR)
    except ValueError:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "NOT_FOUND", "message": "Resource not found"},
        )
    if not candidate.is_file():
        raise HTTPException(
            status_code=404,
            detail={"error_code": "NOT_FOUND", "message": "Resource not found"},
        )
    ext = candidate.suffix.lower()
    if ext not in _DASHBOARD_ALLOWED_EXTS:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "NOT_FOUND", "message": "Unsupported asset type"},
        )
    media_type = _DASHBOARD_ALLOWED_EXTS[ext] or mimetypes.guess_type(str(candidate))[0] or "application/octet-stream"
    headers = dict(_DASHBOARD_SECURITY_HEADERS)
    headers["Cache-Control"] = "no-store" if no_cache else "public, max-age=300"
    return Response(content=candidate.read_bytes(), media_type=media_type, headers=headers)


@app.get("/dashboard", include_in_schema=False)
@app.get("/dashboard/", include_in_schema=False)
async def dashboard_index() -> Response:
    return _serve_dashboard_file("index.html", no_cache=True)


@app.get("/dashboard/assets/{asset_path:path}", include_in_schema=False)
async def dashboard_asset(asset_path: str) -> Response:
    clean = asset_path.lstrip("/").replace("\\", "/")
    if not clean or ".." in clean.split("/"):
        raise HTTPException(
            status_code=404,
            detail={"error_code": "NOT_FOUND", "message": "Resource not found"},
        )
    return _serve_dashboard_file(f"assets/{clean}", no_cache=clean.endswith((".js", ".css")))


@app.get("/ca.crt", include_in_schema=False)
async def download_public_root_ca() -> Response:
    """Cho phép tải duy nhất chứng chỉ công khai root_ca.crt khi bật OGK_ALLOW_CA_DOWNLOAD=1 (chế độ LAN)."""
    allowed = os.getenv("OGK_ALLOW_CA_DOWNLOAD", "0").strip().lower() in ("1", "true", "yes")
    if not allowed:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "CA_DOWNLOAD_DISABLED", "message": "CA download is disabled"},
        )
    raw_path = os.getenv("OGK_ROOT_CA_PATH", "").strip()
    if not raw_path:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "CA_NOT_CONFIGURED", "message": "Root CA path is not configured"},
        )
    ca_path = Path(raw_path).resolve()
    if ca_path.suffix.lower() != ".crt" or ca_path.name.lower().endswith(".key") or not ca_path.is_file():
        raise HTTPException(
            status_code=404,
            detail={"error_code": "CA_NOT_FOUND", "message": "Public Root CA certificate not found"},
        )
    cert_bytes = ca_path.read_bytes()
    if not cert_bytes.startswith(b"-----BEGIN CERTIFICATE-----") or b"PRIVATE KEY" in cert_bytes:
        raise HTTPException(
            status_code=500,
            detail={"error_code": "INVALID_CA_FILE", "message": "Configured file is not a public certificate"},
        )
    return Response(
        content=cert_bytes,
        media_type="application/x-x509-ca-cert",
        headers={
            "Content-Disposition": 'attachment; filename="familio-root-ca.crt"',
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    logger.debug("Request validation error: %s", exc.errors())
    field_names: list[str] = []
    for err in exc.errors():
        loc = err.get("loc") or ()
        parts = [str(p) for p in loc if p not in ("body", "query", "path")]
        if parts:
            name = parts[-1]
            if name not in field_names:
                field_names.append(name)
    if field_names:
        msg = f"Dữ liệu đầu vào chưa hợp lệ ({', '.join(field_names[:3])}). Vui lòng kiểm tra lại."
    else:
        msg = "Dữ liệu gửi lên không hợp lệ. Vui lòng kiểm tra lại và thử lại."
    return JSONResponse(
        status_code=422,
        content={"error_code": "VALIDATION_ERROR", "message": msg},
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


# --- Helper tên hiển thị thiết bị, tạm nghỉ & ký HMAC-SHA256 cho Policy ---
def _effective_device_name(device_name: str | None, display_name: str | None, fallback: str = "") -> str:
    disp = str(display_name or "").strip()
    if disp:
        return disp
    host = str(device_name or "").strip()
    return host or fallback


def _active_pause_until(raw_pause_until: int | None, now: int | None = None) -> int:
    ts_now = int(time.time()) if now is None else int(now)
    val = int(raw_pause_until or 0)
    return val if val > ts_now else 0


def _create_child_record(
    conn: Any,
    *,
    parent_id: int,
    actor_role: str,
    name: str,
    age_group: str,
    client_ip: str,
    now: int,
) -> dict[str, Any]:
    clean_name = name.strip()
    if not clean_name or len(clean_name) > 100:
        raise HTTPException(
            status_code=422,
            detail={"error_code": "INVALID_CHILD_NAME", "message": "Tên bé phải từ 1 đến 100 ký tự"},
        )
    default_policy = build_default_policy()
    cur = conn.execute(
        """
        INSERT INTO children (parent_id, name, age_group, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (int(parent_id), clean_name, age_group, now),
    )
    new_child_id = int(cur.lastrowid)
    conn.execute(
        """
        INSERT INTO policies (child_id, policy_version, policy_json, updated_at)
        VALUES (?, 1, ?, ?)
        """,
        (new_child_id, json.dumps(default_policy, ensure_ascii=False), now),
    )
    conn.execute(
        """
        INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
        VALUES (?, ?, ?, 'CREATE_CHILD', ?, NULL, ?, ?)
        """,
        (
            int(parent_id),
            actor_role,
            new_child_id,
            client_ip,
            json.dumps({"name": clean_name, "age_group": age_group}, ensure_ascii=False),
            now,
        ),
    )
    return {
        "child_id": new_child_id,
        "parent_id": int(parent_id),
        "name": clean_name,
        "age_group": age_group,
        "created_at": now,
    }


def _generate_enroll_code_str() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    part1 = "".join(secrets.choice(alphabet) for _ in range(4))
    part2 = "".join(secrets.choice(alphabet) for _ in range(4))
    return f"{part1}-{part2}"


_COMPOUND_TLDS: frozenset[str] = frozenset(
    {
        "com.vn", "edu.vn", "gov.vn", "org.vn", "net.vn", "int.vn", "ac.vn", "biz.vn", "info.vn", "name.vn", "pro.vn", "health.vn",
        "co.uk", "ac.uk", "gov.uk", "org.uk", "me.uk", "net.uk", "sch.uk", "nhs.uk", "police.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp",
        "co.kr", "or.kr", "ac.kr", "go.kr", "ne.kr",
        "com.sg", "edu.sg", "gov.sg", "org.sg", "net.sg",
        "co.in", "net.in", "org.in", "ac.in", "gov.in", "edu.in",
        "com.br", "org.br", "gov.br", "edu.br", "net.br",
        "com.cn", "org.cn", "gov.cn", "edu.cn", "net.cn",
        "com.tw", "org.tw", "gov.tw", "edu.tw", "net.tw",
        "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk",
        "com.my", "edu.my", "gov.my", "org.my",
        "co.th", "ac.th", "go.th", "or.th",
        "co.id", "ac.id", "go.id", "or.id",
        "com.ph", "edu.ph", "gov.ph", "org.ph",
        "co.za", "org.za", "gov.za", "ac.za",
        "com.mx", "org.mx", "gob.mx", "edu.mx",
        "com.tr", "org.tr", "gov.tr", "edu.tr",
        "com.ua", "org.ua", "gov.ua", "edu.ua",
        "co.il", "org.il", "gov.il", "ac.il",
    }
)
_URL_SCHEME_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s]+")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _extract_sld(raw: str) -> str:
    """Chuẩn hóa URL/domain về SLD (bỏ path/query/fragment, hỗ trợ compound TLD như .com.vn, .edu.vn, .co.uk)."""
    s = str(raw or "").strip()
    if not s:
        return ""
    candidate = s if "://" in s else f"https://{s}"
    host = ""
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        host = ""
    if not host:
        host = (
            s.split("://", 1)[-1]
            .split("/", 1)[0]
            .split("?", 1)[0]
            .split("#", 1)[0]
            .split(":", 1)[0]
            .strip()
            .lower()
            .rstrip(".")
        )
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in _COMPOUND_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _sanitize_event_subject(event_type: str, raw_subject: str) -> str:
    """Bảo đảm không bao giờ lưu URL đầy đủ (path/query/fragment) vào events.subject (mục F3 / C4)."""
    subj = str(raw_subject or "").strip()
    if event_type in ("domain_query", "blocked_domain"):
        return _extract_sld(subj) or subj
    if "://" in subj:
        return _URL_SCHEME_RE.sub(lambda m: _extract_sld(m.group(0)), subj)
    return subj


def _sanitize_csv_cell(value: Any) -> Any:
    """Chống CSV Formula Injection khi mở file báo cáo bằng Excel/LibreOffice."""
    if isinstance(value, str) and value and value[0] in _CSV_FORMULA_PREFIXES:
        return f"'{value}"
    return value


def _deep_merge(base: dict[str, Any], updates: dict[str, Any]) -> dict[str, Any]:
    """Gộp đệ quy các dict lồng nhau; thay thế list/scalar để cập nhật một phần giữ nguyên các key anh em."""
    merged = dict(base)
    for key, val in updates.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


def sign_policy(policy_obj: dict[str, Any], policy_secret: str) -> str:
    canonical = json.dumps(
        policy_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    plain_secret = decrypt_secret(policy_secret)
    return hmac.new(bytes.fromhex(plain_secret), canonical, hashlib.sha256).hexdigest()


# --- 6 REST Endpoints ---
@app.post("/api/v1/enroll")
async def enroll(body: EnrollRequest) -> dict[str, Any]:
    now = int(time.time())
    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        code_row = conn.execute(
            "SELECT * FROM enroll_codes WHERE code = ?",
            (body.enroll_code,),
        ).fetchone()

        if code_row is None or code_row["used"] != 0 or code_row["expires_at"] < now:
            raise HTTPException(
                status_code=403,
                detail={"error_code": "INVALID_ENROLL_CODE", "message": "Enroll code is invalid or expired"},
            )

        claim_cur = conn.execute(
            "UPDATE enroll_codes SET used = 1 WHERE code = ? AND used = 0",
            (body.enroll_code,),
        )
        if claim_cur.rowcount != 1:
            raise HTTPException(
                status_code=403,
                detail={"error_code": "INVALID_ENROLL_CODE", "message": "Enroll code is invalid or expired"},
            )

        child_id = int(code_row["child_id"])
        preset_display_name = str(code_row["device_display_name"] or "").strip() or None
        child_row = conn.execute(
            "SELECT name FROM children WHERE child_id = ?",
            (child_id,),
        ).fetchone()
        child_name = str(child_row["name"]) if child_row is not None else ""
        policy_secret = create_policy_secret()
        encrypted_policy_secret = encrypt_secret(policy_secret)
        temp_id = f"pending-{uuid.uuid4()}"

        cursor = conn.execute(
            """
            INSERT INTO devices (
                device_id, child_id, device_fingerprint, device_name, display_name,
                os_version, agent_version, policy_secret, status, pause_until, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 0, ?)
            """,
            (
                temp_id,
                child_id,
                body.device_fingerprint,
                body.device_name,
                preset_display_name,
                body.os_version,
                body.agent_version,
                encrypted_policy_secret,
                now,
            ),
        )
        seq_id = cursor.lastrowid
        device_id = f"{seq_id}-{uuid.uuid4()}"
        conn.execute("UPDATE devices SET device_id = ? WHERE seq_id = ?", (device_id, seq_id))

        access_token, access_expires_at = create_access_token(device_id, child_id)
        refresh_token, refresh_expires_at = create_refresh_token()
        conn.execute(
            """
            INSERT INTO refresh_tokens (token_hash, device_id, expires_at, revoked)
            VALUES (?, ?, ?, 0)
            """,
            (hash_token(refresh_token), device_id, refresh_expires_at),
        )

    eff_name = _effective_device_name(body.device_name, preset_display_name, device_id)
    await push_parent_event(
        event="device_enrolled",
        category="activity",
        child_id=child_id,
        device_id=device_id,
        title="Thiết bị mới vừa ghép đôi",
        message=f"Thiết bị {eff_name} ({child_name or f'Hồ sơ #{child_id}'}) đã ghép đôi thành công.",
        data={
            "device_id": device_id,
            "device_name": eff_name,
            "display_name": eff_name,
            "hostname": body.device_name,
            "child_name": child_name,
            "os_version": body.os_version,
        },
        ts=now,
    )

    return {
        "device_id": device_id,
        "child_id": child_id,
        "child_name": child_name,
        "display_name": eff_name,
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

    if row is not None and row["device_status"] == "REVOKED":
        raise HTTPException(
            status_code=403,
            detail={"error_code": "DEVICE_REVOKED", "message": "Device has been revoked"},
        )
    if row is None or row["revoked"] != 0 or row["expires_at"] < now:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "REFRESH_TOKEN_INVALID", "message": "Refresh token is invalid or expired"},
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
    request: Request,
    current_device: dict[str, Any] = Depends(get_current_device),
) -> dict[str, Any]:
    verify_device_id(body.device_id, current_device)
    now = int(time.time())
    clock_skew_flag = abs(body.clock_skew_detected_sec) > 120 or abs(body.local_time - now) > 120

    if clock_skew_flag:
        logger.warning(
            "AUDIT clock_skew device_id=%s reported=%s actual_diff=%s",
            body.device_id,
            body.clock_skew_detected_sec,
            body.local_time - now,
        )

    with get_connection() as conn:
        prev_dev = conn.execute(
            """
            SELECT d.last_heartbeat_at, d.last_agent_status, d.quota_used_sec,
                   d.device_name, d.display_name, d.pause_until,
                   c.name AS child_name
            FROM devices d
            LEFT JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            """,
            (body.device_id,),
        ).fetchone()
        prev_quota_used = int(prev_dev["quota_used_sec"] or 0) if prev_dev is not None else 0
        prev_agent_status = str(prev_dev["last_agent_status"] or "") if prev_dev is not None else ""
        was_offline = (
            prev_dev is None
            or prev_dev["last_heartbeat_at"] is None
            or (now - int(prev_dev["last_heartbeat_at"])) > 180
        )
        dev_name = (
            _effective_device_name(prev_dev["device_name"], prev_dev["display_name"], body.device_id)
            if prev_dev is not None
            else body.device_id
        )
        child_name = str(prev_dev["child_name"] or "") if prev_dev is not None else ""
        pause_until = _active_pause_until(prev_dev["pause_until"] if prev_dev is not None else 0, now)
        if prev_dev is not None and int(prev_dev["pause_until"] or 0) > 0 and pause_until == 0:
            conn.execute("UPDATE devices SET pause_until = 0 WHERE device_id = ?", (body.device_id,))
        if clock_skew_flag:
            client_ip = request.client.host if request.client else "unknown"
            conn.execute(
                """
                INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
                VALUES (0, 'agent', ?, 'CLOCK_SKEW_DETECTED', ?, NULL, ?, ?)
                """,
                (
                    int(current_device["child_id"]),
                    client_ip,
                    json.dumps(
                        {
                            "device_id": body.device_id,
                            "reported_skew_sec": body.clock_skew_detected_sec,
                            "actual_diff_sec": body.local_time - now,
                        },
                        ensure_ascii=False,
                    ),
                    now,
                ),
            )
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

    if clock_skew_flag:
        skew_val = body.clock_skew_detected_sec or (body.local_time - now)
        await push_parent_event(
            event="clock_tamper",
            category="security",
            child_id=int(current_device["child_id"]),
            device_id=body.device_id,
            title="Cảnh báo chỉnh đồng hồ hệ thống",
            message=f"Thiết bị {dev_name} phát hiện lệch đồng hồ hệ thống ({skew_val:+d} giây).",
            data={
                "reported_skew_sec": body.clock_skew_detected_sec,
                "actual_diff_sec": body.local_time - now,
                "device_name": dev_name,
            },
            ts=now,
        )
    elif was_offline:
        await push_parent_event(
            event="device_online",
            category="activity",
            child_id=int(current_device["child_id"]),
            device_id=body.device_id,
            title="Thiết bị đã trực tuyến",
            message=f"Thiết bị {dev_name} đã kết nối lại ({body.status}).",
            data={"status": body.status, "device_name": dev_name},
            ts=now,
        )
    elif int(body.quota_used_sec) != prev_quota_used or str(body.status) != prev_agent_status:
        with get_connection() as conn:
            today_summary = _compute_child_today_usage_and_quota(conn, int(current_device["child_id"]), now)
        await push_parent_event(
            event="device_status_updated",
            category="activity",
            child_id=int(current_device["child_id"]),
            device_id=body.device_id,
            title="Đã cập nhật thời gian sử dụng",
            message="",
            data={
                "silent": True,
                "device_id": body.device_id,
                "status": body.status,
                "quota_used_sec": int(body.quota_used_sec),
                "today_duration_sec": today_summary["today_duration_sec"],
                "base_daily_quota_sec": today_summary["base_daily_quota_sec"],
                "bonus_quota_sec": today_summary["bonus_quota_sec"],
                "effective_daily_quota_sec": today_summary["effective_daily_quota_sec"],
                "remaining_sec": today_summary["remaining_sec"],
                "is_weekend": today_summary["is_weekend"],
                "today_day": today_summary["today_str"],
            },
            ts=now,
        )

    return {
        "server_time": now,
        "latest_policy_version": latest_policy_version,
        "child_name": child_name,
        "device_display_name": dev_name,
        "pause_until": pause_until,
        "pending_commands": pending_commands,
    }


@app.get("/api/v1/policy")
async def get_policy(current_device: dict[str, Any] = Depends(get_current_device)) -> dict[str, Any]:
    now = int(time.time())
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
        meta_row = conn.execute(
            """
            SELECT c.name AS child_name, d.device_name, d.display_name, d.pause_until
            FROM devices d
            LEFT JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            """,
            (current_device["device_id"],),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "POLICY_NOT_FOUND", "message": "No policy configured for child"},
        )

    child_name = str(meta_row["child_name"] or "") if meta_row is not None else ""
    device_display_name = (
        _effective_device_name(meta_row["device_name"], meta_row["display_name"], current_device["device_id"])
        if meta_row is not None
        else str(current_device["device_id"])
    )
    pause_until = _active_pause_until(meta_row["pause_until"] if meta_row is not None else 0, now)
    policy_body = json.loads(row["policy_json"])
    policy_obj = {
        "policy_id": int(row["policy_id"]),
        "child_id": int(row["child_id"]),
        "child_name": child_name,
        "device_display_name": device_display_name,
        "pause_until": pause_until,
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
        if int(item.child_id) != int(current_device["child_id"]):
            raise HTTPException(
                status_code=403,
                detail={"error_code": "CHILD_ID_MISMATCH", "message": "child_id does not match device owner"},
            )

    now = int(time.time())
    inserted_events: list[tuple[int, EventItem, str]] = []
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT 1 FROM event_batches WHERE idempotency_key = ?",
            (body.idempotency_key,),
        ).fetchone()
        if existing is not None:
            return {"accepted": 0, "duplicate": True}

        try:
            conn.execute(
                """
                INSERT INTO event_batches (idempotency_key, device_id, accepted_count, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (body.idempotency_key, current_device["device_id"], len(body.events), now),
            )
        except sqlite3.IntegrityError:
            return {"accepted": 0, "duplicate": True}

        for e in body.events:
            clean_subject = _sanitize_event_subject(e.type, e.subject)
            cur = conn.execute(
                """
                INSERT INTO events (batch_key, ts, device_id, child_id, type, subject, duration_sec, policy_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    body.idempotency_key,
                    e.ts,
                    e.device_id,
                    e.child_id,
                    e.type,
                    clean_subject,
                    e.duration_sec,
                    e.policy_id,
                ),
            )
            inserted_events.append((int(cur.lastrowid), e, clean_subject))

    # Đẩy thông báo real-time tới Parentio cho các sự kiện quan trọng từ máy trẻ
    parent_id, _, dev_name = resolve_owner_for_device(current_device["device_id"])
    seen_launched_in_batch: set[tuple[int, str]] = set()
    for ev_id, e, clean_subject in inserted_events:
        if e.type == "unlock_request":
            client_req_id, req_min, reason_text = _parse_unlock_request_subject(clean_subject, int(e.duration_sec))
            reason_suffix = f" — Lý do: {reason_text}" if reason_text else ""
            await push_parent_event(
                event="unlock_request",
                category="request",
                parent_id=parent_id,
                child_id=int(e.child_id),
                device_id=e.device_id,
                title=f"Yêu cầu xin thêm {req_min} phút",
                message=f"Trẻ trên {dev_name} xin thêm {req_min} phút{reason_suffix}",
                data={
                    "request_id": ev_id,
                    "client_request_id": client_req_id,
                    "requested_minutes": req_min,
                    "reason": reason_text,
                    "device_name": dev_name,
                },
                ts=e.ts,
            )
        elif e.type == "blocked_app":
            clean_app = _friendly_subject_app_name(clean_subject)
            await push_parent_event(
                event="blocked_app",
                category="activity",
                parent_id=parent_id,
                child_id=int(e.child_id),
                device_id=e.device_id,
                title="Đã chặn ứng dụng",
                message=f"{dev_name}: đã chặn ứng dụng {clean_app}.",
                data={"subject": clean_app, "device_name": dev_name},
                ts=e.ts,
            )
        elif e.type == "blocked_domain":
            await push_parent_event(
                event="blocked_domain",
                category="activity",
                parent_id=parent_id,
                child_id=int(e.child_id),
                device_id=e.device_id,
                title="Đã chặn trang web",
                message=f"{dev_name}: đã chặn truy cập {clean_subject}.",
                data={"subject": clean_subject, "device_name": dev_name},
                ts=e.ts,
            )
        elif e.type == "quota_warning":
            q_title, q_msg = _format_friendly_device_event("quota_warning", dev_name, clean_subject, e.duration_sec)
            await push_parent_event(
                event="quota_warning",
                category="activity",
                parent_id=parent_id,
                child_id=int(e.child_id),
                device_id=e.device_id,
                title=q_title,
                message=q_msg,
                data={"duration_sec": e.duration_sec, "device_name": dev_name},
                ts=e.ts,
            )
        elif e.type == "locked":
            l_title, l_msg = _format_friendly_device_event("locked", dev_name, clean_subject, e.duration_sec)
            await push_parent_event(
                event="locked",
                category="activity",
                parent_id=parent_id,
                child_id=int(e.child_id),
                device_id=e.device_id,
                title=l_title,
                message=l_msg,
                data={"device_name": dev_name},
                ts=e.ts,
            )
        elif e.type == "override_granted":
            u_title, u_msg = _format_friendly_device_event("unlocked", dev_name, clean_subject, e.duration_sec)
            await push_parent_event(
                event="unlocked",
                category="activity",
                parent_id=parent_id,
                child_id=int(e.child_id),
                device_id=e.device_id,
                title=u_title,
                message=u_msg,
                data={"device_name": dev_name},
                ts=e.ts,
            )
        elif e.type == "app_start":
            clean_app = _friendly_subject_app_name(clean_subject)
            dedup_key = (int(e.child_id), clean_app.lower())
            if (
                clean_app
                and clean_app.lower() not in ("máy tính", "system", "unknown")
                and dedup_key not in seen_launched_in_batch
            ):
                seen_launched_in_batch.add(dedup_key)
                c_row = None
                with get_connection() as conn:
                    c_row = conn.execute("SELECT name FROM children WHERE child_id = ?", (int(e.child_id),)).fetchone()
                c_name = str(c_row["name"]).strip() if c_row and c_row["name"] else dev_name
                await push_parent_event(
                    event="app_launched",
                    category="activity",
                    parent_id=parent_id,
                    child_id=int(e.child_id),
                    device_id=e.device_id,
                    title=f"{c_name} vừa mở {clean_app}",
                    message=f"Trên thiết bị {dev_name}.",
                    data={"app_name": clean_app, "child_name": c_name, "device_name": dev_name},
                    ts=e.ts,
                )

    return {"accepted": len(body.events), "duplicate": False}


_FRIENDLY_LOCK_REASONS: dict[str, str] = {
    "parent_command": "theo yêu cầu của phụ huynh",
    "emergency": "theo yêu cầu của phụ huynh",
    "quota_exceeded": "vì đã hết thời gian sử dụng hôm nay",
    "outside_schedule": "vì đang ngoài khung giờ cho phép",
    "schedule_restricted": "vì đang ngoài khung giờ cho phép",
    "add_time": "sau khi được cộng thêm thời gian",
    "pause_mode": "vì đang trong chế độ tạm nghỉ",
    "fail_open": "do tạm nới hạn chế khi ngoại tuyến",
    "policy_updated": "sau khi cập nhật quy tắc mới",
    "new_day_reset": "khi bắt đầu ngày mới",
    "lock_duration_expired": "khi hết thời gian khóa",
    "condition_cleared": "khi điều kiện khóa đã kết thúc",
}


_FRIENDLY_EXE_MAP: dict[str, str] = {
    "robloxplayerbeta.exe": "Roblox",
    "robloxplayerlauncher.exe": "Roblox",
    "roblox.exe": "Roblox",
    "windows10universal.exe": "Roblox",
    "robloxstudiobeta.exe": "Roblox Studio",
    "minecraft.exe": "Minecraft",
    "minecraftlauncher.exe": "Minecraft",
    "leagueclient.exe": "League of Legends",
    "league of legends.exe": "League of Legends",
    "valorant.exe": "Valorant",
    "valorant-win64-shipping.exe": "Valorant",
    "chrome.exe": "Google Chrome",
    "msedge.exe": "Microsoft Edge",
    "firefox.exe": "Mozilla Firefox",
    "code.exe": "Visual Studio Code",
    "discord.exe": "Discord",
    "zalo.exe": "Zalo",
    "notepad.exe": "Notepad",
    "winword.exe": "Microsoft Word",
    "excel.exe": "Microsoft Excel",
    "powerpnt.exe": "Microsoft PowerPoint",
    "onenote.exe": "Microsoft OneNote",
}


def _friendly_subject_app_name(raw_subject: str) -> str:
    txt = str(raw_subject or "").strip()
    if "|" in txt:
        txt = txt.split("|", 1)[0].strip()
    low = txt.lower()
    if low in _FRIENDLY_EXE_MAP:
        return _FRIENDLY_EXE_MAP[low]
    if low.endswith(".exe"):
        txt = txt[:-4].strip()
        if (txt.lower() + ".exe") in _FRIENDLY_EXE_MAP:
            return _FRIENDLY_EXE_MAP[txt.lower() + ".exe"]
    return txt or "Ứng dụng"


def _format_friendly_device_event(
    event_kind: str,
    dev_name: str,
    subject: str,
    duration_sec: int = 0,
) -> tuple[str, str]:
    """Chuyển sự kiện khóa/mở khóa/cảnh báo sang câu tiếng Việt tự nhiên, không lộ chuỗi kỹ thuật."""
    raw = str(subject or "").strip()
    reason_key = ""
    rem_sec = 0.0
    for part in raw.split("|"):
        seg = part.strip()
        if seg.startswith("reason="):
            reason_key = seg.split("=", 1)[1].strip().lower()
        elif seg.startswith("lock_remaining_sec="):
            try:
                rem_sec = max(0.0, float(seg.split("=", 1)[1].strip()))
            except ValueError:
                rem_sec = 0.0
        elif seg.lower() in _FRIENDLY_LOCK_REASONS and not reason_key:
            reason_key = seg.lower()

    reason_phrase = _FRIENDLY_LOCK_REASONS.get(reason_key, "")
    mins_val = int(round(rem_sec / 60.0)) if rem_sec >= 30.0 else (int(round(duration_sec / 60.0)) if duration_sec >= 60 else 0)
    dur_phrase = f" trong {mins_val} phút" if mins_val > 0 else ""

    if event_kind == "locked":
        if reason_phrase:
            return ("Thiết bị đã khóa", f"{dev_name} đã được khóa {reason_phrase}{dur_phrase}.")
        return ("Thiết bị đã khóa", f"{dev_name} đã được khóa{dur_phrase}.")

    if event_kind == "unlocked":
        if reason_phrase:
            return ("Thiết bị đã mở khóa", f"{dev_name} đã được mở khóa {reason_phrase}.")
        return ("Thiết bị đã mở khóa", f"{dev_name} đã được mở khóa.")

    if event_kind == "quota_warning":
        rem_min = max(1, int(round(duration_sec / 60.0))) if duration_sec > 0 else 0
        if rem_min > 0:
            return ("Sắp hết giờ sử dụng", f"{dev_name} chỉ còn khoảng {rem_min} phút sử dụng hôm nay.")
        return ("Sắp hết giờ sử dụng", f"{dev_name} sắp hết thời gian sử dụng hôm nay.")

    return ("Cập nhật thiết bị", f"{dev_name} vừa có cập nhật mới.")


_FRIENDLY_CMD_LABELS: dict[str, tuple[str, str, bool]] = {
    "LOCK": ("Đã khóa thiết bị", "đã khóa màn hình.", False),
    "UNLOCK": ("Đã mở khóa thiết bị", "đã được mở khóa.", False),
    "ADD_TIME": ("Đã cộng thêm thời gian", "đã nhận thêm thời gian sử dụng.", False),
    "PAUSE": ("Đã bật tạm nghỉ", "đang trong chế độ tạm nghỉ.", False),
    "RESUME": ("Đã kết thúc tạm nghỉ", "đã bật lại quy tắc bảo vệ.", False),
    "SYNC_POLICY": ("Đã cập nhật cài đặt", "đã áp dụng cài đặt mới.", True),
    "WIPE_LOCAL_DATA": ("Đã xóa lịch sử hoạt động", "đã xóa lịch sử cục bộ.", False),
    "REWARD_TASK_CREATED": ("Đã gửi nhiệm vụ mới", "đã nhận nhiệm vụ thưởng giờ mới.", True),
    "REFRESH_APPS": ("Đã cập nhật ứng dụng", "đã gửi danh sách ứng dụng mới nhất.", True),
    "REFRESH_STATUS": ("Đã làm mới số liệu", "đã cập nhật số liệu mới nhất.", True),
}


def _format_friendly_command_ack(cmd_type: str, dev_name: str, ack_status: str) -> tuple[str, str, bool]:
    """Chuyển trạng thái xác nhận lệnh sang tiếng Việt đời thường, ẩn hoàn toàn mã kỹ thuật (SYNC_POLICY/EXECUTED/SYN)."""
    code = str(cmd_type or "").strip().upper()
    if str(ack_status or "").upper() != "EXECUTED":
        return (
            "Chưa thực hiện được",
            f"{dev_name} chưa thể thực hiện thao tác vừa gửi. Vui lòng thử lại.",
            False,
        )
    title, tail, silent = _FRIENDLY_CMD_LABELS.get(
        code, ("Đã cập nhật thiết bị", "đã thực hiện yêu cầu từ phụ huynh.", True)
    )
    return title, f"{dev_name} {tail}", silent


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
    ws_manager.notify_command_ack(command_id)
    cmd_type = ""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT type FROM commands WHERE command_id = ?",
            (command_id,),
        ).fetchone()
        if row is not None:
            cmd_type = str(row["type"] or "")
    _, _, dev_name = resolve_owner_for_device(current_device["device_id"])
    ack_title, ack_msg, is_silent = _format_friendly_command_ack(cmd_type, dev_name, body.status)
    await push_parent_event(
        event="command_ack",
        category="activity",
        child_id=int(current_device["child_id"]),
        device_id=current_device["device_id"],
        title=ack_title,
        message=ack_msg,
        data={
            "command_id": command_id,
            "command_type": cmd_type,
            "status": body.status,
            "silent": is_silent,
            "executed_at": body.executed_at,
        },
        ts=body.executed_at,
    )
    return {"ok": True}


class DeviceVerifyParentRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=128)
    purpose: Literal["manage", "uninstall"] = "manage"
    confirm_uninstall: bool = False


@app.post("/api/v1/device/verify-parent")
async def device_verify_parent(
    body: DeviceVerifyParentRequest,
    request: Request,
    current_device: dict[str, Any] = Depends(get_current_device),
) -> dict[str, Any]:
    """
    Xác thực mật khẩu phụ huynh thật từ Child Tray UI thông qua Agent (mục F5).
    Áp dụng khóa 15 phút sau 5 lần nhập sai, ghi audit_logs và đẩy cảnh báo bảo mật tới Parentio.
    """
    device_id = str(current_device["device_id"])
    child_id = int(current_device["child_id"])
    client_ip = request.client.host if request.client else "unknown"
    lock_key = f"device_parent_verify:{device_id}"
    check_login_lockout(lock_key)

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT p.parent_id, p.password_hash, p.full_name, d.device_name, d.display_name
            FROM children c
            JOIN parents p ON c.parent_id = p.parent_id
            LEFT JOIN devices d ON d.device_id = ?
            WHERE c.child_id = ?
            """,
            (device_id, child_id),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "PARENT_NOT_FOUND", "message": "Không tìm thấy tài khoản phụ huynh sở hữu thiết bị"},
        )

    parent_id = int(row["parent_id"])
    dev_name = _effective_device_name(row["device_name"], row["display_name"], device_id)
    now = int(time.time())

    if not verify_password_scrypt(body.password, row["password_hash"]):
        record_login_failure(lock_key)
        with get_connection() as conn:
            att = conn.execute(
                "SELECT failed_count, locked_until FROM login_attempts WHERE key = ?",
                (lock_key,),
            ).fetchone()
            failed_count = int(att["failed_count"]) if att else 1
            locked_until = int(att["locked_until"]) if att else 0
            conn.execute(
                """
                INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
                VALUES (0, 'device', ?, 'PARENT_VERIFY_FAILED', ?, NULL, ?, ?)
                """,
                (
                    child_id,
                    client_ip,
                    json.dumps(
                        {"device_id": device_id, "purpose": body.purpose, "failed_count": failed_count},
                        ensure_ascii=False,
                    ),
                    now,
                ),
            )
        if locked_until > now:
            retry_after = locked_until - now
            await push_parent_event(
                event="security_alert",
                category="security",
                parent_id=parent_id,
                child_id=child_id,
                device_id=device_id,
                title="Cảnh báo nhập sai mật khẩu phụ huynh",
                message=f"Thiết bị {dev_name} đã nhập sai mật khẩu phụ huynh 5 lần liên tiếp ({body.purpose}).",
                data={"purpose": body.purpose, "failed_count": failed_count, "retry_after": retry_after},
                ts=now,
            )
            raise HTTPException(
                status_code=429,
                detail={
                    "error_code": "ACCOUNT_LOCKED",
                    "message": f"Quá 5 lần sai mật khẩu. Vui lòng thử lại sau {retry_after} giây.",
                },
                headers={"Retry-After": str(retry_after)},
            )
        attempts_left = max(0, 5 - failed_count)
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "INVALID_CREDENTIALS",
                "message": f"Mật khẩu phụ huynh chưa đúng. Còn {attempts_left} lần thử.",
                "attempts_left": attempts_left,
            },
        )

    clear_login_failures(lock_key)
    action_name = "UNINSTALL_REQUESTED" if (body.purpose == "uninstall" and body.confirm_uninstall) else "PARENT_VERIFY_DEVICE"
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, 'parent', ?, ?, ?, NULL, ?, ?)
            """,
            (
                parent_id,
                child_id,
                action_name,
                client_ip,
                json.dumps(
                    {
                        "device_id": device_id,
                        "device_name": dev_name,
                        "purpose": body.purpose,
                        "confirm_uninstall": body.confirm_uninstall,
                    },
                    ensure_ascii=False,
                ),
                now,
            ),
        )

    if body.purpose == "uninstall" and body.confirm_uninstall:
        await push_parent_event(
            event="uninstall_requested",
            category="security",
            parent_id=parent_id,
            child_id=child_id,
            device_id=device_id,
            title="Yêu cầu gỡ cài đặt Familio đã xác thực",
            message=f"Phụ huynh vừa xác thực gỡ cài đặt Familio trên thiết bị {dev_name}.",
            data={"device_id": device_id, "device_name": dev_name},
            ts=now,
        )

    return {
        "ok": True,
        "verified": True,
        "purpose": body.purpose,
        "uninstall_confirmed": bool(body.purpose == "uninstall" and body.confirm_uninstall),
        "verified_at": now,
    }


@app.get("/api/v1/device/audit-logs")
async def device_list_audit_logs(
    limit: int = 50,
    current_device: dict[str, Any] = Depends(get_current_device),
) -> dict[str, Any]:
    """Cho phép máy trẻ đọc nhật ký thay đổi (audit logs) của chính mình theo nguyên tắc minh bạch F3/F4."""
    child_id = int(current_device["child_id"])
    limit = max(1, min(limit, 100))
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT a.audit_id, a.actor_id, a.actor_role, a.child_id, a.action,
                   a.ip_address, a.old_value_json, a.new_value_json, a.created_at,
                   COALESCE(p.full_name, a.actor_role) AS actor_name
            FROM audit_logs a
            LEFT JOIN parents p ON a.actor_id = p.parent_id AND a.actor_id > 0
            WHERE a.child_id = ?
            ORDER BY a.created_at DESC, a.audit_id DESC
            LIMIT ?
            """,
            (child_id, limit),
        ).fetchall()
    return {"child_id": child_id, "audit_logs": [dict(r) for r in rows]}


# --- Web Dashboard Auth Endpoints (Mục F5) ---
class WebLoginRequest(BaseModel):
    email: str
    password: str


class WebPolicyUpdateRequest(BaseModel):
    daily_quota_min: dict[str, int] | None = None
    weekly_schedule: list[list[int]] | None = None
    app_control: dict[str, Any] | None = None
    dns_control: dict[str, Any] | None = None
    offline_fail_open_days: int | None = None
    clock_skew_threshold_sec: int | None = None
    expected_version: int | None = None


class DeviceObservedAppItem(BaseModel):
    exe_name: str = Field(..., min_length=1, max_length=180)
    display_name: str = Field(..., min_length=1, max_length=180)
    is_running: bool = True
    last_seen_at: int | None = None


class DeviceAppsReportRequest(BaseModel):
    apps: list[DeviceObservedAppItem] = Field(default_factory=list, max_length=200)


@app.get("/api/v1/device/tasks")
async def device_list_reward_tasks(
    current_device: dict[str, Any] = Depends(get_current_device),
) -> dict[str, Any]:
    """Máy trẻ lấy danh sách nhiệm vụ thưởng giờ của chính trẻ sở hữu thiết bị (chống IDOR)."""
    child_id = int(current_device["child_id"])
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT task_id, child_id, title, reward_min, status, created_at, child_done_at, completed_at
            FROM reward_tasks
            WHERE child_id = ?
            ORDER BY CASE
                WHEN status = 'PENDING' THEN 0
                WHEN status = 'CHILD_DONE' THEN 1
                ELSE 2
            END, created_at DESC, task_id DESC
            LIMIT 50
            """,
            (child_id,),
        ).fetchall()
    return {"child_id": child_id, "tasks": [dict(r) for r in rows]}


@app.post("/api/v1/device/tasks/{task_id}/child-done")
async def device_mark_reward_task_done(
    task_id: int,
    request: Request,
    current_device: dict[str, Any] = Depends(get_current_device),
) -> dict[str, Any]:
    """Máy trẻ báo đã hoàn thành nhiệm vụ (PENDING -> CHILD_DONE), chống IDOR và báo ngay phụ huynh qua WS."""
    device_id = str(current_device["device_id"])
    child_id = int(current_device["child_id"])
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT t.task_id, t.child_id, t.title, t.reward_min, t.status, t.created_at, t.child_done_at, t.completed_at,
                   c.parent_id, c.name AS child_name
            FROM reward_tasks t
            JOIN children c ON t.child_id = c.child_id
            WHERE t.task_id = ?
            """,
            (task_id,),
        ).fetchone()
        if row is None or int(row["child_id"]) != child_id:
            raise HTTPException(
                status_code=403,
                detail={"error_code": "TASK_ACCESS_DENIED", "message": "Không tìm thấy nhiệm vụ thuộc hồ sơ này"},
            )
        cur_status = str(row["status"] or "").upper()
        if cur_status == "COMPLETED":
            raise HTTPException(
                status_code=409,
                detail={"error_code": "ALREADY_DONE", "message": "Nhiệm vụ này đã được phụ huynh duyệt thưởng"},
            )
        if cur_status == "CHILD_DONE":
            return {
                "task_id": task_id,
                "child_id": child_id,
                "title": str(row["title"]),
                "reward_min": int(row["reward_min"]),
                "status": "CHILD_DONE",
                "child_done_at": int(row["child_done_at"] or now),
                "already_reported": True,
            }

        title = str(row["title"])
        reward_min = int(row["reward_min"])
        child_name = str(row["child_name"] or "")
        parent_id = int(row["parent_id"])
        conn.execute(
            "UPDATE reward_tasks SET status = 'CHILD_DONE', child_done_at = ? WHERE task_id = ?",
            (now, task_id),
        )
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, 'child', ?, 'CHILD_DONE_REWARD_TASK', ?, ?, ?, ?)
            """,
            (
                child_id,
                child_id,
                client_ip,
                json.dumps({"task_id": task_id, "status": "PENDING"}, ensure_ascii=False),
                json.dumps({"task_id": task_id, "title": title, "reward_min": reward_min, "status": "CHILD_DONE", "device_id": device_id}, ensure_ascii=False),
                now,
            ),
        )

    await push_parent_event(
        event="reward_task_child_done",
        category="request",
        parent_id=parent_id,
        child_id=child_id,
        device_id=device_id,
        title=f"{child_name or 'Con'} đã báo hoàn thành nhiệm vụ",
        message=f"\"{title}\" (+{reward_min} phút) đang chờ ba mẹ xác nhận.",
        data={
            "task_id": task_id,
            "title": title,
            "reward_min": reward_min,
            "child_name": child_name,
            "status": "CHILD_DONE",
        },
        ts=now,
    )
    return {
        "task_id": task_id,
        "child_id": child_id,
        "title": title,
        "reward_min": reward_min,
        "status": "CHILD_DONE",
        "child_done_at": now,
        "already_reported": False,
    }


@app.post("/api/v1/device/apps")
async def device_report_observed_apps(
    body: DeviceAppsReportRequest,
    current_device: dict[str, Any] = Depends(get_current_device),
) -> dict[str, Any]:
    """
    Máy trẻ CHỈ báo cáo danh sách ứng dụng đang mở/vừa dùng (tên thân thiện + exe gốc).
    Tuyệt đối KHÔNG thay đổi chính sách hay danh sách chặn (chỉ phụ huynh mới được sửa).
    """
    device_id = str(current_device["device_id"])
    child_id = int(current_device["child_id"])
    now = int(time.time())
    cutoff = now - 86400

    seen_exes: set[str] = set()
    clean_items: list[tuple[str, str, int, int]] = []
    for item in body.apps:
        exe = item.exe_name.strip().lower()
        if not exe or exe in seen_exes:
            continue
        seen_exes.add(exe)
        disp = item.display_name.strip() or exe
        seen_ts = int(item.last_seen_at) if item.last_seen_at else now
        clean_items.append((exe, disp, 1 if item.is_running else 0, seen_ts))

    with get_connection() as conn:
        conn.execute(
            "UPDATE device_apps SET is_running = 0 WHERE device_id = ?",
            (device_id,),
        )
        for exe, disp, running_int, seen_ts in clean_items:
            conn.execute(
                """
                INSERT INTO device_apps (device_id, child_id, exe_name, display_name, is_running, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id, exe_name) DO UPDATE SET
                    child_id = excluded.child_id,
                    display_name = excluded.display_name,
                    is_running = excluded.is_running,
                    last_seen_at = MAX(device_apps.last_seen_at, excluded.last_seen_at)
                """,
                (device_id, child_id, exe, disp, running_int, seen_ts),
            )
        conn.execute(
            "DELETE FROM device_apps WHERE device_id = ? AND is_running = 0 AND last_seen_at < ?",
            (device_id, cutoff),
        )

    await push_parent_event(
        event="device_apps_updated",
        category="activity",
        child_id=child_id,
        device_id=device_id,
        title="Đã cập nhật danh sách ứng dụng",
        message="Danh sách ứng dụng trên máy con đã được làm mới.",
        data={"device_id": device_id, "count": len(clean_items), "silent": True},
        ts=now,
    )
    return {"ok": True, "reported": len(clean_items)}


class WebCommandRequest(BaseModel):
    type: Literal["LOCK", "UNLOCK", "ADD_TIME", "SYNC_POLICY", "WIPE_LOCAL_DATA", "PAUSE", "RESUME", "REWARD_TASK_CREATED", "REFRESH_APPS", "REFRESH_STATUS"]
    payload: dict[str, Any] = {}


class WebCreateChildRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    age_group: Literal["6-11", "12-15", "16-18"] = "6-11"


class WebUpdateChildRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)


class WebCreateEnrollCodeRequest(BaseModel):
    child_id: int | None = None
    child_name: str | None = Field(default=None, min_length=1, max_length=100)
    device_display_name: str | None = Field(default=None, max_length=100)


class WebChildEnrollCodeOptions(BaseModel):
    device_display_name: str | None = Field(default=None, max_length=100)


class WebUpdateDeviceRequest(BaseModel):
    display_name: str = Field(default="", max_length=100)


class WebPauseDeviceRequest(BaseModel):
    duration_min: int = Field(default=120, ge=1, le=240)


class WebCreateTaskRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=120)
    reward_min: int = Field(..., ge=1, le=180)


class WebChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=10, max_length=128)


class WebUnlockDecisionRequest(BaseModel):
    approve: bool
    minutes: int | None = Field(default=None, ge=1, le=180)
    granted_minutes: int | None = Field(default=None, ge=0, le=180)
    note: str = Field(default="", max_length=200)


class WebInitialParentSetupRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    display_name: str | None = Field(default=None, max_length=100)
    full_name: str | None = Field(default=None, max_length=100)
    password: str = Field(..., min_length=10, max_length=128)


@app.get("/api/v1/web/setup-status")
async def web_setup_status() -> dict[str, Any]:
    """Kiểm tra hệ thống đã có tài khoản phụ huynh nào chưa (First-Run Setup)."""
    with get_connection() as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM parents").fetchone()
        cnt = int(row["cnt"]) if row is not None else 0
    return {"initialized": cnt > 0}


@app.post("/api/v1/web/setup-initial-parent")
async def web_setup_initial_parent(
    body: WebInitialParentSetupRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """
    Thiết lập tài khoản phụ huynh duy nhất cho lần chạy đầu tiên (chế độ thật).
    Chỉ hoạt động khi DB có đúng 0 tài khoản; mọi lần gọi sau lập tức trả HTTP 409.
    """
    import re as _re

    email_norm = body.email.strip().lower()
    if not _re.fullmatch(r"[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+", email_norm):
        raise HTTPException(
            status_code=422,
            detail={"error_code": "INVALID_EMAIL", "message": "Địa chỉ email chưa hợp lệ"},
        )
    display_name = (body.display_name or body.full_name or "").strip()
    if not display_name:
        raise HTTPException(
            status_code=422,
            detail={"error_code": "INVALID_DISPLAY_NAME", "message": "Vui lòng nhập tên hiển thị của phụ huynh"},
        )
    if len(body.password) < 10:
        raise HTTPException(
            status_code=422,
            detail={"error_code": "PASSWORD_TOO_SHORT", "message": "Mật khẩu cần ít nhất 10 ký tự"},
        )

    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"
    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        cnt_row = conn.execute("SELECT COUNT(*) AS cnt FROM parents").fetchone()
        if cnt_row is not None and int(cnt_row["cnt"]) > 0:
            raise HTTPException(
                status_code=409,
                detail={
                    "error_code": "ALREADY_INITIALIZED",
                    "message": "Hệ thống đã được thiết lập tài khoản phụ huynh.",
                },
            )
        cur = conn.execute(
            """
            INSERT INTO parents (email, password_hash, full_name, role, created_at)
            VALUES (?, ?, ?, 'parent', ?)
            """,
            (email_norm, hash_password_scrypt(body.password), display_name, now),
        )
        parent_id = int(cur.lastrowid)
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, 'parent', NULL, 'INITIAL_PARENT_SETUP', ?, NULL, ?, ?)
            """,
            (
                parent_id,
                client_ip,
                json.dumps({"email": email_norm, "full_name": display_name}, ensure_ascii=False),
                now,
            ),
        )

    session_id, csrf_token, expires_at = create_web_session(parent_id)
    response.set_cookie(
        key="ogk_session",
        value=session_id,
        httponly=True,
        secure=_COOKIE_SECURE,
        samesite="lax",
        max_age=12 * 3600,
    )
    return {
        "initialized": True,
        "parent_id": parent_id,
        "email": email_norm,
        "full_name": display_name,
        "display_name": display_name,
        "role": "parent",
        "csrf_token": csrf_token,
        "expires_at": expires_at,
    }


@app.post("/api/v1/web/auth/login")
async def web_login(body: WebLoginRequest, request: Request, response: Response) -> dict[str, Any]:
    email_norm = body.email.strip().lower()
    lock_key = email_norm
    check_login_lockout(lock_key)

    with get_connection() as conn:
        parent = conn.execute(
            "SELECT parent_id, email, password_hash, full_name, role FROM parents WHERE email = ?",
            (email_norm,),
        ).fetchone()

    if parent is None or not verify_password_scrypt(body.password, parent["password_hash"]):
        record_login_failure(lock_key)
        raise HTTPException(
            status_code=401,
            detail={"error_code": "INVALID_CREDENTIALS", "message": "Email hoặc mật khẩu không đúng"},
        )

    clear_login_failures(lock_key)
    session_id, csrf_token, expires_at = create_web_session(int(parent["parent_id"]))
    response.set_cookie(
        key="ogk_session",
        value=session_id,
        httponly=True,
        secure=_COOKIE_SECURE,
        samesite="lax",
        max_age=12 * 3600,
    )
    return {
        "parent_id": int(parent["parent_id"]),
        "email": parent["email"],
        "full_name": parent["full_name"],
        "role": parent["role"],
        "csrf_token": csrf_token,
        "expires_at": expires_at,
    }


@app.post("/api/v1/web/auth/logout")
async def web_logout(
    response: Response,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    revoke_web_session(current_parent["session_id"])
    await ws_manager.close_session_sockets(current_parent["session_id"], code=4001)
    response.delete_cookie(
        key="ogk_session",
        httponly=True,
        secure=_COOKIE_SECURE,
        samesite="lax",
    )
    return {"ok": True}


@app.get("/api/v1/web/auth/me")
async def web_me(current_parent: dict[str, Any] = Depends(get_current_parent)) -> dict[str, Any]:
    return {
        "parent_id": int(current_parent["parent_id"]),
        "email": current_parent["email"],
        "full_name": current_parent["full_name"],
        "role": current_parent["role"],
        "linked_child_id": current_parent.get("linked_child_id"),
        "csrf_token": current_parent["csrf_token"],
    }


@app.post("/api/v1/web/auth/change-password")
async def web_change_password(
    body: WebChangePasswordRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Đổi mật khẩu tài khoản Web (khóa 15 phút sau 5 lần sai, ≥ 10 ký tự, hủy và đóng WS các phiên khác)."""
    parent_id = int(current_parent["parent_id"])
    lock_key = f"change_password:{parent_id}"
    check_login_lockout(lock_key)

    with get_connection() as conn:
        row = conn.execute(
            "SELECT password_hash FROM parents WHERE parent_id = ?",
            (parent_id,),
        ).fetchone()

    if row is None or not verify_password_scrypt(body.current_password, row["password_hash"]):
        record_login_failure(lock_key)
        raise HTTPException(
            status_code=400,
            detail={"error_code": "INVALID_CURRENT_PASSWORD", "message": "Mật khẩu hiện tại không đúng"},
        )

    clear_login_failures(lock_key)
    if body.new_password == body.current_password:
        raise HTTPException(
            status_code=400,
            detail={"error_code": "PASSWORD_UNCHANGED", "message": "Mật khẩu mới phải khác mật khẩu hiện tại"},
        )

    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"
    with get_connection() as conn:
        conn.execute(
            "UPDATE parents SET password_hash = ? WHERE parent_id = ?",
            (hash_password_scrypt(body.new_password), parent_id),
        )
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'CHANGE_PASSWORD', ?, NULL, ?, ?)
            """,
            (
                parent_id,
                current_parent["role"],
                current_parent.get("linked_child_id"),
                client_ip,
                json.dumps({"other_sessions_revoked": True}, ensure_ascii=False),
                now,
            ),
        )

    # Hủy toàn bộ phiên đăng nhập cũ khác của tài khoản này và đóng ngay các WS thuộc phiên cũ
    revoke_other_sessions(parent_id, current_parent["session_id"])
    await ws_manager.close_other_parent_sessions(
        parent_id,
        keep_session_id_hash=current_parent["session_id"],
        code=4001,
    )
    return {"ok": True}


@app.get("/api/v1/web/children")
async def web_list_children(current_parent: dict[str, Any] = Depends(get_current_parent)) -> dict[str, Any]:
    with get_connection() as conn:
        if current_parent["role"] == "admin":
            rows = conn.execute(
                """
                SELECT c.child_id, c.parent_id, c.name, c.age_group, c.created_at,
                       (SELECT COUNT(*) FROM devices d WHERE d.child_id = c.child_id) AS device_count,
                       (SELECT COUNT(*) FROM devices d WHERE d.child_id = c.child_id AND d.status = 'ACTIVE') AS active_device_count
                FROM children c
                ORDER BY c.child_id ASC
                """
            ).fetchall()
        elif current_parent["role"] == "child-view":
            rows = conn.execute(
                """
                SELECT c.child_id, c.parent_id, c.name, c.age_group, c.created_at,
                       (SELECT COUNT(*) FROM devices d WHERE d.child_id = c.child_id) AS device_count,
                       (SELECT COUNT(*) FROM devices d WHERE d.child_id = c.child_id AND d.status = 'ACTIVE') AS active_device_count
                FROM children c
                WHERE c.child_id = ?
                """,
                (current_parent.get("linked_child_id"),),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT c.child_id, c.parent_id, c.name, c.age_group, c.created_at,
                       (SELECT COUNT(*) FROM devices d WHERE d.child_id = c.child_id) AS device_count,
                       (SELECT COUNT(*) FROM devices d WHERE d.child_id = c.child_id AND d.status = 'ACTIVE') AS active_device_count
                FROM children c
                WHERE c.parent_id = ?
                ORDER BY c.child_id ASC
                """,
                (int(current_parent["parent_id"]),),
            ).fetchall()
    return {"children": [dict(r) for r in rows]}


@app.post("/api/v1/web/children")
async def web_create_child(
    body: WebCreateChildRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Thêm hồ sơ trẻ mới (chỉ cần tên bé; mô hình 1 phụ huynh : n trẻ : m thiết bị — mục F4)."""
    require_parent_or_admin(current_parent)
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"
    with get_connection() as conn:
        created = _create_child_record(
            conn,
            parent_id=int(current_parent["parent_id"]),
            actor_role=str(current_parent["role"]),
            name=body.name,
            age_group=body.age_group,
            client_ip=client_ip,
            now=now,
        )

    await push_parent_event(
        event="child_created",
        category="activity",
        parent_id=int(current_parent["parent_id"]),
        child_id=int(created["child_id"]),
        title="Đã thêm hồ sơ trẻ mới",
        message=f"Hồ sơ {created['name']} đã được tạo.",
        data={"child_id": created["child_id"], "name": created["name"]},
        ts=now,
    )
    return created


@app.patch("/api/v1/web/children/{child_id}")
@app.put("/api/v1/web/children/{child_id}")
async def web_update_child(
    child_id: int,
    body: WebUpdateChildRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Đổi tên hồ sơ trẻ, chống IDOR, ghi audit_logs, đẩy SYNC_POLICY và thông báo WebSocket."""
    require_parent_or_admin(current_parent)
    verify_child_ownership(child_id, current_parent)
    new_name = body.name.strip()
    if not new_name or len(new_name) > 100:
        raise HTTPException(
            status_code=422,
            detail={"error_code": "INVALID_CHILD_NAME", "message": "Tên bé phải từ 1 đến 100 ký tự"},
        )
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"
    with get_connection() as conn:
        row = conn.execute(
            "SELECT child_id, parent_id, name, age_group, created_at FROM children WHERE child_id = ?",
            (child_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=404,
                detail={"error_code": "CHILD_NOT_FOUND", "message": "Không tìm thấy hồ sơ trẻ"},
            )
        old_name = str(row["name"])
        conn.execute("UPDATE children SET name = ? WHERE child_id = ?", (new_name, child_id))
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'UPDATE_CHILD', ?, ?, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                child_id,
                client_ip,
                json.dumps({"name": old_name}, ensure_ascii=False),
                json.dumps({"name": new_name}, ensure_ascii=False),
                now,
            ),
        )
        pol_row = conn.execute(
            "SELECT policy_version FROM policies WHERE child_id = ? ORDER BY policy_version DESC LIMIT 1",
            (child_id,),
        ).fetchone()
        latest_ver = int(pol_row["policy_version"]) if pol_row else 1
        active_devices = [
            r["device_id"]
            for r in conn.execute(
                "SELECT device_id FROM devices WHERE child_id = ? AND status = 'ACTIVE'",
                (child_id,),
            ).fetchall()
        ]

    for did in active_devices:
        await dispatch_command(did, "SYNC_POLICY", {"latest_policy_version": latest_ver, "child_name": new_name})

    await push_parent_event(
        event="child_updated",
        category="activity",
        parent_id=int(row["parent_id"]),
        child_id=child_id,
        title="Đã đổi tên hồ sơ trẻ",
        message=f"Hồ sơ \"{old_name}\" đã đổi tên thành \"{new_name}\".",
        data={"child_id": child_id, "old_name": old_name, "name": new_name},
        ts=now,
    )
    return {
        "child_id": int(row["child_id"]),
        "parent_id": int(row["parent_id"]),
        "name": new_name,
        "age_group": row["age_group"],
        "created_at": int(row["created_at"]),
    }


@app.delete("/api/v1/web/children/{child_id}")
async def web_delete_child(
    child_id: int,
    request: Request,
    force: bool = False,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Xóa hồ sơ trẻ: cảnh báo 409 nếu còn thiết bị ACTIVE (trừ khi force=true), thu hồi & dọn sạch toàn bộ dữ liệu liên quan."""
    require_parent_or_admin(current_parent)
    verify_child_ownership(child_id, current_parent)
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"

    with get_connection() as conn:
        row = conn.execute(
            "SELECT child_id, parent_id, name FROM children WHERE child_id = ?",
            (child_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=404,
                detail={"error_code": "CHILD_NOT_FOUND", "message": "Không tìm thấy hồ sơ trẻ"},
            )
        dev_rows = conn.execute(
            "SELECT device_id, status FROM devices WHERE child_id = ?",
            (child_id,),
        ).fetchall()
        all_device_ids = [str(r["device_id"]) for r in dev_rows]
        active_device_ids = [str(r["device_id"]) for r in dev_rows if r["status"] == "ACTIVE"]

        if active_device_ids and not force:
            raise HTTPException(
                status_code=409,
                detail={
                    "error_code": "CHILD_HAS_ACTIVE_DEVICES",
                    "message": f"Hồ sơ \"{row['name']}\" đang còn {len(active_device_ids)} thiết bị hoạt động. Xác nhận xóa kèm thu hồi thiết bị?",
                    "active_device_count": len(active_device_ids),
                },
            )

        child_name = str(row["name"])
        owner_parent_id = int(row["parent_id"])
        conn.execute("UPDATE parents SET linked_child_id = NULL WHERE linked_child_id = ?", (child_id,))
        conn.execute("DELETE FROM unlock_request_decisions WHERE child_id = ?", (child_id,))
        conn.execute("DELETE FROM events WHERE child_id = ?", (child_id,))
        for did in all_device_ids:
            conn.execute("DELETE FROM event_batches WHERE device_id = ?", (did,))
            conn.execute("DELETE FROM refresh_tokens WHERE device_id = ?", (did,))
            conn.execute("DELETE FROM commands WHERE device_id = ?", (did,))
        conn.execute("DELETE FROM reward_tasks WHERE child_id = ?", (child_id,))
        conn.execute("DELETE FROM enroll_codes WHERE child_id = ?", (child_id,))
        conn.execute("DELETE FROM policies WHERE child_id = ?", (child_id,))
        conn.execute("DELETE FROM devices WHERE child_id = ?", (child_id,))
        conn.execute("DELETE FROM children WHERE child_id = ?", (child_id,))
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'DELETE_CHILD', ?, ?, NULL, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                child_id,
                client_ip,
                json.dumps({"name": child_name, "removed_devices": all_device_ids}, ensure_ascii=False),
                now,
            ),
        )

    for did in active_device_ids:
        await ws_manager.close_device(did, code=4003)

    await push_parent_event(
        event="child_deleted",
        category="activity",
        parent_id=owner_parent_id,
        child_id=child_id,
        title="Đã xóa hồ sơ trẻ",
        message=f"Hồ sơ \"{child_name}\" và {len(all_device_ids)} thiết bị liên quan đã được xóa.",
        data={"child_id": child_id, "name": child_name, "removed_devices": all_device_ids},
        ts=now,
    )
    return {
        "ok": True,
        "child_id": child_id,
        "name": child_name,
        "removed_devices": len(all_device_ids),
    }


@app.post("/api/v1/web/enroll-code")
async def web_create_enroll_code_flexible(
    body: WebCreateEnrollCodeRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Sinh mã ghép đôi 8 ký tự cho trẻ đã có (child_id) hoặc tạo hồ sơ trẻ mới ngay lập tức (child_name)."""
    require_parent_or_admin(current_parent)
    now = int(time.time())
    expires_at = now + 600
    client_ip = request.client.host if request.client else "unknown"
    disp_name = str(body.device_display_name or "").strip() or None
    created_child = False

    if body.child_id is not None:
        child_id = int(body.child_id)
        verify_child_ownership(child_id, current_parent)
        with get_connection() as conn:
            crow = conn.execute("SELECT name FROM children WHERE child_id = ?", (child_id,)).fetchone()
            if crow is None:
                raise HTTPException(
                    status_code=404,
                    detail={"error_code": "CHILD_NOT_FOUND", "message": "Không tìm thấy hồ sơ trẻ"},
                )
            child_name = str(crow["name"])
            code = _generate_enroll_code_str()
            conn.execute(
                "INSERT INTO enroll_codes (code, child_id, expires_at, used, device_display_name) VALUES (?, ?, ?, 0, ?)",
                (code, child_id, expires_at, disp_name),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
                VALUES (?, ?, ?, 'CREATE_ENROLL_CODE', ?, NULL, ?, ?)
                """,
                (
                    int(current_parent["parent_id"]),
                    current_parent["role"],
                    child_id,
                    client_ip,
                    json.dumps({"code": code, "expires_at": expires_at, "device_display_name": disp_name}, ensure_ascii=False),
                    now,
                ),
            )
    elif body.child_name and body.child_name.strip():
        created_child = True
        with get_connection() as conn:
            created = _create_child_record(
                conn,
                parent_id=int(current_parent["parent_id"]),
                actor_role=str(current_parent["role"]),
                name=body.child_name,
                age_group="6-11",
                client_ip=client_ip,
                now=now,
            )
            child_id = int(created["child_id"])
            child_name = str(created["name"])
            code = _generate_enroll_code_str()
            conn.execute(
                "INSERT INTO enroll_codes (code, child_id, expires_at, used, device_display_name) VALUES (?, ?, ?, 0, ?)",
                (code, child_id, expires_at, disp_name),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
                VALUES (?, ?, ?, 'CREATE_ENROLL_CODE', ?, NULL, ?, ?)
                """,
                (
                    int(current_parent["parent_id"]),
                    current_parent["role"],
                    child_id,
                    client_ip,
                    json.dumps({"code": code, "expires_at": expires_at, "device_display_name": disp_name}, ensure_ascii=False),
                    now,
                ),
            )
        await push_parent_event(
            event="child_created",
            category="activity",
            parent_id=int(current_parent["parent_id"]),
            child_id=child_id,
            title="Đã thêm hồ sơ trẻ mới",
            message=f"Hồ sơ {child_name} đã được tạo kèm mã ghép đôi.",
            data={"child_id": child_id, "name": child_name},
            ts=now,
        )
    else:
        raise HTTPException(
            status_code=422,
            detail={"error_code": "MISSING_CHILD_TARGET", "message": "Vui lòng chọn hồ sơ trẻ hoặc nhập tên bé mới"},
        )

    return {
        "code": code,
        "child_id": child_id,
        "child_name": child_name,
        "created_child": created_child,
        "device_display_name": disp_name or "",
        "expires_at": expires_at,
    }


@app.post("/api/v1/web/children/{child_id}/enroll-code")
async def web_create_enroll_code(
    child_id: int,
    request: Request,
    body: WebChildEnrollCodeOptions | None = Body(default=None),
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    require_parent_or_admin(current_parent)
    verify_child_ownership(child_id, current_parent)
    code = _generate_enroll_code_str()
    now = int(time.time())
    expires_at = now + 600  # 10 phút
    client_ip = request.client.host if request.client else "unknown"
    disp_name = str(body.device_display_name or "").strip() or None if body is not None else None

    with get_connection() as conn:
        conn.execute(
            "INSERT INTO enroll_codes (code, child_id, expires_at, used, device_display_name) VALUES (?, ?, ?, 0, ?)",
            (code, child_id, expires_at, disp_name),
        )
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'CREATE_ENROLL_CODE', ?, NULL, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                child_id,
                client_ip,
                json.dumps({"code": code, "expires_at": expires_at, "device_display_name": disp_name}, ensure_ascii=False),
                now,
            ),
        )

    return {"code": code, "child_id": child_id, "device_display_name": disp_name or "", "expires_at": expires_at}


@app.get("/api/v1/web/children/{child_id}/devices")
async def web_list_devices(
    child_id: int,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    verify_child_ownership(child_id, current_parent)
    now = int(time.time())
    with get_connection() as conn:
        crow = conn.execute("SELECT name FROM children WHERE child_id = ?", (child_id,)).fetchone()
        child_name = str(crow["name"]) if crow is not None else ""
        rows = conn.execute(
            """
            SELECT device_id, child_id, device_name, display_name, os_version, agent_version,
                   status, last_heartbeat_at, last_agent_status, quota_used_sec,
                   tray_ui_alive, fail_open_active, pause_until, created_at
            FROM devices
            WHERE child_id = ?
            ORDER BY created_at DESC
            """,
            (child_id,),
        ).fetchall()
    devices_out = []
    for r in rows:
        item = dict(r)
        hostname = str(item.get("device_name") or "")
        eff_name = _effective_device_name(hostname, item.get("display_name"), item["device_id"])
        p_until = _active_pause_until(item.get("pause_until"), now)
        item["hostname"] = hostname
        item["display_name"] = eff_name
        item["device_name"] = eff_name
        item["child_name"] = child_name
        item["pause_until"] = p_until
        item["pause_active"] = p_until > now
        item["pause_remaining_sec"] = max(0, p_until - now) if p_until > now else 0
        devices_out.append(item)
    return {"devices": devices_out}


@app.patch("/api/v1/web/devices/{device_id}")
@app.put("/api/v1/web/devices/{device_id}")
async def web_update_device(
    device_id: str,
    body: WebUpdateDeviceRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Đặt/đổi tên gợi nhớ cho thiết bị (display_name, trống -> fallback hostname), chống IDOR, ghi audit & đẩy SYNC_POLICY/WS."""
    require_parent_or_admin(current_parent)
    new_disp = body.display_name.strip() or None
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT d.device_id, d.child_id, d.device_name, d.display_name, d.status, c.parent_id
            FROM devices d
            JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            """,
            (device_id,),
        ).fetchone()
        if row is None or (current_parent["role"] != "admin" and row["parent_id"] != current_parent["parent_id"]):
            raise HTTPException(
                status_code=403,
                detail={"error_code": "DEVICE_ACCESS_DENIED", "message": "Access denied for this device"},
            )
        old_eff = _effective_device_name(row["device_name"], row["display_name"], device_id)
        new_eff = _effective_device_name(row["device_name"], new_disp, device_id)
        conn.execute("UPDATE devices SET display_name = ? WHERE device_id = ?", (new_disp, device_id))
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'UPDATE_DEVICE', ?, ?, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                int(row["child_id"]),
                client_ip,
                json.dumps({"device_id": device_id, "display_name": old_eff}, ensure_ascii=False),
                json.dumps({"device_id": device_id, "display_name": new_eff}, ensure_ascii=False),
                now,
            ),
        )
        pol_row = conn.execute(
            "SELECT policy_version FROM policies WHERE child_id = ? ORDER BY policy_version DESC LIMIT 1",
            (int(row["child_id"]),),
        ).fetchone()
        latest_ver = int(pol_row["policy_version"]) if pol_row else 1

    if row["status"] == "ACTIVE":
        await dispatch_command(device_id, "SYNC_POLICY", {"latest_policy_version": latest_ver, "device_display_name": new_eff})

    await push_parent_event(
        event="device_updated",
        category="activity",
        parent_id=int(row["parent_id"]),
        child_id=int(row["child_id"]),
        device_id=device_id,
        title="Đã đổi tên thiết bị",
        message=f"Thiết bị \"{old_eff}\" đã đổi tên thành \"{new_eff}\".",
        data={"device_id": device_id, "display_name": new_eff, "hostname": row["device_name"]},
        ts=now,
    )
    return {
        "ok": True,
        "device_id": device_id,
        "child_id": int(row["child_id"]),
        "hostname": row["device_name"],
        "display_name": new_eff,
        "device_name": new_eff,
    }


@app.post("/api/v1/web/devices/{device_id}/pause")
async def web_pause_device(
    device_id: str,
    request: Request,
    body: WebPauseDeviceRequest | None = Body(default=None),
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Bật chế độ Tạm nghỉ (mặc định 2 giờ = 120 phút): lưu pause_until, ghi audit_logs, đẩy lệnh PAUSE xuống Agent."""
    require_parent_or_admin(current_parent)
    duration_min = int(body.duration_min) if body is not None else 120
    now = int(time.time())
    pause_until = now + (duration_min * 60)
    client_ip = request.client.host if request.client else "unknown"

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT d.device_id, d.child_id, d.device_name, d.display_name, d.status, d.pause_until, c.parent_id
            FROM devices d
            JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            """,
            (device_id,),
        ).fetchone()
        if row is None or (current_parent["role"] != "admin" and row["parent_id"] != current_parent["parent_id"]):
            raise HTTPException(
                status_code=403,
                detail={"error_code": "DEVICE_ACCESS_DENIED", "message": "Access denied for this device"},
            )
        if row["status"] == "REVOKED":
            raise HTTPException(
                status_code=409,
                detail={"error_code": "DEVICE_REVOKED", "message": "Thiết bị đã bị thu hồi"},
            )
        eff_name = _effective_device_name(row["device_name"], row["display_name"], device_id)
        old_pause = _active_pause_until(row["pause_until"], now)
        conn.execute("UPDATE devices SET pause_until = ? WHERE device_id = ?", (pause_until, device_id))
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'START_PAUSE', ?, ?, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                int(row["child_id"]),
                client_ip,
                json.dumps({"device_id": device_id, "pause_until": old_pause}, ensure_ascii=False),
                json.dumps({"device_id": device_id, "device_name": eff_name, "duration_min": duration_min, "pause_until": pause_until}, ensure_ascii=False),
                now,
            ),
        )

    cmd_res = await dispatch_command(
        device_id,
        "PAUSE",
        {"pause_until": pause_until, "duration_min": duration_min},
    )
    await push_parent_event(
        event="device_paused",
        category="activity",
        parent_id=int(row["parent_id"]),
        child_id=int(row["child_id"]),
        device_id=device_id,
        title="Đã bật chế độ tạm nghỉ",
        message=f"Thiết bị {eff_name} tạm ngưng kiểm soát trong {duration_min} phút.",
        data={"device_id": device_id, "device_name": eff_name, "duration_min": duration_min, "pause_until": pause_until},
        ts=now,
    )
    return {
        "ok": True,
        "device_id": device_id,
        "duration_min": duration_min,
        "pause_until": pause_until,
        "pause_active": True,
        **cmd_res,
    }


@app.post("/api/v1/web/devices/{device_id}/resume")
async def web_resume_device(
    device_id: str,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Kết thúc chế độ Tạm nghỉ sớm: đặt pause_until=0, ghi audit_logs, đẩy lệnh RESUME xuống Agent."""
    require_parent_or_admin(current_parent)
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT d.device_id, d.child_id, d.device_name, d.display_name, d.status, d.pause_until, c.parent_id
            FROM devices d
            JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            """,
            (device_id,),
        ).fetchone()
        if row is None or (current_parent["role"] != "admin" and row["parent_id"] != current_parent["parent_id"]):
            raise HTTPException(
                status_code=403,
                detail={"error_code": "DEVICE_ACCESS_DENIED", "message": "Access denied for this device"},
            )
        if row["status"] == "REVOKED":
            raise HTTPException(
                status_code=409,
                detail={"error_code": "DEVICE_REVOKED", "message": "Thiết bị đã bị thu hồi, không thể tiếp tục."},
            )
        eff_name = _effective_device_name(row["device_name"], row["display_name"], device_id)
        old_pause = int(row["pause_until"] or 0)
        conn.execute("UPDATE devices SET pause_until = 0 WHERE device_id = ?", (device_id,))
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'END_PAUSE', ?, ?, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                int(row["child_id"]),
                client_ip,
                json.dumps({"device_id": device_id, "pause_until": old_pause}, ensure_ascii=False),
                json.dumps({"device_id": device_id, "device_name": eff_name, "pause_until": 0}, ensure_ascii=False),
                now,
            ),
        )

    cmd_res = await dispatch_command(device_id, "RESUME", {"pause_until": 0})
    await push_parent_event(
        event="device_resumed",
        category="activity",
        parent_id=int(row["parent_id"]),
        child_id=int(row["child_id"]),
        device_id=device_id,
        title="Đã kết thúc chế độ tạm nghỉ",
        message=f"Thiết bị {eff_name} đã bật lại toàn bộ kiểm soát.",
        data={"device_id": device_id, "device_name": eff_name, "pause_until": 0},
        ts=now,
    )
    return {
        "ok": True,
        "device_id": device_id,
        "pause_until": 0,
        "pause_active": False,
        **cmd_res,
    }


# --- Nhiệm vụ thưởng giờ 2 chiều (F1 Bonus) ---
@app.get("/api/v1/web/children/{child_id}/tasks")
async def web_list_reward_tasks(
    child_id: int,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    verify_child_ownership(child_id, current_parent)
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT task_id, child_id, title, reward_min, status, created_at, child_done_at, completed_at
            FROM reward_tasks
            WHERE child_id = ?
            ORDER BY CASE
                WHEN status = 'CHILD_DONE' THEN 0
                WHEN status = 'PENDING' THEN 1
                ELSE 2
            END, created_at DESC, task_id DESC
            """,
            (child_id,),
        ).fetchall()
    return {"child_id": child_id, "tasks": [dict(r) for r in rows]}


@app.post("/api/v1/web/children/{child_id}/tasks")
async def web_create_reward_task(
    child_id: int,
    body: WebCreateTaskRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    require_parent_or_admin(current_parent)
    verify_child_ownership(child_id, current_parent)
    title = body.title.strip()
    if not title:
        raise HTTPException(
            status_code=422,
            detail={"error_code": "INVALID_TASK_TITLE", "message": "Tên nhiệm vụ không được để trống"},
        )
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO reward_tasks (child_id, title, reward_min, status, created_at, child_done_at, completed_at)
            VALUES (?, ?, ?, 'PENDING', ?, NULL, NULL)
            """,
            (child_id, title, int(body.reward_min), now),
        )
        task_id = int(cur.lastrowid)
        active_devices = [
            str(r["device_id"])
            for r in conn.execute(
                "SELECT device_id FROM devices WHERE child_id = ? AND status = 'ACTIVE'",
                (child_id,),
            ).fetchall()
        ]
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'CREATE_REWARD_TASK', ?, NULL, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                child_id,
                client_ip,
                json.dumps({"task_id": task_id, "title": title, "reward_min": int(body.reward_min)}, ensure_ascii=False),
                now,
            ),
        )

    # Đẩy ngay thông báo nhiệm vụ mới xuống các thiết bị ACTIVE của bé qua WS/Heartbeat
    task_msg = f"Ba mẹ vừa giao nhiệm vụ mới: \"{title}\" (+{int(body.reward_min)} phút thưởng)."
    for did in active_devices:
        await dispatch_command(
            did,
            "REWARD_TASK_CREATED",
            {
                "task_id": task_id,
                "title": title,
                "reward_min": int(body.reward_min),
                "status": "PENDING",
                "message": task_msg,
            },
        )

    await push_parent_event(
        event="reward_task_created",
        category="activity",
        child_id=child_id,
        title="Đã tạo nhiệm vụ thưởng giờ",
        message=f"Nhiệm vụ \"{title}\" (+{int(body.reward_min)} phút).",
        data={"task_id": task_id, "title": title, "reward_min": int(body.reward_min), "silent": True},
        ts=now,
    )
    return {
        "task_id": task_id,
        "child_id": child_id,
        "title": title,
        "reward_min": int(body.reward_min),
        "status": "PENDING",
        "created_at": now,
        "child_done_at": None,
        "completed_at": None,
    }


@app.post("/api/v1/web/tasks/{task_id}/complete")
async def web_complete_reward_task(
    task_id: int,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Đánh dấu hoàn thành nhiệm vụ (từ PENDING hoặc CHILD_DONE), tự động phát ADD_TIME tới mọi thiết bị ACTIVE."""
    require_parent_or_admin(current_parent)
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"

    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """
            SELECT t.task_id, t.child_id, t.title, t.reward_min, t.status, c.parent_id, c.name AS child_name
            FROM reward_tasks t
            JOIN children c ON t.child_id = c.child_id
            WHERE t.task_id = ?
            """,
            (task_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=404,
                detail={"error_code": "TASK_NOT_FOUND", "message": "Không tìm thấy nhiệm vụ"},
            )
        child_id = int(row["child_id"])
        if current_parent["role"] != "admin" and int(row["parent_id"]) != int(current_parent["parent_id"]):
            raise HTTPException(
                status_code=403,
                detail={"error_code": "FORBIDDEN_CHILD", "message": "Bạn không có quyền truy cập hồ sơ trẻ này"},
            )
        old_status = str(row["status"] or "PENDING").upper()
        if old_status == "COMPLETED":
            raise HTTPException(
                status_code=409,
                detail={"error_code": "ALREADY_DONE", "message": "Nhiệm vụ này đã được hoàn thành và thưởng giờ"},
            )
        title = str(row["title"])
        reward_min = int(row["reward_min"])
        child_name = str(row["child_name"] or "")
        upd = conn.execute(
            "UPDATE reward_tasks SET status = 'COMPLETED', completed_at = ? WHERE task_id = ? AND status != 'COMPLETED'",
            (now, task_id),
        )
        if upd.rowcount != 1:
            raise HTTPException(
                status_code=409,
                detail={"error_code": "ALREADY_DONE", "message": "Nhiệm vụ này đã được hoàn thành và thưởng giờ"},
            )
        active_devices = [
            str(r["device_id"])
            for r in conn.execute(
                "SELECT device_id FROM devices WHERE child_id = ? AND status = 'ACTIVE'",
                (child_id,),
            ).fetchall()
        ]
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'COMPLETE_REWARD_TASK', ?, ?, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                child_id,
                client_ip,
                json.dumps({"task_id": task_id, "status": old_status}, ensure_ascii=False),
                json.dumps(
                    {
                        "task_id": task_id,
                        "title": title,
                        "reward_min": reward_min,
                        "status": "COMPLETED",
                        "devices": active_devices,
                    },
                    ensure_ascii=False,
                ),
                now,
            ),
        )

    dispatched: list[dict[str, Any]] = []
    reward_msg = f"Chúc mừng! Em được thưởng +{reward_min} phút vì hoàn thành nhiệm vụ: {title}"
    for did in active_devices:
        res = await dispatch_command(
            did,
            "ADD_TIME",
            {
                "minutes": reward_min,
                "reason": "reward_task",
                "task_id": task_id,
                "task_title": title,
                "message": reward_msg,
            },
        )
        dispatched.append({"device_id": did, **res})

    await push_parent_event(
        event="reward_task_completed",
        category="activity",
        parent_id=int(row["parent_id"]),
        child_id=child_id,
        title=f"Đã thưởng +{reward_min} phút cho {child_name or 'bé'}",
        message=f"Hoàn thành nhiệm vụ \"{title}\" — đã cộng +{reward_min} phút.",
        data={
            "task_id": task_id,
            "title": title,
            "reward_min": reward_min,
            "dispatched_count": len(dispatched),
        },
        ts=now,
    )
    return {
        "task_id": task_id,
        "child_id": child_id,
        "title": title,
        "reward_min": reward_min,
        "status": "COMPLETED",
        "completed_at": now,
        "dispatched_commands": dispatched,
    }


@app.get("/api/v1/web/children/{child_id}/apps")
async def web_list_child_apps(
    child_id: int,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Lấy danh sách ứng dụng thân thiện đang mở / vừa dùng trên máy con kèm trạng thái đang bị chặn."""
    verify_child_ownership(child_id, current_parent)
    with get_connection() as conn:
        pol_row = conn.execute(
            "SELECT policy_json FROM policies WHERE child_id = ? ORDER BY policy_version DESC LIMIT 1",
            (child_id,),
        ).fetchone()
        app_rows = conn.execute(
            """
            SELECT a.exe_name, a.display_name, a.is_running, a.last_seen_at, a.device_id
            FROM device_apps a
            JOIN devices d ON a.device_id = d.device_id
            WHERE a.child_id = ? AND d.status = 'ACTIVE'
            ORDER BY a.is_running DESC, a.last_seen_at DESC
            """,
            (child_id,),
        ).fetchall()

    blocked_names: set[str] = set()
    blocked_display_map: dict[str, str] = {}
    if pol_row is not None:
        try:
            pol_data = json.loads(pol_row["policy_json"])
            for item in (pol_data.get("app_control") or {}).get("blocked_apps") or []:
                if isinstance(item, dict):
                    nm = str(item.get("name") or item.get("exe_name") or "").strip().lower()
                    if nm:
                        blocked_names.add(nm)
                        if item.get("display_name"):
                            blocked_display_map[nm] = str(item["display_name"]).strip()
                elif isinstance(item, str) and item.strip():
                    blocked_names.add(item.strip().lower())
        except Exception:
            pass

    merged: dict[str, dict[str, Any]] = {}
    for r in app_rows:
        exe = str(r["exe_name"]).strip().lower()
        if not exe:
            continue
        existing = merged.get(exe)
        if existing is None:
            merged[exe] = {
                "exe_name": exe,
                "display_name": str(r["display_name"] or exe).strip(),
                "is_running": bool(r["is_running"]),
                "last_seen_at": int(r["last_seen_at"] or 0),
                "blocked": exe in blocked_names,
                "manual": False,
            }
        else:
            existing["is_running"] = existing["is_running"] or bool(r["is_running"])
            existing["last_seen_at"] = max(existing["last_seen_at"], int(r["last_seen_at"] or 0))

    for exe in sorted(blocked_names):
        if exe not in merged:
            friendly_fallback = blocked_display_map.get(exe) or (
                exe[:-4] if exe.endswith(".exe") else exe
            ).replace("_", " ").replace("-", " ").title()
            merged[exe] = {
                "exe_name": exe,
                "display_name": friendly_fallback,
                "is_running": False,
                "last_seen_at": 0,
                "blocked": True,
                "manual": True,
            }

    apps_list = sorted(
        merged.values(),
        key=lambda x: (not x["is_running"], not x["blocked"], -x["last_seen_at"], x["display_name"].lower()),
    )
    return {"child_id": child_id, "apps": apps_list}


@app.post("/api/v1/web/children/{child_id}/apps/refresh")
async def web_refresh_child_apps(
    child_id: int,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Phụ huynh yêu cầu máy con gửi ngay danh sách ứng dụng đang chạy mới nhất."""
    require_parent_or_admin(current_parent)
    verify_child_ownership(child_id, current_parent)
    with get_connection() as conn:
        active_devices = [
            str(r["device_id"])
            for r in conn.execute(
                "SELECT device_id FROM devices WHERE child_id = ? AND status = 'ACTIVE'",
                (child_id,),
            ).fetchall()
        ]
    dispatched = []
    for did in active_devices:
        res = await dispatch_command(did, "REFRESH_APPS", {})
        dispatched.append({"device_id": did, **res})
    return {"ok": True, "dispatched_count": len(dispatched), "dispatched_commands": dispatched}


def _fetch_active_device_ids_for_child(child_id: int) -> list[str]:
    with get_connection() as conn:
        return [
            str(r["device_id"])
            for r in conn.execute(
                "SELECT device_id FROM devices WHERE child_id = ? AND status = 'ACTIVE'",
                (child_id,),
            ).fetchall()
        ]


def _count_acked_commands(cmd_ids: list[int]) -> int:
    if not cmd_ids:
        return 0
    placeholders = ",".join("?" for _ in cmd_ids)
    with get_connection() as conn:
        done_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM commands WHERE command_id IN ({placeholders}) AND status != 'PENDING'",
            tuple(cmd_ids),
        ).fetchone()
        return int(done_row["cnt"]) if done_row else 0


@app.post("/api/v1/web/children/{child_id}/refresh")
async def web_refresh_child_telemetry(
    child_id: int,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """
    Phụ huynh chủ động bấm 'Cập nhật' ở tab Báo cáo:
    - Gửi lệnh REFRESH_STATUS tới các thiết bị đang trực tuyến của bé để đẩy trạng thái + hàng đợi sự kiện ngay.
    - Chờ bất đồng bộ (asyncio.Event + asyncio.to_thread, không block event loop) tối đa 1.8 giây để nhận ACK.
    """
    require_parent_or_admin(current_parent)
    verify_child_ownership(child_id, current_parent)
    active_devices = await asyncio.to_thread(_fetch_active_device_ids_for_child, child_id)

    online_devices = [did for did in active_devices if ws_manager.is_online(did)]
    dispatched: list[dict[str, Any]] = []
    ws_cmd_ids: list[int] = []
    waiters: list[tuple[int, asyncio.Event]] = []
    try:
        for did in online_devices:
            res = await dispatch_command(did, "REFRESH_STATUS", {"requested_by": "parent_refresh"})
            dispatched.append({"device_id": did, **res})
            if res.get("delivered_ws") and res.get("command_id"):
                cid_int = int(res["command_id"])
                ws_cmd_ids.append(cid_int)
                waiters.append((cid_int, ws_manager.register_command_waiter(cid_int)))

        acked_count = 0
        if ws_cmd_ids:
            acked_count = await asyncio.to_thread(_count_acked_commands, ws_cmd_ids)
            if acked_count < len(ws_cmd_ids):
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*(ev.wait() for _, ev in waiters)),
                        timeout=1.8,
                    )
                except asyncio.TimeoutError:
                    pass
                acked_count = await asyncio.to_thread(_count_acked_commands, ws_cmd_ids)
    finally:
        for cid_int, ev in waiters:
            ws_manager.unregister_command_waiter(cid_int, ev)

    return {
        "ok": True,
        "child_id": child_id,
        "active_devices": len(active_devices),
        "online_devices": len(online_devices),
        "dispatched_count": len(dispatched),
        "acked_count": acked_count,
        "synced": bool(ws_cmd_ids and acked_count > 0),
    }


@app.delete("/api/v1/web/tasks/{task_id}")
async def web_delete_reward_task(
    task_id: int,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    require_parent_or_admin(current_parent)
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT t.task_id, t.child_id, t.title, t.reward_min, t.status, c.parent_id
            FROM reward_tasks t
            JOIN children c ON t.child_id = c.child_id
            WHERE t.task_id = ?
            """,
            (task_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=404,
                detail={"error_code": "TASK_NOT_FOUND", "message": "Không tìm thấy nhiệm vụ"},
            )
        child_id = int(row["child_id"])
        verify_child_ownership(child_id, current_parent)
        conn.execute("DELETE FROM reward_tasks WHERE task_id = ?", (task_id,))
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'DELETE_REWARD_TASK', ?, ?, NULL, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                child_id,
                client_ip,
                json.dumps({"task_id": task_id, "title": row["title"], "reward_min": int(row["reward_min"]), "status": row["status"]}, ensure_ascii=False),
                now,
            ),
        )

    await push_parent_event(
        event="reward_task_deleted",
        category="activity",
        parent_id=int(row["parent_id"]),
        child_id=child_id,
        title="Đã xóa nhiệm vụ thưởng giờ",
        message=f"Đã xóa nhiệm vụ \"{row['title']}\".",
        data={"task_id": task_id},
        ts=now,
    )
    return {"ok": True, "task_id": task_id}


@app.post("/api/v1/web/devices/{device_id}/revoke")
async def web_revoke_device(
    device_id: str,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    require_parent_or_admin(current_parent)
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT d.device_id, d.child_id, d.status, c.parent_id
            FROM devices d
            JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            """,
            (device_id,),
        ).fetchone()
        if row is None or (current_parent["role"] != "admin" and row["parent_id"] != current_parent["parent_id"]):
            raise HTTPException(
                status_code=403,
                detail={"error_code": "DEVICE_ACCESS_DENIED", "message": "Access denied for this device"},
            )

        now = int(time.time())
        client_ip = request.client.host if request.client else "unknown"
        conn.execute("UPDATE devices SET status = 'REVOKED' WHERE device_id = ?", (device_id,))
        conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE device_id = ?", (device_id,))
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'REVOKE_DEVICE', ?, ?, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                int(row["child_id"]),
                client_ip,
                json.dumps({"device_id": device_id, "status": row["status"]}),
                json.dumps({"device_id": device_id, "status": "REVOKED"}),
                now,
            ),
        )

    # Đóng ngay phiên WebSocket đang online của thiết bị bị thu hồi với mã chuẩn 4003
    await ws_manager.close_device(device_id, code=4003)

    return {"ok": True, "device_id": device_id, "status": "REVOKED"}


@app.get("/api/v1/web/children/{child_id}/policy")
async def web_get_policy(
    child_id: int,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    verify_child_ownership(child_id, current_parent)
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT policy_id, child_id, policy_version, policy_json, updated_at
            FROM policies
            WHERE child_id = ?
            ORDER BY policy_version DESC LIMIT 1
            """,
            (child_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "POLICY_NOT_FOUND", "message": "No policy configured for child"},
        )
    return {
        "policy_id": int(row["policy_id"]),
        "child_id": int(row["child_id"]),
        "policy_version": int(row["policy_version"]),
        "updated_at": int(row["updated_at"]),
        **json.loads(row["policy_json"]),
    }


@app.put("/api/v1/web/children/{child_id}/policy")
async def web_update_policy(
    child_id: int,
    body: WebPolicyUpdateRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    require_parent_or_admin(current_parent)
    verify_child_ownership(child_id, current_parent)

    # Kiểm tra cấu trúc hợp lệ của weekly_schedule (7x48 giá trị 0/1) và daily_quota_min
    if body.weekly_schedule is not None:
        valid_sched = (
            len(body.weekly_schedule) == 7
            and all(
                isinstance(row, list)
                and len(row) == 48
                and all(not isinstance(cell, bool) and cell in (0, 1) for cell in row)
                for row in body.weekly_schedule
            )
        )
        if not valid_sched:
            raise HTTPException(
                status_code=422,
                detail={
                    "error_code": "INVALID_SCHEDULE",
                    "message": "weekly_schedule phải là mảng 7x48 gồm các số nguyên 0 hoặc 1",
                },
            )
    if body.daily_quota_min is not None:
        for k in ("weekday", "weekend"):
            if k in body.daily_quota_min:
                val = body.daily_quota_min[k]
                if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 1440:
                    raise HTTPException(
                        status_code=422,
                        detail={
                            "error_code": "INVALID_QUOTA",
                            "message": f"daily_quota_min.{k} phải nằm trong khoảng 0..1440 phút",
                        },
                    )
    if body.offline_fail_open_days is not None:
        if (
            isinstance(body.offline_fail_open_days, bool)
            or not isinstance(body.offline_fail_open_days, int)
            or body.offline_fail_open_days < 1
            or body.offline_fail_open_days > 30
        ):
            raise HTTPException(
                status_code=422,
                detail={
                    "error_code": "INVALID_OFFLINE_FAIL_OPEN_DAYS",
                    "message": "Số ngày dự phòng ngoại tuyến (offline_fail_open_days) phải từ 1 đến 30 ngày.",
                },
            )
    if body.app_control is not None and "mode" in body.app_control:
        raw_mode = str(body.app_control.get("mode") or "").strip().upper()
        if raw_mode == "BLACKLIST":
            raw_mode = "BLOCKLIST"
        if raw_mode not in ("BLOCKLIST", "ALLOWLIST"):
            raise HTTPException(
                status_code=422,
                detail={
                    "error_code": "INVALID_APP_CONTROL_MODE",
                    "message": "app_control.mode phải là BLOCKLIST hoặc ALLOWLIST",
                },
            )
        body.app_control["mode"] = raw_mode

    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT policy_id, policy_version, policy_json
            FROM policies
            WHERE child_id = ?
            ORDER BY policy_version DESC LIMIT 1
            """,
            (child_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=404,
                detail={"error_code": "POLICY_NOT_FOUND", "message": "No policy configured for child"},
            )

        current_version = int(row["policy_version"])
        if body.expected_version is not None and current_version != body.expected_version:
            raise HTTPException(
                status_code=409,
                detail={
                    "error_code": "POLICY_VERSION_CONFLICT",
                    "message": f"Policy version conflict: expected {body.expected_version}, current is {current_version}",
                },
            )

        old_body = json.loads(row["policy_json"])
        updates = body.model_dump(exclude_none=True, exclude={"expected_version"})
        new_body = _deep_merge(old_body, updates)
        new_version = current_version + 1

        cursor = conn.execute(
            """
            INSERT INTO policies (child_id, policy_version, policy_json, updated_at)
            VALUES (?, ?, ?, ?)
            """,
            (child_id, new_version, json.dumps(new_body, ensure_ascii=False), now),
        )
        new_policy_id = cursor.lastrowid
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'UPDATE_POLICY', ?, ?, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                child_id,
                client_ip,
                json.dumps({"policy_version": int(row["policy_version"]), **old_body}, ensure_ascii=False),
                json.dumps({"policy_version": new_version, **new_body}, ensure_ascii=False),
                now,
            ),
        )
        active_devices = [
            r["device_id"]
            for r in conn.execute(
                "SELECT device_id FROM devices WHERE child_id = ? AND status = 'ACTIVE'",
                (child_id,),
            ).fetchall()
        ]

    # Chủ động đẩy lệnh SYNC_POLICY qua Dual Delivery tới mọi thiết bị ACTIVE của trẻ
    for did in active_devices:
        await dispatch_command(did, "SYNC_POLICY", {"latest_policy_version": new_version})

    return {
        "policy_id": int(new_policy_id),
        "child_id": child_id,
        "policy_version": new_version,
        "updated_at": now,
        **new_body,
    }


@app.post("/api/v1/web/devices/{device_id}/command")
async def web_dispatch_command(
    device_id: str,
    body: WebCommandRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    require_parent_or_admin(current_parent)
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT d.device_id, d.child_id, d.status, c.parent_id
            FROM devices d
            JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            """,
            (device_id,),
        ).fetchone()
    if row is None or (current_parent["role"] != "admin" and row["parent_id"] != current_parent["parent_id"]):
        raise HTTPException(
            status_code=403,
            detail={"error_code": "DEVICE_ACCESS_DENIED", "message": "Access denied for this device"},
        )
    if row["status"] == "REVOKED":
        raise HTTPException(
            status_code=409,
            detail={"error_code": "DEVICE_REVOKED", "message": "Thiết bị đã bị thu hồi, không thể gửi lệnh."},
        )

    now = int(time.time())
    cmd_payload = dict(body.payload)
    if body.type == "PAUSE":
        dur = max(1, min(240, int(cmd_payload.get("duration_min") or 120)))
        p_until = int(cmd_payload.get("pause_until") or (now + dur * 60))
        cmd_payload["duration_min"] = dur
        cmd_payload["pause_until"] = p_until
        with get_connection() as conn:
            conn.execute("UPDATE devices SET pause_until = ? WHERE device_id = ?", (p_until, device_id))
    elif body.type == "RESUME":
        cmd_payload["pause_until"] = 0
        with get_connection() as conn:
            conn.execute("UPDATE devices SET pause_until = 0 WHERE device_id = ?", (device_id,))

    result = await dispatch_command(device_id, body.type, cmd_payload)
    client_ip = request.client.host if request.client else "unknown"
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'DISPATCH_COMMAND', ?, NULL, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                int(row["child_id"]),
                client_ip,
                json.dumps({"device_id": device_id, "type": body.type, "payload": cmd_payload}, ensure_ascii=False),
                now,
            ),
        )
    if body.type == "ADD_TIME":
        try:
            add_mins = int(round(float(cmd_payload.get("minutes") or cmd_payload.get("extra_minutes") or 15)))
        except (TypeError, ValueError):
            add_mins = 15
        await push_parent_event(
            event="quota_updated",
            category="activity",
            parent_id=int(row["parent_id"]),
            child_id=int(row["child_id"]),
            device_id=device_id,
            title=f"Đã cộng thêm {add_mins} phút",
            message="",
            data={"silent": True, "minutes": add_mins, "source": "quick_command"},
            ts=now,
        )
    return result


@app.get("/api/v1/web/devices/{device_id}/commands")
async def web_list_device_commands(
    device_id: str,
    limit: int = 50,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Đọc danh sách lệnh và trạng thái ACK (PENDING / EXECUTED / FAILED) cho Parent UI."""
    limit = max(1, min(limit, 200))
    with get_connection() as conn:
        dev_row = conn.execute(
            "SELECT device_id, child_id FROM devices WHERE device_id = ?",
            (device_id,),
        ).fetchone()
        if dev_row is None:
            raise HTTPException(
                status_code=403,
                detail={"error_code": "DEVICE_ACCESS_DENIED", "message": "Access denied for this device"},
            )
        verify_child_ownership(int(dev_row["child_id"]), current_parent)
        cmd_rows = conn.execute(
            """
            SELECT command_id, device_id, type, payload_json, status, issued_at, executed_at, detail
            FROM commands
            WHERE device_id = ?
            ORDER BY command_id DESC
            LIMIT ?
            """,
            (device_id, limit),
        ).fetchall()

    commands = [
        {
            "command_id": int(r["command_id"]),
            "device_id": r["device_id"],
            "type": r["type"],
            "payload": json.loads(r["payload_json"]),
            "status": r["status"],
            "issued_at": int(r["issued_at"]),
            "executed_at": int(r["executed_at"]) if r["executed_at"] is not None else None,
            "detail": r["detail"] or "",
        }
        for r in cmd_rows
    ]
    return {"device_id": device_id, "commands": commands}


def _parse_unlock_request_subject(subject: str, duration_sec: int) -> tuple[str | None, int, str]:
    """
    Tách thông tin từ subject của sự kiện unlock_request:
    - Định dạng Agent v2 có lý do: '{client_request_id}:{minutes}m:{reason}'
    - Định dạng Agent v2 không lý do: '{client_request_id}:{minutes}m'
    - Dự phòng chuỗi thường: dùng duration_sec (hoặc mặc định 15 phút) và nguyên văn subject.
    """
    parts = subject.split(":", 2)
    if len(parts) >= 2 and parts[1].endswith("m") and parts[1][:-1].isdigit():
        reason_text = parts[2] if len(parts) == 3 else ""
        return parts[0] or None, max(1, int(parts[1][:-1])), reason_text
    fallback_min = max(1, duration_sec // 60) if duration_sec > 0 else 15
    return None, fallback_min, subject


@app.get("/api/v1/web/children/{child_id}/unlock-requests")
async def web_list_unlock_requests(
    child_id: int,
    limit: int = 50,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Lấy danh sách yêu cầu xin thêm giờ kèm trạng thái vòng đời (PENDING / APPROVED / REJECTED)."""
    verify_child_ownership(child_id, current_parent)
    limit = max(1, min(limit, 200))
    with get_connection() as conn:
        crow = conn.execute("SELECT name FROM children WHERE child_id = ?", (child_id,)).fetchone()
        child_name = str(crow["name"]) if crow is not None else ""
        rows = conn.execute(
            """
            SELECT e.id AS request_id, e.ts, e.device_id, e.subject, e.duration_sec, e.policy_id,
                   d.status AS decision_status, d.granted_minutes, d.decided_by, d.decided_at,
                   d.command_id, d.note,
                   dev.device_name AS raw_device_name, dev.display_name AS raw_display_name
            FROM events e
            LEFT JOIN unlock_request_decisions d ON e.id = d.event_id
            LEFT JOIN devices dev ON e.device_id = dev.device_id
            WHERE e.child_id = ? AND e.type = 'unlock_request'
            ORDER BY e.ts DESC, e.id DESC
            LIMIT ?
            """,
            (child_id, limit),
        ).fetchall()

    items = []
    for r in rows:
        client_req_id, req_minutes, reason = _parse_unlock_request_subject(r["subject"], int(r["duration_sec"]))
        eff_dev_name = _effective_device_name(r["raw_device_name"], r["raw_display_name"], r["device_id"])
        items.append(
            {
                "request_id": int(r["request_id"]),
                "client_request_id": client_req_id,
                "device_id": r["device_id"],
                "device_name": eff_dev_name,
                "display_name": eff_dev_name,
                "child_name": child_name,
                "ts": int(r["ts"]),
                "requested_minutes": req_minutes,
                "reason": reason,
                "status": r["decision_status"] or "PENDING",
                "granted_minutes": int(r["granted_minutes"]) if r["granted_minutes"] is not None else 0,
                "decided_by": int(r["decided_by"]) if r["decided_by"] is not None else None,
                "decided_at": int(r["decided_at"]) if r["decided_at"] is not None else None,
                "command_id": int(r["command_id"]) if r["command_id"] is not None else None,
                "note": r["note"] or "",
            }
        )
    return {"child_id": child_id, "child_name": child_name, "unlock_requests": items}


@app.post("/api/v1/web/unlock-requests/{request_id}/decision")
async def web_decide_unlock_request(
    request_id: int,
    body: WebUnlockDecisionRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Phụ huynh duyệt/từ chối yêu cầu xin thêm giờ (chống duyệt trùng 409 ALREADY_DONE; duyệt tự bắn ADD_TIME)."""
    require_parent_or_admin(current_parent)
    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        ev = conn.execute(
            """
            SELECT e.id, e.child_id, e.device_id, e.subject, e.duration_sec, c.parent_id
            FROM events e
            JOIN children c ON e.child_id = c.child_id
            WHERE e.id = ? AND e.type = 'unlock_request'
            """,
            (request_id,),
        ).fetchone()
        if ev is None:
            raise HTTPException(
                status_code=404,
                detail={"error_code": "REQUEST_NOT_FOUND", "message": "Unlock request not found"},
            )
        child_id = int(ev["child_id"])
        if current_parent["role"] != "admin" and int(ev["parent_id"]) != int(current_parent["parent_id"]):
            raise HTTPException(
                status_code=403,
                detail={"error_code": "FORBIDDEN_CHILD", "message": "Bạn không có quyền truy cập hồ sơ trẻ này"},
            )

        existing = conn.execute(
            "SELECT status FROM unlock_request_decisions WHERE event_id = ?",
            (request_id,),
        ).fetchone()
        if existing is not None:
            raise HTTPException(
                status_code=409,
                detail={"error_code": "ALREADY_DONE", "message": f"Request already {existing['status']}"},
            )

        now = int(time.time())
        status = "APPROVED" if body.approve else "REJECTED"
        req_minutes_val = body.minutes if body.minutes is not None else (body.granted_minutes if body.granted_minutes is not None and body.granted_minutes > 0 else 15)
        granted_minutes = int(req_minutes_val) if body.approve else 0
        try:
            conn.execute(
                """
                INSERT INTO unlock_request_decisions (
                    event_id, child_id, device_id, status, granted_minutes,
                    decided_by, decided_at, command_id, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    request_id,
                    child_id,
                    ev["device_id"],
                    status,
                    granted_minutes,
                    int(current_parent["parent_id"]),
                    now,
                    body.note.strip(),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(
                status_code=409,
                detail={"error_code": "ALREADY_DONE", "message": "Request already decided"},
            ) from exc

    command_id = None
    delivered_ws = False
    client_req_id, _, _ = _parse_unlock_request_subject(ev["subject"], int(ev["duration_sec"]))
    if body.approve:
        cmd_payload: dict[str, Any] = {"minutes": granted_minutes}
        if client_req_id:
            cmd_payload["request_id"] = client_req_id
        res = await dispatch_command(ev["device_id"], "ADD_TIME", cmd_payload)
        command_id = int(res["command_id"])
        delivered_ws = bool(res["delivered_ws"])
        with get_connection() as conn:
            conn.execute(
                "UPDATE unlock_request_decisions SET command_id = ? WHERE event_id = ?",
                (command_id, request_id),
            )
    else:
        reject_msg = (
            body.note.strip()
            if body.note.strip()
            else "Phụ huynh chưa chấp thuận yêu cầu xin thêm giờ lần này."
        )
        delivered_ws = await ws_manager.send_agent_event(
            ev["device_id"],
            {
                "msg_type": "EVENT",
                "type": "extra_time_result",
                "payload": {
                    "request_id": client_req_id or f"req-{request_id}",
                    "approved": False,
                    "granted_minutes": 0,
                    "message": reject_msg,
                },
            },
        )

    client_ip = request.client.host if request.client else "unknown"
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'DECIDE_UNLOCK_REQUEST', ?, ?, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                child_id,
                client_ip,
                json.dumps({"request_id": request_id, "status": "PENDING"}, ensure_ascii=False),
                json.dumps(
                    {
                        "request_id": request_id,
                        "status": status,
                        "granted_minutes": granted_minutes,
                        "command_id": command_id,
                        "note": body.note.strip(),
                    },
                    ensure_ascii=False,
                ),
                now,
            ),
        )

    if body.approve:
        await push_parent_event(
            event="quota_updated",
            category="activity",
            parent_id=int(current_parent["parent_id"]) if current_parent["role"] != "admin" else resolve_parent_id_for_child(child_id),
            child_id=child_id,
            device_id=ev["device_id"],
            title=f"Đã đồng ý cộng thêm {granted_minutes} phút",
            message="",
            data={"silent": True, "minutes": granted_minutes, "request_id": request_id, "source": "unlock_request"},
            ts=now,
        )

    return {
        "request_id": request_id,
        "status": status,
        "granted_minutes": granted_minutes,
        "command_id": command_id,
        "delivered_ws": delivered_ws,
        "decided_at": now,
    }


def _compute_child_today_usage_and_quota(
    conn: Any,
    child_id: int,
    now: int,
) -> dict[str, Any]:
    """
    Tính chuẩn thời lượng đã dùng hôm nay, hạn mức gốc (ngày thường/cuối tuần),
    tổng thời gian thưởng ADD_TIME trong ngày (UTC+7, chống cộng đúp đa thiết bị theo task_id)
    và thời gian ước tính còn lại.
    """
    tz_utc7 = timezone(timedelta(hours=7))
    now_dt_vn = datetime.fromtimestamp(now, tz=tz_utc7)
    today_str = now_dt_vn.strftime("%Y-%m-%d")
    is_weekend = now_dt_vn.weekday() >= 5
    today_midnight_ts = int(
        datetime(now_dt_vn.year, now_dt_vn.month, now_dt_vn.day, tzinfo=tz_utc7).timestamp()
    )
    today_start_ts = min(today_midnight_ts, now)

    today_row = conn.execute(
        """
        SELECT COALESCE(SUM(duration_sec), 0) AS total_sec
        FROM events
        WHERE child_id = ? AND ts >= ?
          AND type NOT IN ('unlock_request', 'override_granted', 'locked', 'unlocked', 'unlock_attempt_blocked', 'quota_warning')
        """,
        (child_id, today_start_ts),
    ).fetchone()
    events_today_sec = int(today_row["total_sec"]) if today_row else 0

    live_dev_row = conn.execute(
        """
        SELECT COALESCE(SUM(quota_used_sec), 0) AS live_used_sec
        FROM devices
        WHERE child_id = ? AND status = 'ACTIVE' AND last_heartbeat_at >= ?
        """,
        (child_id, today_start_ts),
    ).fetchone()
    live_dev_sec = int(live_dev_row["live_used_sec"]) if live_dev_row else 0
    today_duration_sec = max(events_today_sec, live_dev_sec)

    base_min = 90
    pol_row = conn.execute(
        """
        SELECT policy_json
        FROM policies
        WHERE child_id = ?
        ORDER BY policy_version DESC
        LIMIT 1
        """,
        (child_id,),
    ).fetchone()
    if pol_row is not None and pol_row["policy_json"]:
        try:
            pol_obj = json.loads(pol_row["policy_json"])
            dq = pol_obj.get("daily_quota_min") if isinstance(pol_obj, dict) else None
            if isinstance(dq, dict):
                key = "weekend" if is_weekend else "weekday"
                raw_base = dq.get(key)
                if raw_base is not None:
                    base_min = max(0, int(raw_base))
        except (ValueError, TypeError):
            pass
    base_daily_quota_sec = max(0, int(base_min) * 60)

    add_rows = conn.execute(
        """
        SELECT c.command_id, c.device_id, c.payload_json
        FROM commands c
        JOIN devices d ON c.device_id = d.device_id
        WHERE d.child_id = ?
          AND d.status = 'ACTIVE'
          AND c.type = 'ADD_TIME'
          AND c.status != 'FAILED'
          AND c.issued_at >= ?
        ORDER BY c.command_id ASC
        """,
        (child_id, today_start_ts),
    ).fetchall()
    bonus_quota_sec = 0
    seen_task_ids: set[int] = set()
    for r in add_rows:
        try:
            payload = json.loads(r["payload_json"] or "{}")
        except ValueError:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        raw_tid = payload.get("task_id")
        if raw_tid is not None:
            try:
                tid = int(raw_tid)
                if tid in seen_task_ids:
                    continue
                seen_task_ids.add(tid)
            except (TypeError, ValueError):
                pass
        raw_mins = payload.get("minutes")
        if raw_mins is None:
            raw_mins = payload.get("extra_minutes", 15)
        try:
            mins_f = float(raw_mins)
        except (TypeError, ValueError):
            mins_f = 0.0
        if mins_f > 0:
            bonus_quota_sec += max(1, int(round(mins_f * 60.0)))

    effective_daily_quota_sec = base_daily_quota_sec + bonus_quota_sec
    remaining_sec = max(0, effective_daily_quota_sec - today_duration_sec)
    return {
        "today_str": today_str,
        "today_start_ts": today_start_ts,
        "is_weekend": is_weekend,
        "today_duration_sec": today_duration_sec,
        "base_daily_quota_sec": base_daily_quota_sec,
        "bonus_quota_sec": bonus_quota_sec,
        "effective_daily_quota_sec": effective_daily_quota_sec,
        "remaining_sec": remaining_sec,
    }


@app.get("/api/v1/web/children/{child_id}/reports")
async def web_child_reports(
    child_id: int,
    days: int = 7,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    verify_child_ownership(child_id, current_parent)
    days = max(1, min(days, 90))
    now = int(time.time())
    since_ts = now - (days * 86400)

    with get_connection() as conn:
        today_summary = _compute_child_today_usage_and_quota(conn, child_id, now)
        today_str = str(today_summary["today_str"])
        effective_today_sec = int(today_summary["today_duration_sec"])

        daily_rows = conn.execute(
            """
            SELECT date(ts + 25200, 'unixepoch') AS day,
                   COALESCE(SUM(duration_sec), 0) AS total_duration_sec
            FROM events
            WHERE child_id = ? AND ts >= ?
              AND type NOT IN ('unlock_request', 'override_granted', 'locked', 'unlocked', 'unlock_attempt_blocked', 'quota_warning')
            GROUP BY day
            ORDER BY day ASC
            """,
            (child_id, since_ts),
        ).fetchall()

        top_apps = conn.execute(
            """
            SELECT subject, COALESCE(SUM(duration_sec), 0) AS total_duration_sec, COUNT(*) AS count
            FROM events
            WHERE child_id = ? AND ts >= ? AND type IN ('app_start', 'app_stop')
            GROUP BY subject
            ORDER BY total_duration_sec DESC, count DESC
            LIMIT 40
            """,
            (child_id, since_ts),
        ).fetchall()

        top_domains = conn.execute(
            """
            SELECT subject, COUNT(*) AS count
            FROM events
            WHERE child_id = ? AND ts >= ? AND type = 'domain_query'
            GROUP BY subject
            ORDER BY count DESC
            LIMIT 10
            """,
            (child_id, since_ts),
        ).fetchall()

        blocked_rows = conn.execute(
            """
            SELECT type, COUNT(*) AS count
            FROM events
            WHERE child_id = ? AND ts >= ? AND type IN ('blocked_app', 'blocked_domain')
            GROUP BY type
            """,
            (child_id, since_ts),
        ).fetchall()

        crow = conn.execute("SELECT name FROM children WHERE child_id = ?", (child_id,)).fetchone()
        child_name = str(crow["name"]) if crow is not None else ""
        dev_name_rows = conn.execute(
            "SELECT device_id, device_name, display_name FROM devices WHERE child_id = ?",
            (child_id,),
        ).fetchall()
        device_names = {
            str(r["device_id"]): _effective_device_name(r["device_name"], r["display_name"], str(r["device_id"]))
            for r in dev_name_rows
        }

        unlock_rows = conn.execute(
            """
            SELECT e.id AS event_id, e.ts, e.device_id, e.subject, e.duration_sec, e.policy_id,
                   dev.device_name AS raw_device_name, dev.display_name AS raw_display_name
            FROM events e
            LEFT JOIN devices dev ON e.device_id = dev.device_id
            WHERE e.child_id = ? AND e.type = 'unlock_request'
            ORDER BY e.ts DESC
            LIMIT 50
            """,
            (child_id,),
        ).fetchall()

    blocked_map = {r["type"]: int(r["count"]) for r in blocked_rows}
    blocked_app = blocked_map.get("blocked_app", 0)
    blocked_domain = blocked_map.get("blocked_domain", 0)

    daily_by_day: dict[str, int] = {
        str(r["day"]): int(r["total_duration_sec"]) for r in daily_rows if r["day"]
    }
    if effective_today_sec > 0:
        daily_by_day[today_str] = max(daily_by_day.get(today_str, 0), effective_today_sec)
    daily_usage = [
        {"day": d, "total_duration_sec": daily_by_day[d]}
        for d in sorted(daily_by_day.keys())
    ]
    week_duration_sec = sum(int(r["total_duration_sec"]) for r in daily_usage)

    merged_apps: dict[str, dict[str, Any]] = {}
    for r in top_apps:
        clean_name = _friendly_subject_app_name(str(r["subject"] or ""))
        if not clean_name:
            continue
        key = clean_name.lower()
        if key not in merged_apps:
            merged_apps[key] = {
                "subject": clean_name,
                "total_duration_sec": int(r["total_duration_sec"]),
                "count": int(r["count"]),
            }
        else:
            merged_apps[key]["total_duration_sec"] += int(r["total_duration_sec"])
            merged_apps[key]["count"] += int(r["count"])
    normalized_top_apps = sorted(
        merged_apps.values(),
        key=lambda x: (-int(x["total_duration_sec"]), -int(x["count"]), str(x["subject"]).lower()),
    )[:10]

    unlock_out = []
    for r in unlock_rows:
        u = dict(r)
        eff = _effective_device_name(u.pop("raw_device_name", None), u.pop("raw_display_name", None), u["device_id"])
        u["device_name"] = eff
        u["display_name"] = eff
        unlock_out.append(u)

    return {
        "child_id": child_id,
        "child_name": child_name,
        "device_names": device_names,
        "days": days,
        "today_duration_sec": effective_today_sec,
        "base_daily_quota_sec": int(today_summary["base_daily_quota_sec"]),
        "bonus_quota_sec": int(today_summary["bonus_quota_sec"]),
        "effective_daily_quota_sec": int(today_summary["effective_daily_quota_sec"]),
        "remaining_sec": int(today_summary["remaining_sec"]),
        "is_weekend": bool(today_summary["is_weekend"]),
        "period_duration_sec": week_duration_sec,
        "daily_usage": daily_usage,
        "top_apps": normalized_top_apps,
        "top_domains": [dict(r) for r in top_domains],
        "blocked_summary": {
            "blocked_app": blocked_app,
            "blocked_domain": blocked_domain,
            "total_blocked": blocked_app + blocked_domain,
        },
        "unlock_requests": unlock_out,
    }


@app.get("/api/v1/web/children/{child_id}/reports/export")
async def web_export_child_report_csv(
    child_id: int,
    days: int = 7,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> PlainTextResponse:
    """Xuất báo cáo hoạt động tuần ra định dạng CSV (mục F3 - NÊN CÓ)."""
    verify_child_ownership(child_id, current_parent)
    days = max(1, min(days, 90))
    since_ts = int(time.time()) - (days * 86400)

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT ts, device_id, child_id, type, subject, duration_sec, policy_id
            FROM events
            WHERE child_id = ? AND ts >= ?
            ORDER BY ts DESC
            """,
            (child_id, since_ts),
        ).fetchall()

    buf = io.StringIO()
    buf.write("\ufeff")  # UTF-8 BOM để Excel hiển thị tiếng Việt có dấu
    writer = csv.writer(buf)
    writer.writerow(["ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"])
    for r in rows:
        writer.writerow(
            [
                _sanitize_csv_cell(r["ts"]),
                _sanitize_csv_cell(r["device_id"]),
                _sanitize_csv_cell(r["child_id"]),
                _sanitize_csv_cell(r["type"]),
                _sanitize_csv_cell(r["subject"]),
                _sanitize_csv_cell(r["duration_sec"]),
                _sanitize_csv_cell(r["policy_id"]),
            ]
        )

    return PlainTextResponse(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="familio_report_child_{child_id}_{days}d.csv"'},
    )


@app.get("/api/v1/web/children/{child_id}/audit-logs")
async def web_child_audit_logs(
    child_id: int,
    limit: int = 50,
    offset: int = 0,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Nhật ký kiểm toán (cả phụ huynh và trẻ được quyền xem theo mục F4 / NT5)."""
    verify_child_ownership(child_id, current_parent)
    limit = max(1, min(limit, 200))
    offset = max(0, offset)
    with get_connection() as conn:
        crow = conn.execute("SELECT name FROM children WHERE child_id = ?", (child_id,)).fetchone()
        child_name = str(crow["name"]) if crow is not None else ""
        rows = conn.execute(
            """
            SELECT audit_id, actor_id, actor_role, child_id, action,
                   ip_address, old_value_json, new_value_json, created_at
            FROM audit_logs
            WHERE child_id = ?
            ORDER BY created_at DESC, audit_id DESC
            LIMIT ? OFFSET ?
            """,
            (child_id, limit, offset),
        ).fetchall()
    return {"child_id": child_id, "child_name": child_name, "audit_logs": [dict(r) for r in rows], "limit": limit, "offset": offset}


@app.delete("/api/v1/web/children/{child_id}/data")
async def web_wipe_child_data(
    child_id: int,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """Nút 'Xóa toàn bộ dữ liệu của con tôi' (mục F3): xóa trên server & gửi WIPE_LOCAL_DATA xuống Agent."""
    if current_parent["role"] not in ("parent", "admin"):
        raise HTTPException(
            status_code=403,
            detail={"error_code": "FORBIDDEN_ROLE", "message": "Only parent or admin can wipe child data"},
        )
    verify_child_ownership(child_id, current_parent)
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"

    with get_connection() as conn:
        dev_rows = conn.execute(
            "SELECT device_id, status FROM devices WHERE child_id = ?",
            (child_id,),
        ).fetchall()
        device_ids = [r["device_id"] for r in dev_rows]
        active_device_ids = [r["device_id"] for r in dev_rows if r["status"] == "ACTIVE"]

        conn.execute("DELETE FROM unlock_request_decisions WHERE child_id = ?", (child_id,))
        del_events_cur = conn.execute("DELETE FROM events WHERE child_id = ?", (child_id,))
        deleted_events = del_events_cur.rowcount
        conn.execute("UPDATE devices SET quota_used_sec = 0 WHERE child_id = ?", (child_id,))
        conn.execute("DELETE FROM device_apps WHERE child_id = ?", (child_id,))
        for did in device_ids:
            conn.execute("DELETE FROM event_batches WHERE device_id = ?", (did,))
            conn.execute("DELETE FROM device_apps WHERE device_id = ?", (did,))
            conn.execute("DELETE FROM commands WHERE device_id = ? AND type = 'ADD_TIME'", (did,))

        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'WIPE_CHILD_DATA', ?, ?, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                child_id,
                client_ip,
                json.dumps({"deleted_events": deleted_events}, ensure_ascii=False),
                json.dumps({"wiped_devices": active_device_ids}, ensure_ascii=False),
                now,
            ),
        )

    wipe_commands = []
    for did in active_device_ids:
        res = await dispatch_command(did, "WIPE_LOCAL_DATA", {"wipe_before_ts": now})
        wipe_commands.append(res)

    return {
        "ok": True,
        "child_id": child_id,
        "deleted_events": deleted_events,
        "wipe_commands": wipe_commands,
    }


# --- Admin Endpoint: Dispatch lệnh khẩn (đã gắn xác thực Phụ huynh/Admin & chống CSRF/IDOR) ---
class AdminDispatchRequest(BaseModel):
    device_id: str
    type: Literal["LOCK", "UNLOCK", "ADD_TIME", "SYNC_POLICY", "WIPE_LOCAL_DATA", "PAUSE", "RESUME", "REWARD_TASK_CREATED", "REFRESH_APPS", "REFRESH_STATUS"]
    payload: dict[str, Any] = {}


@app.post("/admin/dispatch")
async def admin_dispatch(
    body: AdminDispatchRequest,
    request: Request,
    current_parent: dict[str, Any] = Depends(get_current_parent),
) -> dict[str, Any]:
    """
    Endpoint điều phối lệnh khẩn qua Dual Delivery (WebSocket < 5 giây + Heartbeat fallback).
    Đã gắn bắt buộc xác thực phiên Web (parent/admin), chống CSRF và chống IDOR.
    """
    require_parent_or_admin(current_parent)
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT d.device_id, d.child_id, d.status, c.parent_id
            FROM devices d
            JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            """,
            (body.device_id,),
        ).fetchone()
    if row is None or (current_parent["role"] != "admin" and row["parent_id"] != current_parent["parent_id"]):
        raise HTTPException(
            status_code=403,
            detail={"error_code": "DEVICE_ACCESS_DENIED", "message": "Access denied for this device"},
        )
    if row["status"] == "REVOKED":
        raise HTTPException(
            status_code=409,
            detail={"error_code": "DEVICE_REVOKED", "message": "Thiết bị đã bị thu hồi, không thể gửi lệnh."},
        )

    result = await dispatch_command(body.device_id, body.type, body.payload)
    now = int(time.time())
    client_ip = request.client.host if request.client else "unknown"
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_role, child_id, action, ip_address, old_value_json, new_value_json, created_at)
            VALUES (?, ?, ?, 'ADMIN_DISPATCH', ?, NULL, ?, ?)
            """,
            (
                int(current_parent["parent_id"]),
                current_parent["role"],
                int(row["child_id"]),
                client_ip,
                json.dumps({"device_id": body.device_id, "type": body.type, "payload": body.payload}, ensure_ascii=False),
                now,
            ),
        )
    return result


# --- 1 WebSocket Endpoint (mục 3 - chuẩn RFC 6455 PING/PONG qua Uvicorn) ---
@app.websocket("/api/v1/ws/agent")
async def ws_agent(websocket: WebSocket) -> None:
    auth_header = websocket.headers.get("authorization", "")
    device, close_code = verify_ws_token(auth_header)
    if device is None:
        # Theo chuẩn ASGI/Uvicorn: phải accept() trước rồi mới close(code=4001/4003)
        # để gửi đúng WebSocket close code thay vì từ chối handshake bằng HTTP 403.
        await websocket.accept()
        await websocket.close(code=close_code or 4001)
        return

    device_id = device["device_id"]
    child_id = int(device["child_id"])
    await websocket.accept()
    await ws_manager.connect_device(device_id, websocket)
    _, _, dev_name = resolve_owner_for_device(device_id)
    await push_parent_event(
        event="device_online",
        category="activity",
        child_id=child_id,
        device_id=device_id,
        title="Thiết bị đã kết nối trực tuyến",
        message=f"Thiết bị {dev_name} đã thiết lập kết nối thời gian thực.",
        data={"device_name": dev_name},
    )
    try:
        while True:
            raw_text = await websocket.receive_text()
            try:
                msg = json.loads(raw_text)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("msg_type") == "PING":
                await websocket.send_json({"msg_type": "PONG", "ts": int(time.time())})
                continue
            if isinstance(msg, dict) and msg.get("msg_type") == "ACK" and "command_id" in msg:
                ack_status = msg.get("status", "EXECUTED")
                if ack_status in ("EXECUTED", "FAILED"):
                    cmd_id = int(msg["command_id"])
                    exec_at = int(msg.get("executed_at", time.time()))
                    detail_txt = str(msg.get("detail", ""))
                    if mark_command_ack(
                        device_id=device_id,
                        command_id=cmd_id,
                        status=ack_status,
                        executed_at=exec_at,
                        detail=detail_txt,
                    ):
                        ws_manager.notify_command_ack(cmd_id)
                        cmd_type = ""
                        with get_connection() as conn:
                            crow = conn.execute(
                                "SELECT type FROM commands WHERE command_id = ?",
                                (cmd_id,),
                            ).fetchone()
                            if crow is not None:
                                cmd_type = str(crow["type"] or "")
                        ack_title, ack_msg, is_silent = _format_friendly_command_ack(cmd_type, dev_name, ack_status)
                        await push_parent_event(
                            event="command_ack",
                            category="activity",
                            child_id=child_id,
                            device_id=device_id,
                            title=ack_title,
                            message=ack_msg,
                            data={
                                "command_id": cmd_id,
                                "command_type": cmd_type,
                                "status": ack_status,
                                "silent": is_silent,
                                "executed_at": exec_at,
                            },
                            ts=exec_at,
                        )
    except WebSocketDisconnect:
        pass
    finally:
        if ws_manager.disconnect_device(device_id, websocket):
            await push_parent_event(
                event="device_offline",
                category="activity",
                child_id=child_id,
                device_id=device_id,
                title="Thiết bị đã ngắt kết nối",
                message=f"Thiết bị {dev_name} vừa chuyển sang trạng thái ngoại tuyến.",
                data={"device_name": dev_name},
            )


@app.websocket("/api/v1/ws/parent")
async def ws_parent(websocket: WebSocket) -> None:
    """Kênh WebSocket push thông báo real-time tới Parentio (kiểm tra Origin + xác thực qua cookie ogk_session)."""
    if not _is_ws_origin_allowed(websocket):
        await websocket.accept()
        await websocket.close(code=4003)
        return

    ogk_session = websocket.cookies.get("ogk_session")
    parent_row = None
    if ogk_session:
        now = int(time.time())
        session_data = lookup_web_session(ogk_session)
        if session_data is not None and session_data["revoked"] == 0 and int(session_data["expires_at"]) >= now:
            parent_row = session_data

    if parent_row is None:
        await websocket.accept()
        await websocket.close(code=4001)
        return

    parent_id = int(parent_row["parent_id"])
    role = str(parent_row["role"])
    session_id_hash = str(parent_row["session_id"])
    linked_child_id = (
        int(parent_row["linked_child_id"]) if parent_row.get("linked_child_id") is not None else None
    )
    await websocket.accept()
    ws_manager.register_parent(
        parent_id,
        role,
        websocket,
        session_id_hash=session_id_hash,
        linked_child_id=linked_child_id,
    )
    try:
        await websocket.send_json(
            {
                "msg_type": "CONNECTED",
                "parent_id": parent_id,
                "role": role,
                "ts": int(time.time()),
            }
        )
        while True:
            raw_text = await websocket.receive_text()
            try:
                msg = json.loads(raw_text)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("msg_type") == "PING":
                await websocket.send_json({"msg_type": "PONG", "ts": int(time.time())})
    except WebSocketDisconnect:
        pass
    finally:
        ws_manager.unregister_parent(parent_id, websocket)


if __name__ == "__main__":
    certs_dir = Path(__file__).parent / "certs"
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8443,
        ssl_keyfile=str(certs_dir / "server.key"),
        ssl_certfile=str(certs_dir / "server.crt"),
        ws_ping_interval=30.0,
        ws_ping_timeout=10.0,
        reload=False,
    )
