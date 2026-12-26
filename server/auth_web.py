"""
Xác thực Phụ huynh & Quản lý phiên Web (Cookie HttpOnly + CSRF) cho OGK-Server.
Tuân thủ mục F5 của đặc tả đồ án:
- Băm mật khẩu bằng scrypt, tối thiểu 10 ký tự.
- Khóa tạm 15 phút sau 5 lần đăng nhập sai.
- Cookie HttpOnly, Secure, SameSite=Lax, hạn 12 giờ; đăng xuất hủy phiên phía server.
- Chống CSRF cho mọi thao tác ghi.
- Phân quyền: parent, child-view, admin; chống IDOR ở tầng truy vấn.
"""

import hashlib
import hmac
import secrets
import time
from typing import Any

from fastapi import Cookie, Header, HTTPException, Request

try:
    from crypto_utils import decrypt_secret, encrypt_secret, hash_session_id, is_hashed_session_id
    from database import get_connection
    from seed import hash_password_scrypt
except ImportError:
    from server.crypto_utils import decrypt_secret, encrypt_secret, hash_session_id, is_hashed_session_id
    from server.database import get_connection
    from server.seed import hash_password_scrypt

SESSION_TTL_SEC = 12 * 3600  # 12 giờ
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SEC = 15 * 60  # 15 phút


def verify_password_scrypt(password: str, stored_hash: str) -> bool:
    """Kiểm tra mật khẩu với chuỗi băm scrypt$n$r$p$salt_hex$dk_hex."""
    try:
        scheme, n_s, r_s, p_s, salt_hex, dk_hex = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=32,
        )
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def check_login_lockout(key: str) -> None:
    """Kiểm tra xem IP/email có đang bị khóa tạm 15 phút không."""
    now = int(time.time())
    with get_connection() as conn:
        row = conn.execute(
            "SELECT failed_count, locked_until FROM login_attempts WHERE key = ?",
            (key,),
        ).fetchone()
    if row and row["locked_until"] > now:
        retry_after = row["locked_until"] - now
        raise HTTPException(
            status_code=429,
            detail={
                "error_code": "ACCOUNT_LOCKED",
                "message": f"Quá 5 lần sai mật khẩu. Vui lòng thử lại sau {retry_after} giây.",
            },
            headers={"Retry-After": str(retry_after)},
        )


def record_login_failure(key: str) -> None:
    """Ghi nhận 1 lần đăng nhập sai; nếu đủ 5 lần thì khóa 15 phút."""
    now = int(time.time())
    with get_connection() as conn:
        row = conn.execute(
            "SELECT failed_count, locked_until FROM login_attempts WHERE key = ?",
            (key,),
        ).fetchone()
        if row is None or row["locked_until"] <= now and row["failed_count"] >= MAX_FAILED_ATTEMPTS:
            failed = 1
        else:
            failed = int(row["failed_count"]) + 1
        locked_until = now + LOCKOUT_SEC if failed >= MAX_FAILED_ATTEMPTS else 0
        conn.execute(
            """
            INSERT INTO login_attempts (key, failed_count, locked_until, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                failed_count = excluded.failed_count,
                locked_until = excluded.locked_until,
                updated_at = excluded.updated_at
            """,
            (key, failed, locked_until, now),
        )


def clear_login_failures(key: str) -> None:
    """Xóa bộ đếm sai mật khẩu sau khi đăng nhập thành công."""
    with get_connection() as conn:
        conn.execute("DELETE FROM login_attempts WHERE key = ?", (key,))


def create_web_session(parent_id: int) -> tuple[str, str, int]:
    """Tạo session_id (lưu SHA-256 hash trong DB), csrf_token (mã hóa AES-256-GCM trong DB) hạn 12 giờ."""
    now = int(time.time())
    raw_session_id = secrets.token_urlsafe(32)
    session_id_hash = hash_session_id(raw_session_id)
    csrf_token = secrets.token_urlsafe(24)
    encrypted_csrf = encrypt_secret(csrf_token)
    expires_at = now + SESSION_TTL_SEC
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO web_sessions (session_id, parent_id, csrf_token, expires_at, revoked, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (session_id_hash, parent_id, encrypted_csrf, expires_at, now),
        )
    return raw_session_id, csrf_token, expires_at


def revoke_web_session(session_id: str) -> None:
    """Hủy phiên phía máy chủ khi đăng xuất (chấp nhận cả session_id gốc lẫn bản băm SHA-256)."""
    sid_hash = session_id if is_hashed_session_id(session_id) else hash_session_id(session_id)
    with get_connection() as conn:
        conn.execute(
            "UPDATE web_sessions SET revoked = 1 WHERE session_id = ? OR session_id = ?",
            (sid_hash, session_id),
        )


def revoke_other_sessions(parent_id: int, current_session_id: str) -> None:
    """Hủy toàn bộ phiên đăng nhập khác của tài khoản, giữ lại phiên hiện tại."""
    sid_hash = current_session_id if is_hashed_session_id(current_session_id) else hash_session_id(current_session_id)
    with get_connection() as conn:
        conn.execute(
            "UPDATE web_sessions SET revoked = 1 WHERE parent_id = ? AND session_id != ? AND session_id != ?",
            (int(parent_id), sid_hash, current_session_id),
        )


def lookup_web_session(raw_session_id: str) -> dict[str, Any] | None:
    """Tra cứu phiên hợp lệ theo SHA-256(raw_session_id) (có fallback tương thích ngược phiên chưa băm)."""
    if not raw_session_id:
        return None
    sid_hash = hash_session_id(raw_session_id)
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT ws.session_id, ws.csrf_token, ws.expires_at, ws.revoked,
                   p.parent_id, p.email, p.full_name, p.role, p.linked_child_id
            FROM web_sessions ws
            JOIN parents p ON ws.parent_id = p.parent_id
            WHERE ws.session_id = ?
            """,
            (sid_hash,),
        ).fetchone()
        if row is None and raw_session_id != sid_hash:
            row = conn.execute(
                """
                SELECT ws.session_id, ws.csrf_token, ws.expires_at, ws.revoked,
                       p.parent_id, p.email, p.full_name, p.role, p.linked_child_id
                FROM web_sessions ws
                JOIN parents p ON ws.parent_id = p.parent_id
                WHERE ws.session_id = ?
                """,
                (raw_session_id,),
            ).fetchone()
    if row is None:
        return None
    data = dict(row)
    data["csrf_token"] = decrypt_secret(str(data["csrf_token"]))
    data["session_id_hash"] = str(data["session_id"])
    return data


def get_current_parent(
    request: Request,
    ogk_session: str | None = Cookie(default=None),
    x_csrf_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """
    Dependency xác thực phiên Web cho Dashboard.
    - Kiểm tra Cookie ogk_session hợp lệ, chưa hết hạn, chưa revoked.
    - Với các method ghi (POST, PUT, PATCH, DELETE), bắt buộc khớp X-CSRF-Token.
    """
    if not ogk_session:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "UNAUTHORIZED", "message": "Chưa đăng nhập"},
        )
    now = int(time.time())
    session_data = lookup_web_session(ogk_session)

    if session_data is None or session_data["revoked"] != 0 or int(session_data["expires_at"]) < now:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "SESSION_EXPIRED", "message": "Phiên đăng nhập không hợp lệ hoặc đã hết hạn"},
        )

    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if not x_csrf_token or not hmac.compare_digest(x_csrf_token, str(session_data["csrf_token"])):
            raise HTTPException(
                status_code=403,
                detail={"error_code": "CSRF_INVALID", "message": "Thiếu hoặc sai X-CSRF-Token"},
            )

    return session_data


def require_parent_or_admin(parent: dict[str, Any]) -> None:
    """Chặn vai trò child-view thực hiện các thao tác quản trị ghi/sửa/xóa."""
    if parent["role"] not in ("parent", "admin"):
        raise HTTPException(
            status_code=403,
            detail={"error_code": "FORBIDDEN_ROLE", "message": "Chỉ vai trò parent hoặc admin mới được thực hiện thao tác này"},
        )


def verify_child_ownership(child_id: int, parent: dict[str, Any]) -> None:
    """Chống IDOR ở tầng truy vấn cho cả 3 vai trò: admin, parent, child-view."""
    if parent["role"] == "admin":
        return
    if parent["role"] == "child-view":
        if parent.get("linked_child_id") != child_id:
            raise HTTPException(
                status_code=403,
                detail={"error_code": "FORBIDDEN_CHILD", "message": "Tài khoản trẻ chỉ được xem hồ sơ của chính mình"},
            )
        return
    with get_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM children WHERE child_id = ? AND parent_id = ?",
            (child_id, parent["parent_id"]),
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=403,
            detail={"error_code": "FORBIDDEN_CHILD", "message": "Bạn không có quyền truy cập hồ sơ trẻ này"},
        )
