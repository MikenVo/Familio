"""
Tiện ích mật mã AES-256-GCM và băm SHA-256 cho dữ liệu nhạy cảm ở tầng OGK-Server.
- Mã hóa `devices.policy_secret` và `web_sessions.csrf_token` bằng AES-256-GCM (prefix `enc:v1:`).
- Băm `web_sessions.session_id` bằng SHA-256 trước khi lưu hoặc tra cứu DB.
- Không bao giờ hardcode khóa mã hóa trong mã nguồn.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENC_PREFIX = "enc:v1:"
REPO_ROOT = Path(__file__).resolve().parent.parent
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")


def _get_data_key_path() -> Path:
    certs_dir = os.environ.get("OGK_CERTS_DIR", "").strip()
    base = Path(certs_dir) if certs_dir else (REPO_ROOT / ".runtime" / "certs")
    return base / "data_key.key"


def _parse_key_material(raw: str) -> bytes:
    cleaned = raw.strip()
    if len(cleaned) == 64:
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            pass
    if _B64_CHARS_RE.fullmatch(cleaned):
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded)
                if len(decoded) == 32:
                    return decoded
            except Exception:
                pass
    return hashlib.sha256(cleaned.encode("utf-8")).digest()


def get_data_key() -> bytes:
    """
    Lấy khóa 32-byte cho AES-256-GCM:
    - Ưu tiên biến môi trường `OGK_DATA_KEY` (64 hex / base64 32 byte / SHA-256 fallback).
    - Nếu chưa cấu hình env, đọc hoặc tự sinh khóa ngẫu nhiên 32 byte lưu tại
      `<OGK_CERTS_DIR hoặc .runtime/certs>/data_key.key`.
    """
    env_raw = os.environ.get("OGK_DATA_KEY", "").strip()
    if env_raw:
        return _parse_key_material(env_raw)

    key_path = _get_data_key_path()
    if key_path.is_file():
        stored = key_path.read_text(encoding="utf-8").strip()
        if stored:
            return _parse_key_material(stored)

    key_path.parent.mkdir(parents=True, exist_ok=True)
    new_hex = secrets.token_hex(32)
    key_path.write_text(new_hex, encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return bytes.fromhex(new_hex)


def is_encrypted_secret(value: str | None) -> bool:
    """Kiểm tra chuỗi đã được mã hóa theo định dạng `enc:v1:` hay chưa."""
    return isinstance(value, str) and value.startswith(ENC_PREFIX)


def encrypt_secret(plaintext: str) -> str:
    """Mã hóa chuỗi bí mật bằng AES-256-GCM với nonce 12 byte ngẫu nhiên."""
    key = get_data_key()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{ENC_PREFIX}{encoded}"


def decrypt_secret(value: str) -> str:
    """
    Giải mã chuỗi `enc:v1:...` bằng AES-256-GCM.
    Tương thích ngược: nếu không có tiền tố `enc:v1:`, trả nguyên chuỗi plaintext cũ.
    """
    if not isinstance(value, str) or not value.startswith(ENC_PREFIX):
        return value
    token = value[len(ENC_PREFIX):]
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    if len(raw) < 13:
        raise ValueError("Invalid encrypted secret payload")
    nonce, ciphertext = raw[:12], raw[12:]
    plaintext = AESGCM(get_data_key()).decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


def hash_session_id(raw_session_id: str) -> str:
    """Băm SHA-256 session_id trước khi lưu hoặc tra cứu trong bảng web_sessions."""
    return hashlib.sha256(raw_session_id.encode("utf-8")).hexdigest()


def is_hashed_session_id(value: str | None) -> bool:
    """Kiểm tra chuỗi đã là mã băm SHA-256 hex 64 ký tự hay chưa."""
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))
