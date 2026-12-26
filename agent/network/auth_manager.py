"""
Module quản lý danh tính thiết bị, lưu trữ bí mật Windows DPAPI (CURRENT_USER)
và vòng đời xác thực Token theo Hợp đồng 1 (`docs/api_contract_v1.md`).

Đảm bảo:
- `get_device_fingerprint()`: đọc `MachineGuid` từ nhánh Registry
  `HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography` với cờ `KEY_WOW64_64KEY`
  và trả về `SHA-256(MachineGuid)` (64 ký tự hex thường, tuyệt đối không dùng MAC).
- `DpapiSecretStore`: gọi trực tiếp `CryptProtectData` / `CryptUnprotectData` qua
  `ctypes` với cờ `CRYPTPROTECT_UI_FORBIDDEN = 0x1` (phạm vi `CURRENT_USER`,
  tuyệt đối không bật `CRYPTPROTECT_LOCAL_MACHINE`), entropy dẫn xuất từ
  `device_fingerprint`, giải phóng bộ nhớ bằng `LocalFree` trong `try...finally`,
  ghi tệp nguyên tử (`.tmp` -> `os.replace`), chỉ lưu `device_id`, `refresh_token`,
  `policy_secret` (và metadata như `server_url`, `child_id`), tuyệt đối không lưu
  `access_token` xuống đĩa.
- `AuthManager`: giữ `access_token` hoàn toàn trên RAM, xử lý `/api/v1/enroll`,
  `/api/v1/auth/refresh` với `threading.Lock` + Double-Checked Locking khi gặp HTTP 401
  (thử lại tối đa 1 lần), thu hồi thiết bị khi gặp HTTP 403 `REVOKED`, và bảo toàn
  tệp DPAPI khi gặp lỗi mạng tạm thời / HTTP 5xx.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import ctypes
from ctypes import wintypes
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import platform
import socket
import ssl
import sys
import threading
import time
from typing import Any
import winreg

import httpx

from agent.config import DATA_DIR
from agent.storage.crypto import _DATA_BLOB
from agent.network.tls_client import (
    DEFAULT_HTTPX_TIMEOUT,
    DEFAULT_ROOT_CA_CERT_PATH,
    DEFAULT_ROOT_CA_PIN_PATH,
    CertificatePinningError,
    PinnedHttpxClient,
    build_pinned_ssl_context,
    check_tls_connection,
    create_httpx_client,
)

logger = logging.getLogger(__name__)

# Cờ chuẩn Windows DPAPI:
# - Mặc định giữ phạm vi CURRENT_USER (CRYPTPROTECT_UI_FORBIDDEN = 0x1) để bảo toàn 100% tương thích ngược.
# - Khi chạy dưới Windows Service (LocalSystem) kết hợp khóa cứng NTFS ACL trên C:\ProgramData\Familio,
#   cho phép chọn dpapi_scope="local_machine" (bật thêm CRYPTPROTECT_LOCAL_MACHINE = 0x4) kèm entropy ổn định
#   để Admin chạy `--enroll --dpapi-scope local_machine` và LocalSystem giải mã đồng nhất.
CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4

DPAPI_SCOPE_CURRENT_USER = "current_user"
DPAPI_SCOPE_LOCAL_MACHINE = "local_machine"
VALID_DPAPI_SCOPES: frozenset[str] = frozenset({
    DPAPI_SCOPE_CURRENT_USER,
    DPAPI_SCOPE_LOCAL_MACHINE,
})


def normalize_dpapi_scope(dpapi_scope: str | None) -> str:
    """Chuẩn hóa và kiểm tra hợp lệ tham số `dpapi_scope` (`current_user` | `local_machine`)."""
    clean = (dpapi_scope or DPAPI_SCOPE_CURRENT_USER).strip().lower()
    if clean not in VALID_DPAPI_SCOPES:
        raise ValueError(
            f"dpapi_scope không hợp lệ: {dpapi_scope!r}. "
            "Chỉ chấp nhận 'current_user' hoặc 'local_machine'."
        )
    return clean


def get_dpapi_metadata_path(file_path: Path | str) -> Path:
    """Trả về đường dẫn tệp metadata phạm vi không chứa bí mật đi kèm tệp DPAPI."""
    target = Path(file_path)
    return target.with_name(f"{target.name}.meta.json")


def read_dpapi_scope_metadata(file_path: Path | str) -> str | None:
    """
    Đọc metadata phạm vi DPAPI không chứa bí mật (`<dpapi_path>.meta.json`) nếu tồn tại.
    Trả về `'current_user'`, `'local_machine'` hoặc `None` nếu không có / không hợp lệ.
    """
    meta_path = get_dpapi_metadata_path(file_path)
    if not meta_path.is_file():
        return None
    try:
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            scope = raw.get("dpapi_scope")
            if isinstance(scope, str) and scope.strip().lower() in VALID_DPAPI_SCOPES:
                return scope.strip().lower()
    except Exception:
        return None
    return None

# Đường dẫn mặc định lưu tệp bí mật DPAPI của tầng mạng
DEFAULT_DPAPI_CREDENTIALS_PATH: Path = DATA_DIR / "auth_credentials.dpapi"

# Phiên bản Agent mặc định gửi trong /api/v1/enroll
DEFAULT_AGENT_VERSION = "1.0.0"

# Cấu hình xử lý HTTP 429 (Retry-After) theo Mục 4 Hợp đồng 1
DEFAULT_RATE_LIMIT_BACKOFF_SEC: float = 5.0
MAX_RETRY_AFTER_SEC: float = 300.0


def parse_retry_after(
    headers: Any,
    *,
    default_sec: float = DEFAULT_RATE_LIMIT_BACKOFF_SEC,
    max_sec: float = MAX_RETRY_AFTER_SEC,
) -> float:
    """
    Đọc và phân tích header `Retry-After` (không phân biệt chữ hoa/thường) khi gặp HTTP 429:
    - Chấp nhận số giây dương hợp lệ (`> 0`, hữu hạn), giới hạn trần an toàn tối đa `max_sec` (`300.0s`).
    - Nếu thiếu header, rỗng, <= 0, NaN/Inf hoặc sai định dạng -> trả về `default_sec` (cũng giới hạn trần `max_sec`).
    """
    cap = max(0.0, float(max_sec))
    fallback = min(max(0.0, float(default_sec)), cap) if cap > 0.0 else 0.0
    if headers is None:
        return fallback

    raw_val: Any = None
    try:
        if hasattr(headers, "items") and callable(headers.items):
            for k, v in headers.items():
                if str(k).strip().lower() == "retry-after":
                    raw_val = v
                    break
        elif isinstance(headers, dict):
            for k, v in headers.items():
                if str(k).strip().lower() == "retry-after":
                    raw_val = v
                    break
    except Exception:
        return fallback

    if raw_val is None:
        return fallback

    raw_str = str(raw_val).strip()
    if not raw_str:
        return fallback

    try:
        parsed = float(raw_str)
    except (TypeError, ValueError):
        return fallback

    if math.isnan(parsed) or math.isinf(parsed) or parsed <= 0.0:
        return fallback

    return min(parsed, cap) if cap > 0.0 else parsed


class AuthError(Exception):
    """Ngoại lệ cơ sở cho các lỗi xác thực và phiên làm việc của Agent."""


class RateLimitedError(AuthError):
    """
    Ngoại lệ ném ra khi Server trả về HTTP 429 (`Too Many Requests`).
    Mang kèm thời gian cần tạm hoãn `retry_after_sec` đã parse an toàn từ header `Retry-After`.
    """

    def __init__(
        self,
        message: str,
        *,
        retry_after_sec: float = DEFAULT_RATE_LIMIT_BACKOFF_SEC,
    ) -> None:
        super().__init__(message)
        self.retry_after_sec: float = float(retry_after_sec)


class CredentialStorageError(AuthError):
    """
    Ngoại lệ ném ra khi tệp lưu trữ DPAPI bị hỏng, bị chỉnh sửa trái phép,
    không thể giải mã bằng khóa CURRENT_USER + entropy của máy, hoặc lỗi định dạng.
    """


class ReEnrollmentRequiredError(AuthError):
    """
    Ngoại lệ ném ra khi `refresh_token` đã hết hạn (7 ngày), bị từ chối (HTTP 401
    tại `/api/v1/auth/refresh`), hoặc thiết bị chưa được ghép đôi.
    """


class DeviceRevokedError(AuthError):
    """
    Ngoại lệ ném ra khi Server trả về HTTP 403 (`REVOKED`).
    Khi lỗi này xảy ra, Agent đã xóa sạch tệp DPAPI cục bộ và token trên RAM.
    """


_crypt32 = ctypes.WinDLL("crypt32", use_last_error=False)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=False)

_crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB),  # pDataIn
    wintypes.LPCWSTR,            # szDataDescr
    ctypes.POINTER(_DATA_BLOB),  # pOptionalEntropy
    ctypes.c_void_p,             # pvReserved
    ctypes.c_void_p,             # pPromptStruct
    wintypes.DWORD,              # dwFlags
    ctypes.POINTER(_DATA_BLOB),  # pDataOut
]
_crypt32.CryptProtectData.restype = wintypes.BOOL

_crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB),             # pDataIn
    ctypes.POINTER(wintypes.LPWSTR),        # ppszDataDescr
    ctypes.POINTER(_DATA_BLOB),             # pOptionalEntropy
    ctypes.c_void_p,                        # pvReserved
    ctypes.c_void_p,                        # pPromptStruct
    wintypes.DWORD,                         # dwFlags
    ctypes.POINTER(_DATA_BLOB),             # pDataOut
]
_crypt32.CryptUnprotectData.restype = wintypes.BOOL

_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.LocalFree.restype = ctypes.c_void_p


def _make_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array[ctypes.c_char]]:
    """Tạo DATA_BLOB kèm buffer gốc để giữ tham chiếu bộ nhớ trong suốt lời gọi ctypes."""
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf


def get_device_fingerprint() -> str:
    """
    Đọc `MachineGuid` từ Windows Registry:
    `HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography`
    (sử dụng `winreg` với cờ `KEY_WOW64_64KEY` để tránh lệch view 32/64-bit).
    Trả về chuỗi hex `SHA-256(MachineGuid)` (64 ký tự hex viết thường).
    TUYỆT ĐỐI KHÔNG sử dụng địa chỉ MAC.
    """
    subkey = r"SOFTWARE\Microsoft\Cryptography"
    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, access) as key:
            val, _reg_type = winreg.QueryValueEx(key, "MachineGuid")
            machine_guid = str(val).strip() if val is not None else ""
    except OSError as exc:
        raise CredentialStorageError(
            f"Không thể đọc MachineGuid từ Windows Registry ({subkey}): {exc}"
        ) from exc

    if not machine_guid:
        raise CredentialStorageError(
            "Giá trị MachineGuid trong Windows Registry bị rỗng."
        )

    return hashlib.sha256(machine_guid.encode("utf-8")).hexdigest().lower()


def _default_os_version() -> str:
    """Lấy chuỗi mô tả phiên bản hệ điều hành Windows hiện tại (phân biệt Windows 11 build >= 22000)."""
    from agent.utils.os_info import detect_os_display_name

    return detect_os_display_name(include_details=True)


def _default_device_name() -> str:
    """Lấy tên máy tính cục bộ."""
    node = (platform.node() or socket.gethostname() or "").strip()
    return node if node else "FAMILIO-AGENT"


class DpapiSecretStore:
    """
    Kho lưu trữ thông tin xác thực nhạy cảm trên đĩa bằng Windows DPAPI.

    Hỗ trợ 2 phạm vi (`dpapi_scope`):
    - `"current_user"` (mặc định — tương thích ngược 100%): dùng `CRYPTPROTECT_UI_FORBIDDEN (0x1)`
      và entropy dẫn xuất từ `device_fingerprint`.
    - `"local_machine"` (dành cho Windows Service `LocalSystem` kết hợp NTFS Protected DACL):
      dùng `CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE (0x5)` kèm additional entropy
      ổn định của ứng dụng + `device_fingerprint` để Admin đăng ký (`--enroll --dpapi-scope local_machine`)
      và Service `LocalSystem` giải mã trơn tru.

    Đảm bảo chung:
    - Luôn giải phóng `pbData` bằng `kernel32.LocalFree` trong `try...finally`.
    - Ghi file nguyên tử thông qua tệp tạm `.tmp` cùng thư mục rồi `os.replace`.
    - Chỉ lưu `device_id`, `refresh_token`, `policy_secret` (và metadata như
      `server_url`, `child_id`, `refresh_expires_at`, `server_time`).
      TUYỆT ĐỐI KHÔNG lưu `access_token` xuống ổ đĩa.
    """

    _ALLOWED_KEYS = frozenset({
        "device_id",
        "refresh_token",
        "policy_secret",
        "server_url",
        "child_id",
        "refresh_expires_at",
        "server_time",
    })

    def __init__(
        self,
        file_path: Path | str = DEFAULT_DPAPI_CREDENTIALS_PATH,
        *,
        entropy: bytes | str | None = None,
        dpapi_scope: str = DPAPI_SCOPE_CURRENT_USER,
    ) -> None:
        self.file_path: Path = Path(file_path)
        self._dpapi_scope: str = normalize_dpapi_scope(dpapi_scope)
        self._lock = threading.RLock()

        if entropy is None:
            fp_hex = get_device_fingerprint()
            if self._dpapi_scope == DPAPI_SCOPE_LOCAL_MACHINE:
                self._entropy_bytes: bytes = hashlib.sha256(
                    f"Familio-DPAPI-LocalMachine-v1|{fp_hex}".encode("utf-8")
                ).digest()
            else:
                self._entropy_bytes = hashlib.sha256(
                    f"Familio-DPAPI-CurrentUser-v1|{fp_hex}".encode("utf-8")
                ).digest()
        elif isinstance(entropy, str):
            self._entropy_bytes = entropy.encode("utf-8")
        elif isinstance(entropy, bytes):
            if not entropy:
                raise ValueError("entropy không được là chuỗi byte rỗng.")
            self._entropy_bytes = entropy
        else:
            raise TypeError("entropy phải là bytes, str hoặc None.")

    @property
    def dpapi_scope(self) -> str:
        """Phạm vi DPAPI hiện tại (`'current_user'` hoặc `'local_machine'`)."""
        return self._dpapi_scope

    @property
    def _dpapi_flags(self) -> int:
        if self._dpapi_scope == DPAPI_SCOPE_LOCAL_MACHINE:
            return CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
        return CRYPTPROTECT_UI_FORBIDDEN

    @property
    def _scope_label(self) -> str:
        return (
            "LOCAL_MACHINE"
            if self._dpapi_scope == DPAPI_SCOPE_LOCAL_MACHINE
            else "CURRENT_USER"
        )

    def __repr__(self) -> str:
        return f"<DpapiSecretStore path={str(self.file_path)!r} scope={self._scope_label!r}>"

    def exists(self) -> bool:
        """Kiểm tra tệp lưu trữ DPAPI có tồn tại trên đĩa hay không."""
        return self.file_path.is_file()

    def encrypt_bytes(self, plaintext_bytes: bytes) -> bytes:
        """
        Mã hóa `plaintext_bytes` bằng `CryptProtectData` theo phạm vi `dpapi_scope`
        (`CURRENT_USER` mặc định hoặc `LOCAL_MACHINE`) và `pOptionalEntropy`.
        """
        if not isinstance(plaintext_bytes, (bytes, bytearray)) or not plaintext_bytes:
            raise CredentialStorageError("Dữ liệu cần mã hóa DPAPI không được rỗng.")

        raw_in = bytes(plaintext_bytes)
        blob_in, _buf_in = _make_blob(raw_in)
        blob_entropy, _buf_entropy = _make_blob(self._entropy_bytes)
        blob_out = _DATA_BLOB()

        flags = self._dpapi_flags
        success = _crypt32.CryptProtectData(
            ctypes.byref(blob_in),
            "FamilioAgentCredentials",
            ctypes.byref(blob_entropy),
            None,
            None,
            flags,
            ctypes.byref(blob_out),
        )
        if not success:
            err_code = ctypes.GetLastError()
            raise CredentialStorageError(
                f"Mã hóa Windows DPAPI ({self._scope_label}) thất bại (win32 error={err_code})."
            )

        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            if blob_out.pbData:
                _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))

    def decrypt_bytes(self, ciphertext_bytes: bytes) -> bytes:
        """
        Giải mã `ciphertext_bytes` bằng `CryptUnprotectData` theo phạm vi `dpapi_scope`
        và `pOptionalEntropy`. Nếu dữ liệu bị sửa đổi hoặc hỏng -> ném `CredentialStorageError`.
        """
        if not isinstance(ciphertext_bytes, (bytes, bytearray)) or not ciphertext_bytes:
            raise CredentialStorageError("Dữ liệu mã hóa DPAPI bị rỗng hoặc không hợp lệ.")

        raw_in = bytes(ciphertext_bytes)
        blob_in, _buf_in = _make_blob(raw_in)
        blob_entropy, _buf_entropy = _make_blob(self._entropy_bytes)
        blob_out = _DATA_BLOB()

        flags = self._dpapi_flags
        success = _crypt32.CryptUnprotectData(
            ctypes.byref(blob_in),
            None,
            ctypes.byref(blob_entropy),
            None,
            None,
            flags,
            ctypes.byref(blob_out),
        )
        if not success:
            err_code = ctypes.GetLastError()
            raise CredentialStorageError(
                f"Giải mã Windows DPAPI ({self._scope_label}) thất bại: tệp tin đã bị chỉnh sửa, "
                f"bị hỏng hoặc không khớp phạm vi/thiết bị này (win32 error={err_code})."
            )

        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            if blob_out.pbData:
                _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))

    def save(
        self,
        data: dict[str, Any] | None = None,
        *,
        device_id: str | None = None,
        refresh_token: str | None = None,
        policy_secret: str | None = None,
        server_url: str | None = None,
        child_id: int | None = None,
        refresh_expires_at: int | None = None,
        server_time: int | None = None,
    ) -> None:
        """
        Mã hóa và ghi nguyên tử (atomic write: `.tmp` -> `os.replace`) thông tin
        xác thực xuống đĩa.
        Chỉ cho phép lưu `device_id`, `refresh_token`, `policy_secret` và metadata;
        tuyệt đối loại bỏ `access_token` nếu có trong dict đầu vào.
        """
        merged: dict[str, Any] = {}
        if data is not None:
            if not isinstance(data, dict):
                raise CredentialStorageError("Dữ liệu lưu vào DPAPI phải là kiểu dict.")
            merged.update(data)

        if device_id is not None:
            merged["device_id"] = device_id
        if refresh_token is not None:
            merged["refresh_token"] = refresh_token
        if policy_secret is not None:
            merged["policy_secret"] = policy_secret
        if server_url is not None:
            merged["server_url"] = server_url
        if child_id is not None:
            merged["child_id"] = child_id
        if refresh_expires_at is not None:
            merged["refresh_expires_at"] = refresh_expires_at
        if server_time is not None:
            merged["server_time"] = server_time

        # Tuyệt đối không bao giờ lưu access_token hoặc access_expires_at xuống ổ đĩa
        merged.pop("access_token", None)
        merged.pop("access_expires_at", None)

        dev_id = str(merged.get("device_id") or "").strip()
        ref_tok = str(merged.get("refresh_token") or "").strip()
        pol_sec = str(merged.get("policy_secret") or "").strip()

        if not dev_id:
            raise CredentialStorageError("Thiếu trường bắt buộc 'device_id' khi lưu DPAPI.")
        if not ref_tok:
            raise CredentialStorageError("Thiếu trường bắt buộc 'refresh_token' khi lưu DPAPI.")
        if not pol_sec:
            raise CredentialStorageError("Thiếu trường bắt buộc 'policy_secret' khi lưu DPAPI.")

        sanitized_payload: dict[str, Any] = {
            "device_id": dev_id,
            "refresh_token": ref_tok,
            "policy_secret": pol_sec,
        }
        for optional_key in ("server_url", "child_id", "refresh_expires_at", "server_time"):
            if optional_key in merged and merged[optional_key] is not None:
                sanitized_payload[optional_key] = merged[optional_key]

        json_bytes = json.dumps(
            sanitized_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

        encrypted_blob = self.encrypt_bytes(json_bytes)

        with self._lock:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.file_path.with_name(
                f"{self.file_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            )
            try:
                with open(tmp_path, "wb") as f:
                    f.write(encrypted_blob)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, self.file_path)
            except OSError as exc:
                try:
                    if tmp_path.exists():
                        tmp_path.unlink()
                except OSError:
                    pass
                raise CredentialStorageError(
                    f"Không thể ghi nguyên tử tệp DPAPI ({self.file_path}): {exc}"
                ) from exc

            # Ghi metadata phạm vi không chứa bí mật cho chế độ local_machine (hoặc dọn metadata cũ)
            meta_path = get_dpapi_metadata_path(self.file_path)
            if self._dpapi_scope == DPAPI_SCOPE_LOCAL_MACHINE:
                meta_tmp = meta_path.with_name(
                    f"{meta_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
                )
                try:
                    meta_bytes = json.dumps(
                        {"dpapi_scope": self._dpapi_scope, "version": 1},
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                    with open(meta_tmp, "wb") as mf:
                        mf.write(meta_bytes)
                        mf.flush()
                        os.fsync(mf.fileno())
                    os.replace(meta_tmp, meta_path)
                except OSError:
                    try:
                        if meta_tmp.exists():
                            meta_tmp.unlink()
                    except OSError:
                        pass
            elif meta_path.exists():
                try:
                    meta_path.unlink()
                except OSError:
                    pass

    # Bí danh tương thích
    save_credentials = save

    def load(self) -> dict[str, Any] | None:
        """
        Đọc và giải mã tệp DPAPI từ ổ đĩa.
        - Trả về `None` nếu tệp chưa tồn tại.
        - Ném `CredentialStorageError` nếu tệp bị hỏng, bị sửa đổi byte, không thể
          giải mã hoặc thiếu các trường bắt buộc (`device_id`, `refresh_token`, `policy_secret`).
        """
        with self._lock:
            if not self.file_path.exists():
                return None

            try:
                ciphertext_bytes = self.file_path.read_bytes()
            except OSError as exc:
                raise CredentialStorageError(
                    f"Không thể đọc tệp DPAPI ({self.file_path}): {exc}"
                ) from exc

        if not ciphertext_bytes:
            raise CredentialStorageError(
                f"Tệp lưu trữ DPAPI ({self.file_path}) bị rỗng (0 byte)."
            )

        decrypted_bytes = self.decrypt_bytes(ciphertext_bytes)

        try:
            payload = json.loads(decrypted_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CredentialStorageError(
                f"Dữ liệu sau giải mã DPAPI không phải JSON UTF-8 hợp lệ: {exc}"
            ) from exc

        if not isinstance(payload, dict):
            raise CredentialStorageError("Nội dung giải mã DPAPI không phải JSON object.")

        if "access_token" in payload:
            raise CredentialStorageError(
                "Vi phạm chính sách bảo mật: phát hiện access_token trong tệp DPAPI."
            )

        for req_key in ("device_id", "refresh_token", "policy_secret"):
            val = payload.get(req_key)
            if not isinstance(val, str) or not val.strip():
                raise CredentialStorageError(
                    f"Tệp DPAPI thiếu hoặc sai định dạng trường bắt buộc: {req_key!r}"
                )

        return payload

    # Bí danh tương thích
    load_credentials = load

    def update_refresh_token(
        self,
        new_refresh_token: str,
        *,
        refresh_expires_at: int | None = None,
        server_time: int | None = None,
    ) -> dict[str, Any]:
        """
        Xoay vòng (ghi đè nguyên tử) `refresh_token` mới xuống tệp DPAPI hiện có.
        """
        if not isinstance(new_refresh_token, str) or not new_refresh_token.strip():
            raise CredentialStorageError("refresh_token mới không được để trống.")

        with self._lock:
            current = self.load()
            if current is None:
                raise CredentialStorageError(
                    "Không thể xoay vòng refresh_token vì tệp DPAPI chưa tồn tại."
                )
            current["refresh_token"] = new_refresh_token.strip()
            if refresh_expires_at is not None:
                current["refresh_expires_at"] = int(refresh_expires_at)
            if server_time is not None:
                current["server_time"] = int(server_time)
            self.save(current)
            return current

    def clear(self) -> bool:
        """
        Xóa sạch tệp lưu trữ DPAPI trên đĩa (dùng khi thiết bị bị thu hồi 403 REVOKED
        hoặc khi refresh token hết hạn 401).
        Trả về True nếu đã xóa tệp, False nếu tệp không tồn tại.
        """
        with self._lock:
            meta_path = get_dpapi_metadata_path(self.file_path)
            if meta_path.exists():
                try:
                    meta_path.unlink()
                except OSError:
                    pass

            if not self.file_path.exists():
                return False
            try:
                self.file_path.unlink()
                return True
            except FileNotFoundError:
                return False
            except OSError as exc:
                raise CredentialStorageError(
                    f"Không thể xóa tệp DPAPI ({self.file_path}): {exc}"
                ) from exc

    delete = clear


def _split_server_urls(server_url: str) -> tuple[str, str]:
    """
    Chuẩn hóa `server_url` thành bộ `(origin_url, api_v1_url)` theo Hợp đồng 1:
    - Ví dụ `https://127.0.0.1:8443` -> `('https://127.0.0.1:8443', 'https://127.0.0.1:8443/api/v1')`
    - Ví dụ `https://127.0.0.1:8443/api/v1` -> `('https://127.0.0.1:8443', 'https://127.0.0.1:8443/api/v1')`
    """
    cleaned = (server_url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("server_url không được để trống.")
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"
    if cleaned.endswith("/api/v1"):
        origin = cleaned[: -len("/api/v1")]
        api_v1 = cleaned
    else:
        origin = cleaned
        api_v1 = f"{cleaned}/api/v1"
    return origin, api_v1


class AuthManager:
    """
    Quản lý xác thực Token và kết nối HTTPS cho Familio Agent theo Hợp đồng 1:
    - Giữ `access_token` hoàn toàn trên RAM (không bao giờ ghi xuống đĩa hay log).
    - Lưu `device_id`, `refresh_token`, `policy_secret` trong `DpapiSecretStore` (`CURRENT_USER`).
    - Tự động xử lý HTTP 401 bằng `threading.Lock` + Double-Checked Locking:
      chỉ gọi `POST /api/v1/auth/refresh` đúng 1 lần khi nhiều luồng cùng gặp 401,
      xoay vòng `refresh_token` xuống DPAPI và thử lại request ban đầu tối đa 1 lần.
    - Xử lý HTTP 403 (`REVOKED`): dừng retry, xóa sạch tệp DPAPI và RAM, ném `DeviceRevokedError`.
    - Bảo toàn tuyệt đối tệp DPAPI khi gặp lỗi mạng tạm thời (`Timeout`, `ConnectError`, HTTP `5xx`).
    """

    def __init__(
        self,
        server_url: str | None = None,
        *,
        secret_store: DpapiSecretStore | None = None,
        dpapi_path: Path | str = DEFAULT_DPAPI_CREDENTIALS_PATH,
        dpapi_scope: str = DPAPI_SCOPE_CURRENT_USER,
        cert_path: Path | str = DEFAULT_ROOT_CA_CERT_PATH,
        pin_path: Path | str | None = DEFAULT_ROOT_CA_PIN_PATH,
        expected_sha256: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        http_client: PinnedHttpxClient | None = None,
        timeout: httpx.Timeout | float | None = DEFAULT_HTTPX_TIMEOUT,
        device_fingerprint_fn: Any = get_device_fingerprint,
        rate_limit_default_sec: float = DEFAULT_RATE_LIMIT_BACKOFF_SEC,
        rate_limit_max_sec: float = MAX_RETRY_AFTER_SEC,
        retry_on_429: bool = False,
        sleep_fn: Callable[[float], None] | None = None,
        stop_event: threading.Event | None = None,
    ) -> None:
        self._store: DpapiSecretStore = (
            secret_store
            if secret_store is not None
            else DpapiSecretStore(file_path=dpapi_path, dpapi_scope=dpapi_scope)
        )
        self._cert_path = Path(cert_path)
        self._pin_path = Path(pin_path) if pin_path is not None else None
        self._expected_sha256 = expected_sha256
        self._ssl_context = ssl_context
        self._timeout = timeout
        self._device_fingerprint_fn = device_fingerprint_fn
        self.rate_limit_default_sec: float = max(0.0, float(rate_limit_default_sec))
        self.rate_limit_max_sec: float = max(0.0, float(rate_limit_max_sec))
        self.retry_on_429: bool = bool(retry_on_429)
        self._sleep_fn: Callable[[float], None] | None = sleep_fn
        self._stop_event: threading.Event | None = stop_event
        self.last_retry_after_sec: float | None = None

        # Lock đồng bộ cho luồng refresh token (Double-Checked Locking) và lazy HTTP client
        self._refresh_lock = threading.Lock()
        self._client_lock = threading.Lock()

        # Trạng thái giữ trên RAM
        self._access_token: str | None = None
        self._access_expires_at: int | None = None
        self._device_id: str | None = None
        self._child_id: int | None = None
        self._refresh_token: str | None = None
        self._refresh_expires_at: int | None = None
        self._policy_secret: str | None = None
        self._server_url: str | None = server_url.strip() if server_url else None

        # Nếu trên đĩa đã có tệp DPAPI hợp lệ, nạp thông tin định danh & refresh_token vào RAM
        if self._store.exists():
            stored = self._store.load()
            if stored is not None:
                self._device_id = stored.get("device_id")
                self._refresh_token = stored.get("refresh_token")
                self._policy_secret = stored.get("policy_secret")
                self._child_id = stored.get("child_id")
                self._refresh_expires_at = stored.get("refresh_expires_at")
                if not self._server_url and stored.get("server_url"):
                    self._server_url = str(stored["server_url"])

        self._owns_client = http_client is None
        self._client: PinnedHttpxClient | None = http_client

    def __repr__(self) -> str:
        has_token = self._access_token is not None
        return (
            f"<AuthManager device_id={self._device_id!r} "
            f"enrolled={self.is_enrolled} has_ram_access_token={has_token}>"
        )

    @property
    def access_token(self) -> str | None:
        """Trả về `access_token` hiện tại trên RAM (hoặc None nếu chưa có)."""
        return self._access_token

    @property
    def device_id(self) -> str | None:
        """Trả về `device_id` hiện tại của thiết bị."""
        return self._device_id

    @property
    def child_id(self) -> int | None:
        """Trả về `child_id` gắn với thiết bị."""
        return self._child_id

    @property
    def policy_secret(self) -> str | None:
        """Trả về `policy_secret` dùng để xác thực chữ ký HMAC-SHA256 của chính sách."""
        return self._policy_secret

    @property
    def secret_store(self) -> DpapiSecretStore:
        """Trả về đối tượng `DpapiSecretStore` đang sử dụng."""
        return self._store

    @property
    def dpapi_scope(self) -> str:
        """Trả về phạm vi DPAPI đang sử dụng (`'current_user'` hoặc `'local_machine'`)."""
        return self._store.dpapi_scope

    @property
    def is_enrolled(self) -> bool:
        """Kiểm tra thiết bị hiện có thông tin ghép đôi hợp lệ hay không."""
        return bool(
            self._device_id
            and self._refresh_token
            and self._policy_secret
            and self._store.exists()
        )

    def _get_client(self) -> PinnedHttpxClient:
        """Khởi tạo lười (lazy-init) hoặc trả về `PinnedHttpxClient` đã ghim Root CA (an toàn đa luồng)."""
        client = self._client
        if client is None:
            with self._client_lock:
                if self._client is None:
                    self._client = create_httpx_client(
                        cert_path=self._cert_path,
                        pin_path=self._pin_path,
                        expected_sha256=self._expected_sha256,
                        ssl_context=self._ssl_context,
                        timeout=self._timeout,
                    )
                    self._owns_client = True
                client = self._client
        return client

    def close(self) -> None:
        """Đóng HTTP client nếu do AuthManager tự khởi tạo."""
        with self._client_lock:
            if self._owns_client and self._client is not None:
                client = self._client
                self._client = None
                client.close()

    def __enter__(self) -> AuthManager:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _resolve_url(self, path: str, server_url_override: str | None = None) -> str:
        """
        Chuẩn hóa đường dẫn endpoint theo Hợp đồng 1 (`https://<SERVER>:8443/api/v1/...`).
        Hỗ trợ cả đường dẫn đầy đủ (`/api/v1/policy`), đường dẫn rút gọn (`/policy`),
        hoặc URL tuyệt đối (`https://...`).
        """
        raw_path = (path or "").strip()
        if raw_path.startswith("https://") or raw_path.startswith("http://"):
            return raw_path

        base = server_url_override or self._server_url
        if not base:
            raise ValueError("Chưa cấu hình server_url cho AuthManager.")

        origin_url, api_v1_url = _split_server_urls(base)
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path

        if raw_path == "/api/v1" or raw_path.startswith("/api/v1/"):
            return f"{origin_url}{raw_path}"
        return f"{api_v1_url}{raw_path}"

    def clear_session(self) -> None:
        """
        Xóa sạch token trên RAM và xóa tệp lưu trữ DPAPI trên đĩa.
        Chỉ được gọi khi thiết bị bị thu hồi (403 REVOKED) hoặc khi
        `/api/v1/auth/refresh` trả về 401 (refresh token hết hạn / không hợp lệ).
        """
        self._access_token = None
        self._access_expires_at = None
        self._device_id = None
        self._child_id = None
        self._refresh_token = None
        self._refresh_expires_at = None
        self._policy_secret = None
        self._store.clear()

    @staticmethod
    def _parse_error_payload(response: httpx.Response) -> tuple[str, str]:
        """
        Đọc `error_code` và `message` từ body lỗi chuẩn Hợp đồng 1 (Mục 4):
        `{"error_code": "...", "message": "..."}`.
        """
        try:
            body = response.json()
            if isinstance(body, dict):
                err_code = str(body.get("error_code") or "").strip()
                msg = str(body.get("message") or body.get("detail") or "").strip()
                return err_code, msg
        except Exception:
            pass
        return "", response.text[:200] if response.text else ""

    @classmethod
    def _is_revoked_403(cls, response: httpx.Response) -> bool:
        """
        Kiểm tra phản hồi HTTP 403 có phải trạng thái thu hồi thiết bị (`REVOKED`)
        theo Hợp đồng 1 (Mục 4) hay không.
        """
        if response.status_code != 403:
            return False
        err_code, msg = cls._parse_error_payload(response)
        if not err_code:
            # Trên các endpoint đã xác thực, HTTP 403 mặc định là bị thu hồi quyền
            return True
        return "REVOKED" in err_code.upper() or "REVOKED" in msg.upper()

    def enroll(
        self,
        server_url: str | None = None,
        enroll_code: str = "",
        device_name: str | None = None,
        *,
        os_version: str | None = None,
        agent_version: str = DEFAULT_AGENT_VERSION,
    ) -> dict[str, Any]:
        """
        Thực hiện luồng ghép đôi thiết bị theo Mục 2.1 Hợp đồng 1:
        `POST /api/v1/enroll`

        Request body:
        {
          "enroll_code": "A7K9-M2P4",
          "device_fingerprint": "<sha256_machine_guid>",
          "device_name": "LAPTOP-MINH",
          "os_version": "Windows 11 23H2 x64",
          "agent_version": "1.0.0"
        }

        Lưu `device_id`, `refresh_token`, `policy_secret` (và metadata) vào DPAPI (`CURRENT_USER`),
        và chỉ giữ `access_token` trên RAM.
        """
        # Hỗ trợ trường hợp gọi enroll(enroll_code="...") khi đã truyền server_url lúc khởi tạo
        target_server = (server_url or self._server_url or "").strip()
        if not target_server:
            raise ValueError("Phải cung cấp server_url khi gọi enroll().")

        code_clean = (enroll_code or "").strip()
        if not code_clean:
            raise ValueError("enroll_code không được để trống.")

        self._server_url = target_server
        enroll_url = self._resolve_url("/api/v1/enroll", server_url_override=target_server)
        fingerprint = self._device_fingerprint_fn()

        payload = {
            "enroll_code": code_clean,
            "device_fingerprint": fingerprint,
            "device_name": (device_name or _default_device_name()).strip(),
            "os_version": (os_version or _default_os_version()).strip(),
            "agent_version": (agent_version or DEFAULT_AGENT_VERSION).strip(),
        }

        client = self._get_client()
        response = client.post(
            enroll_url,
            content=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8"},
        )

        if response.status_code == 403:
            err_code, msg = self._parse_error_payload(response)
            if "REVOKED" in err_code.upper():
                self.clear_session()
                raise DeviceRevokedError(
                    f"Thiết bị đã bị thu hồi khi ghép đôi (403 REVOKED): {msg}"
                )
            raise AuthError(
                f"Ghép đôi thất bại (HTTP 403 - {err_code or 'FORBIDDEN'}): {msg}"
            )

        if response.status_code == 429:
            retry_after = parse_retry_after(
                response.headers,
                default_sec=self.rate_limit_default_sec,
                max_sec=self.rate_limit_max_sec,
            )
            self.last_retry_after_sec = retry_after
            err_code, msg = self._parse_error_payload(response)
            logger.warning(
                "[RATE LIMIT 429] /api/v1/enroll bị giới hạn tần suất (Retry-After=%.1fs).",
                retry_after,
            )
            raise RateLimitedError(
                f"Ghép đôi bị giới hạn tần suất (HTTP 429 {err_code}, chờ {retry_after:.1f}s): {msg}",
                retry_after_sec=retry_after,
            )

        if response.status_code != 200:
            err_code, msg = self._parse_error_payload(response)
            raise AuthError(
                f"Ghép đôi thất bại (HTTP {response.status_code} {err_code}): {msg}"
            )

        try:
            data = response.json()
        except Exception as exc:
            raise AuthError(f"Phản hồi /api/v1/enroll không phải JSON hợp lệ: {exc}") from exc

        if not isinstance(data, dict):
            raise AuthError("Phản hồi /api/v1/enroll phải là một JSON object.")

        for req_field in ("device_id", "access_token", "refresh_token", "policy_secret"):
            val = data.get(req_field)
            if not isinstance(val, str) or not val.strip():
                raise AuthError(
                    f"Phản hồi /api/v1/enroll thiếu trường bắt buộc: {req_field!r}"
                )

        device_id = data["device_id"].strip()
        access_token = data["access_token"].strip()
        refresh_token = data["refresh_token"].strip()
        policy_secret = data["policy_secret"].strip()
        child_id = int(data["child_id"]) if data.get("child_id") is not None else None
        access_expires_at = (
            int(data["access_expires_at"])
            if data.get("access_expires_at") is not None
            else None
        )
        refresh_expires_at = (
            int(data["refresh_expires_at"])
            if data.get("refresh_expires_at") is not None
            else None
        )
        server_time = (
            int(data["server_time"]) if data.get("server_time") is not None else None
        )

        # Lưu bền vững xuống DPAPI (TUYỆT ĐỐI KHÔNG có access_token)
        self._store.save(
            device_id=device_id,
            refresh_token=refresh_token,
            policy_secret=policy_secret,
            server_url=target_server,
            child_id=child_id,
            refresh_expires_at=refresh_expires_at,
            server_time=server_time,
        )

        # Cập nhật trạng thái trên RAM
        self._device_id = device_id
        self._child_id = child_id
        self._access_token = access_token
        self._access_expires_at = access_expires_at
        self._refresh_token = refresh_token
        self._refresh_expires_at = refresh_expires_at
        self._policy_secret = policy_secret

        logger.info("Ghép đôi thiết bị thành công (device_id=%s).", device_id)
        return {
            "device_id": device_id,
            "child_id": child_id,
            "child_name": str(data.get("child_name") or "").strip(),
            "display_name": str(data.get("display_name") or "").strip(),
            "access_expires_at": access_expires_at,
            "refresh_expires_at": refresh_expires_at,
            "server_time": server_time,
        }

    def _ensure_credentials_loaded(self) -> None:
        """Đảm bảo `device_id` và `refresh_token` đã được nạp từ DPAPI vào RAM."""
        if self._device_id and self._refresh_token and self._policy_secret:
            return
        stored = self._store.load()
        if stored is None:
            raise ReEnrollmentRequiredError(
                "Thiết bị chưa được ghép đôi hoặc không tìm thấy tệp lưu trữ DPAPI."
            )
        self._device_id = stored["device_id"]
        self._refresh_token = stored["refresh_token"]
        self._policy_secret = stored["policy_secret"]
        self._child_id = stored.get("child_id")
        self._refresh_expires_at = stored.get("refresh_expires_at")
        if not self._server_url and stored.get("server_url"):
            self._server_url = str(stored["server_url"])

    def _refresh_access_token_locked(self) -> str:
        """
        Gọi `POST /api/v1/auth/refresh` theo Mục 2.2 Hợp đồng 1.
        Hàm này BẮT BUỘC được gọi bên trong `with self._refresh_lock:`.

        - Cập nhật `access_token` mới trên RAM.
        - Xoay vòng ghi đè `refresh_token` mới xuống DPAPI (nếu Server cấp `refresh_token` mới,
          hoặc ghi đè lại `refresh_token` hiện hành cùng metadata mới).
        - Nếu `/api/v1/auth/refresh` trả về `401` -> xóa phiên cục bộ và ném `ReEnrollmentRequiredError`.
        - Nếu `/api/v1/auth/refresh` trả về `403 REVOKED` -> xóa phiên cục bộ và ném `DeviceRevokedError`.
        """
        self._ensure_credentials_loaded()
        assert self._device_id is not None
        assert self._refresh_token is not None

        refresh_url = self._resolve_url("/api/v1/auth/refresh")
        payload = {
            "device_id": self._device_id,
            "refresh_token": self._refresh_token,
        }

        client = self._get_client()
        response = client.post(
            refresh_url,
            content=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8"},
        )

        if response.status_code == 401:
            err_code, msg = self._parse_error_payload(response)
            self.clear_session()
            raise ReEnrollmentRequiredError(
                f"Làm mới token thất bại (HTTP 401 {err_code}): {msg or 'Refresh token hết hạn hoặc không hợp lệ.'}"
            )

        if response.status_code == 403 and self._is_revoked_403(response):
            err_code, msg = self._parse_error_payload(response)
            self.clear_session()
            raise DeviceRevokedError(
                f"Thiết bị đã bị thu hồi khi làm mới token (HTTP 403 {err_code}): {msg}"
            )

        if response.status_code == 429:
            retry_after = parse_retry_after(
                response.headers,
                default_sec=self.rate_limit_default_sec,
                max_sec=self.rate_limit_max_sec,
            )
            self.last_retry_after_sec = retry_after
            err_code, msg = self._parse_error_payload(response)
            logger.warning(
                "[RATE LIMIT 429] /api/v1/auth/refresh bị giới hạn tần suất (Retry-After=%.1fs).",
                retry_after,
            )
            # Lưu ý: HTTP 429 tuyệt đối KHÔNG được xóa DPAPI
            raise RateLimitedError(
                f"Làm mới token bị giới hạn tần suất (HTTP 429 {err_code}, chờ {retry_after:.1f}s): {msg}",
                retry_after_sec=retry_after,
            )

        if response.status_code != 200:
            err_code, msg = self._parse_error_payload(response)
            # Lưu ý: Lỗi 5xx không được xóa DPAPI
            raise AuthError(
                f"Không thể làm mới access_token (HTTP {response.status_code} {err_code}): {msg}"
            )

        try:
            data = response.json()
        except Exception as exc:
            raise AuthError(
                f"Phản hồi /api/v1/auth/refresh không phải JSON hợp lệ: {exc}"
            ) from exc

        if not isinstance(data, dict):
            raise AuthError("Phản hồi /api/v1/auth/refresh phải là JSON object.")

        new_access_token = data.get("access_token")
        if not isinstance(new_access_token, str) or not new_access_token.strip():
            raise AuthError("Phản hồi /api/v1/auth/refresh thiếu trường 'access_token'.")

        new_access_token = new_access_token.strip()
        self._access_token = new_access_token
        if data.get("access_expires_at") is not None:
            self._access_expires_at = int(data["access_expires_at"])

        # Xoay vòng refresh_token nếu Server trả về refresh_token mới (hoặc cập nhật lại DPAPI)
        rotated_refresh = data.get("refresh_token")
        if isinstance(rotated_refresh, str) and rotated_refresh.strip():
            self._refresh_token = rotated_refresh.strip()

        if data.get("refresh_expires_at") is not None:
            self._refresh_expires_at = int(data["refresh_expires_at"])

        server_time = (
            int(data["server_time"]) if data.get("server_time") is not None else None
        )

        self._store.update_refresh_token(
            self._refresh_token,
            refresh_expires_at=self._refresh_expires_at,
            server_time=server_time,
        )

        logger.info("Đã làm mới access_token và xoay vòng refresh_token cho device_id=%s.", self._device_id)
        return new_access_token

    def ensure_access_token(self) -> str:
        """
        Đảm bảo trên RAM đã có `access_token` hợp lệ (nếu chưa có sẽ tự động gọi
        `/api/v1/auth/refresh` một cách an toàn đa luồng bằng Double-Checked Locking).
        """
        self._ensure_credentials_loaded()
        tok = self._access_token
        if tok is None:
            with self._refresh_lock:
                if self._access_token is None:
                    self._refresh_access_token_locked()
                tok = self._access_token
        assert tok is not None
        return tok

    def refresh_access_token(self, failed_token: str | None = None) -> str:
        """
        Làm mới `access_token` qua `POST /api/v1/auth/refresh` có bảo vệ bằng
        `threading.Lock` + Double-Checked Locking (dùng khi WebSocket nhận mã `4001`
        hoặc khi cần chủ động làm mới token).
        """
        self._ensure_credentials_loaded()
        with self._refresh_lock:
            if (
                failed_token is not None
                and self._access_token is not None
                and self._access_token != failed_token
            ):
                return self._access_token
            return self._refresh_access_token_locked()

    def get_ssl_context(self) -> ssl.SSLContext:
        """
        Trả về `ssl.SSLContext` đã ghim cứng chứng chỉ Root CA (`build_pinned_ssl_context`)
        phục vụ kết nối WebSocket (`wss://`).
        """
        if self._ssl_context is not None:
            return self._ssl_context
        self._ssl_context = build_pinned_ssl_context(
            cert_path=self._cert_path,
            pin_path=self._pin_path,
            expected_sha256=self._expected_sha256,
        )
        return self._ssl_context

    def resolve_ws_url(
        self,
        path: str = "/api/v1/ws/agent",
        server_url_override: str | None = None,
    ) -> str:
        """
        Chuẩn hóa địa chỉ WebSocket `wss://<SERVER_LAN_IP>:8443/api/v1/ws/agent`
        theo Mục 1.1 & Mục 3 của `docs/api_contract_v1.md`.
        """
        raw_path = (path or "/api/v1/ws/agent").strip()
        if raw_path.startswith("wss://") or raw_path.startswith("ws://"):
            return raw_path

        http_url = self._resolve_url(raw_path, server_url_override=server_url_override)
        if http_url.startswith("https://"):
            return "wss://" + http_url[len("https://") :]
        if http_url.startswith("http://"):
            return "ws://" + http_url[len("http://") :]
        return f"wss://{http_url}"

    def _wait_interruptible(
        self,
        delay_sec: float,
        stop_event: threading.Event | None = None,
    ) -> bool:
        """
        Chờ trong `delay_sec` giây mà vẫn tôn trọng `stop_event` (trả về `False` nếu bị hủy sớm).
        """
        wait_s = max(0.0, float(delay_sec))
        ev = stop_event if stop_event is not None else self._stop_event
        if wait_s <= 0.0:
            return not (ev is not None and ev.is_set())
        if self._sleep_fn is not None:
            if ev is not None and ev.is_set():
                return False
            self._sleep_fn(wait_s)
            return not (ev is not None and ev.is_set())
        if ev is not None:
            interrupted = ev.wait(timeout=wait_s)
            return not interrupted
        time.sleep(wait_s)
        return True

    def _annotate_429_response(self, response: httpx.Response) -> float:
        """Parse header `Retry-After` cho phản hồi HTTP 429 và gắn `retry_after_sec` lên response."""
        retry_after = parse_retry_after(
            response.headers,
            default_sec=self.rate_limit_default_sec,
            max_sec=self.rate_limit_max_sec,
        )
        self.last_retry_after_sec = retry_after
        try:
            setattr(response, "retry_after_sec", retry_after)
        except Exception:
            pass
        logger.warning(
            "[RATE LIMIT 429] Máy chủ giới hạn tần suất (Retry-After=%.1fs).",
            retry_after,
        )
        return retry_after

    def request(
        self,
        method: str,
        path: str,
        *,
        retry_on_429: bool | None = None,
        stop_event: threading.Event | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """
        Gửi HTTP request tới Server có đính kèm header `Authorization: Bearer <access_token>`.

        Quy tắc xử lý:
        1. **HTTP 401 (Hết hạn `access_token`):**
           - Dùng `threading.Lock` + **Double-Checked Locking**: lưu `used_token` trước khi gửi;
             khi vào trong Lock, nếu `self._access_token` đã khác `used_token` (do luồng khác
             vừa refresh xong) thì dùng ngay `self._access_token` mới mà KHÔNG gọi `/api/v1/auth/refresh` lần 2.
           - Nếu chưa luồng nào refresh, gọi `_refresh_access_token_locked()` rồi thử lại request
             ban đầu **TỐI ĐA 1 LẦN**.
           - Nếu sau khi thử lại 1 lần vẫn nhận `401`, không lặp tiếp mà trả về response / ném lỗi.
        2. **HTTP 403 (`REVOKED` theo Hợp đồng 1):**
           - Dừng hẳn retry, xóa sạch tệp DPAPI và token trên RAM, ném `DeviceRevokedError`.
        3. **HTTP 429 (`Too Many Requests` theo Hợp đồng 1):**
           - Đọc header `Retry-After` (không phân biệt hoa/thường, giới hạn trần `300.0s`, fallback
             về `rate_limit_default_sec` nếu thiếu/sai định dạng) và gắn `response.retry_after_sec`.
           - Nếu `retry_on_429=True`, chờ tạm hoãn an toàn (tôn trọng `stop_event`) rồi thử lại 1 lần.
        4. **Lỗi mạng tạm thời (`Timeout`, `ConnectError`, HTTP `5xx`):**
           - Tuyệt đối KHÔNG xóa tệp DPAPI cục bộ.
        """
        self._ensure_credentials_loaded()

        # Nếu trên RAM chưa có access_token (ví dụ tiến trình vừa khởi động lại từ DPAPI),
        # dùng Double-Checked Locking để lấy access_token đầu tiên.
        used_token = self._access_token
        if used_token is None:
            with self._refresh_lock:
                if self._access_token is None:
                    self._refresh_access_token_locked()
                used_token = self._access_token

        assert used_token is not None
        url = self._resolve_url(path)
        client = self._get_client()

        raw_headers = kwargs.pop("headers", None)
        headers: dict[str, str] = dict(raw_headers) if raw_headers else {}
        headers["Authorization"] = f"Bearer {used_token}"
        if (
            method.upper() in ("POST", "PUT", "PATCH")
            and "Content-Type" not in headers
            and "content-type" not in {k.lower() for k in headers}
            and ("json" in kwargs or "content" in kwargs)
        ):
            headers["Content-Type"] = "application/json; charset=utf-8"

        response = client.request(method.upper(), url, headers=headers, **kwargs)

        # Trường hợp 1: Thiết bị bị thu hồi (HTTP 403 REVOKED)
        if response.status_code == 403 and self._is_revoked_403(response):
            err_code, msg = self._parse_error_payload(response)
            self.clear_session()
            raise DeviceRevokedError(
                f"Thiết bị đã bị thu hồi quyền ghép đôi (HTTP 403 {err_code or 'REVOKED'}): {msg}"
            )

        # Trường hợp 2: Access Token hết hạn (HTTP 401) -> Double-Checked Locking + Retry tối đa 1 lần
        if response.status_code == 401:
            with self._refresh_lock:
                if self._access_token is not None and self._access_token != used_token:
                    new_token = self._access_token
                else:
                    new_token = self._refresh_access_token_locked()

            retry_headers = dict(headers)
            retry_headers["Authorization"] = f"Bearer {new_token}"
            retry_response = client.request(
                method.upper(), url, headers=retry_headers, **kwargs
            )

            if retry_response.status_code == 403 and self._is_revoked_403(retry_response):
                err_code, msg = self._parse_error_payload(retry_response)
                self.clear_session()
                raise DeviceRevokedError(
                    f"Thiết bị đã bị thu hồi quyền ghép đôi (HTTP 403 {err_code or 'REVOKED'}): {msg}"
                )

            if retry_response.status_code == 429:
                self._annotate_429_response(retry_response)

            return retry_response

        # Trường hợp 3: Vượt giới hạn tần suất (HTTP 429 Too Many Requests)
        if response.status_code == 429:
            retry_after = self._annotate_429_response(response)
            should_retry = (
                self.retry_on_429 if retry_on_429 is None else bool(retry_on_429)
            )
            if should_retry and self._wait_interruptible(
                retry_after, stop_event=stop_event
            ):
                retry_response = client.request(
                    method.upper(), url, headers=headers, **kwargs
                )
                if retry_response.status_code == 403 and self._is_revoked_403(
                    retry_response
                ):
                    err_code, msg = self._parse_error_payload(retry_response)
                    self.clear_session()
                    raise DeviceRevokedError(
                        f"Thiết bị đã bị thu hồi quyền ghép đôi (HTTP 403 {err_code or 'REVOKED'}): {msg}"
                    )
                if retry_response.status_code == 429:
                    self._annotate_429_response(retry_response)
                return retry_response

        return response


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m agent.network.auth_manager",
        description="Công cụ CLI kiểm thử kết nối TLS 1.2+ Certificate Pinning và Quản lý Xác thực Token (Familio Agent).",
    )
    parser.add_argument(
        "--check-tls",
        action="store_true",
        help="Kiểm tra kết nối TLS 1.2+ và đối chiếu Certificate Pinning với Server.",
    )
    parser.add_argument(
        "--enroll",
        metavar="CODE",
        type=str,
        default=None,
        help="Chạy luồng ghép đôi thiết bị với mã CODE 8 ký tự và lưu credential vào DPAPI.",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Kiểm tra trạng thái ghép đôi và tính toàn vẹn của tệp DPAPI cục bộ (không in token).",
    )
    parser.add_argument(
        "--server",
        metavar="URL",
        type=str,
        default=None,
        help="Địa chỉ máy chủ OGK-Server (ví dụ: https://172.16.0.33:8443).",
    )
    parser.add_argument(
        "--device-name",
        metavar="NAME",
        type=str,
        default=None,
        help="Tên thiết bị tùy chọn khi chạy --enroll.",
    )
    parser.add_argument(
        "--dpapi-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_DPAPI_CREDENTIALS_PATH),
        help="Đường dẫn tệp lưu trữ DPAPI (mặc định: C:\\ProgramData\\Familio\\auth_credentials.dpapi).",
    )
    parser.add_argument(
        "--dpapi-scope",
        choices=(DPAPI_SCOPE_CURRENT_USER, DPAPI_SCOPE_LOCAL_MACHINE),
        default=None,
        help=(
            "Phạm vi mã hóa Windows DPAPI: 'current_user' (mặc định) hoặc 'local_machine' "
            "(dành cho Windows Service chạy dưới LocalSystem)."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = _build_cli_parser()
    args = parser.parse_args(argv)

    if not (args.check_tls or args.enroll or args.status):
        parser.print_help()
        return 1

    try:
        if args.check_tls:
            if not args.server:
                print("[LỖI] Vui lòng chỉ định --server <URL> khi dùng --check-tls.", file=sys.stderr)
                return 2
            info = check_tls_connection(args.server)
            print(
                f"[TLS OK] Kết nối thành công tới {info['host']}:{info['port']} | "
                f"Giao thức: {info['tls_version']} | Cipher: {info['cipher']} | "
                f"Root CA Pinning: KHỚP ({info['pinned_root_ca_sha256'][:16]}...)"
            )

        if args.enroll:
            if not args.server:
                print("[LỖI] Vui lòng chỉ định --server <URL> khi dùng --enroll.", file=sys.stderr)
                return 2
            enroll_scope = normalize_dpapi_scope(args.dpapi_scope)
            with AuthManager(
                server_url=args.server,
                dpapi_path=args.dpapi_path,
                dpapi_scope=enroll_scope,
            ) as mgr:
                result = mgr.enroll(
                    server_url=args.server,
                    enroll_code=args.enroll,
                    device_name=args.device_name,
                )
                scope_label = enroll_scope.upper()
                print(
                    f"[ENROLL OK] Ghép đôi thành công | device_id={result['device_id']} | "
                    f"child_id={result['child_id']} | Đã lưu DPAPI ({scope_label}) an toàn."
                )

        if args.status:
            detected_scope = args.dpapi_scope or read_dpapi_scope_metadata(args.dpapi_path)
            status_scope = normalize_dpapi_scope(detected_scope)
            store = DpapiSecretStore(file_path=args.dpapi_path, dpapi_scope=status_scope)
            if not store.exists():
                print("[STATUS] Chưa ghép đôi (không tìm thấy tệp credential DPAPI).")
                return 0
            loaded = store.load()
            if loaded is None:
                print("[STATUS] Chưa ghép đôi.")
                return 0
            print(
                f"[STATUS] Đã ghép đôi hợp lệ | device_id={loaded.get('device_id')} | "
                f"server_url={loaded.get('server_url', 'N/A')} | "
                f"dpapi_scope={status_scope} | "
                "Credential DPAPI: HỢP LỆ (token đã được ẩn bảo mật)."
            )

        return 0
    except CertificatePinningError as exc:
        print(f"[LỖI BẢO MẬT TLS/PINNING] {exc}", file=sys.stderr)
        return 3
    except CredentialStorageError as exc:
        print(f"[LỖI LƯU TRỮ DPAPI] {exc}", file=sys.stderr)
        return 4
    except AuthError as exc:
        print(f"[LỖI XÁC THỰC] {exc}", file=sys.stderr)
        return 5
    except Exception as exc:
        print(f"[LỖI KẾT NỐI] {exc}", file=sys.stderr)
        return 6


if __name__ == "__main__":
    raise SystemExit(main())
