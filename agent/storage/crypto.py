"""
Module bảo mật dữ liệu cục bộ cho Familio Agent:
- Mã hóa / giải mã bí mật bằng Windows DPAPI (CRYPTPROTECT_LOCAL_MACHINE).
- Sinh mã định danh phần cứng cố định (device_fingerprint) bằng SHA-256.
- Tính toán và xác thực chữ ký toàn vẹn chính sách (HMAC-SHA256) theo Hợp đồng 1.
"""

import base64
import binascii
import ctypes
from ctypes import wintypes
import hashlib
import hmac
import json
import platform
import winreg
from typing import Any

# Cờ chuẩn của Windows DPAPI (wincrypt.h)
CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4

# Chuỗi entropy cố định của ứng dụng Familio để tăng cường cô lập dữ liệu DPAPI trên cùng máy
DPAPI_ENTROPY = b"Familio-Agent-DPAPI-v1"


class _DATA_BLOB(ctypes.Structure):
    """Cấu trúc DATA_BLOB dùng cho Windows CryptProtectData / CryptUnprotectData."""

    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


_crypt32 = ctypes.windll.crypt32
_kernel32 = ctypes.windll.kernel32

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


def encrypt_secret(plaintext: str) -> str:
    """
    Mã hóa chuỗi bí mật bằng Windows DPAPI với cờ CRYPTPROTECT_LOCAL_MACHINE.
    Trả về chuỗi Base64 để lưu trữ an toàn trong SQLite.
    """
    if not isinstance(plaintext, str) or plaintext == "":
        raise ValueError("Chuỗi plaintext cần mã hóa không hợp lệ hoặc bị rỗng.")

    raw_bytes = plaintext.encode("utf-8")
    blob_in, _buf_in = _make_blob(raw_bytes)
    blob_entropy, _buf_entropy = _make_blob(DPAPI_ENTROPY)
    blob_out = _DATA_BLOB()

    flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN
    success = _crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "FamilioSecret",
        ctypes.byref(blob_entropy),
        None,
        None,
        flags,
        ctypes.byref(blob_out),
    )
    if not success:
        err_code = ctypes.GetLastError()
        raise RuntimeError(f"Mã hóa Windows DPAPI thất bại (mã lỗi: {err_code}).")

    try:
        encrypted_bytes = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        if blob_out.pbData:
            _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))

    return base64.b64encode(encrypted_bytes).decode("ascii")


def decrypt_secret(ciphertext_b64: str) -> str:
    """
    Giải mã chuỗi Base64 đã được mã hóa bởi encrypt_secret() thông qua Windows DPAPI.
    Raise ValueError nếu chuỗi rỗng, sai định dạng Base64 hoặc dữ liệu ciphertext bị hỏng.
    """
    if not isinstance(ciphertext_b64, str) or not ciphertext_b64.strip():
        raise ValueError("Chuỗi ciphertext_b64 không được để trống.")

    try:
        encrypted_bytes = base64.b64decode(ciphertext_b64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Dữ liệu Base64 không hợp lệ: {exc}") from exc

    if not encrypted_bytes:
        raise ValueError("Dữ liệu sau giải mã Base64 bị rỗng.")

    blob_in, _buf_in = _make_blob(encrypted_bytes)
    blob_entropy, _buf_entropy = _make_blob(DPAPI_ENTROPY)
    blob_out = _DATA_BLOB()

    success = _crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        ctypes.byref(blob_entropy),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not success:
        err_code = ctypes.GetLastError()
        raise ValueError(
            f"Giải mã Windows DPAPI thất bại — dữ liệu bị hỏng hoặc không thuộc máy này (mã lỗi: {err_code})."
        )

    try:
        decrypted_bytes = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        if blob_out.pbData:
            _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))

    try:
        return decrypted_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Dữ liệu giải mã không phải chuỗi UTF-8 hợp lệ: {exc}") from exc


def _read_registry_value(subkey: str, value_name: str) -> str:
    """Đọc giá trị chuỗi từ HKLM trên Windows x64 (KEY_WOW64_64KEY), trả về chuỗi rỗng nếu không có."""
    try:
        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, access) as key:
            val, _reg_type = winreg.QueryValueEx(key, value_name)
            if val is None:
                return ""
            return str(val).strip()
    except OSError:
        return ""


def get_device_fingerprint() -> str:
    """
    Sinh mã định danh thiết bị (SHA-256, 64 ký tự hex viết thường) từ MachineGuid
    và thông tin phần cứng cố định trong Registry (SMBIOS/SystemInformation).
    Tuyệt đối không sử dụng địa chỉ MAC của card mạng.
    """
    machine_guid = _read_registry_value(
        r"SOFTWARE\Microsoft\Cryptography", "MachineGuid"
    )

    # Đọc thông tin phần cứng cố định từ nhánh SMBIOS/SystemInformation của Windows Registry
    sys_info_key = r"SYSTEM\CurrentControlSet\Control\SystemInformation"
    bios_key = r"HARDWARE\DESCRIPTION\System\BIOS"

    hardware_parts = [
        _read_registry_value(sys_info_key, "ComputerHardwareId"),
        _read_registry_value(sys_info_key, "BIOSSerialNumber"),
        _read_registry_value(bios_key, "BaseBoardManufacturer"),
        _read_registry_value(bios_key, "BaseBoardProduct"),
        _read_registry_value(bios_key, "SystemProductName"),
    ]
    hw_combined = "|".join(part for part in hardware_parts if part)

    if not hw_combined:
        # Fallback an toàn nếu các trường SMBIOS trong Registry đều rỗng
        hw_combined = f"{platform.machine()}|{platform.processor()}|Familio-HW-Fallback"

    if not machine_guid:
        machine_guid = f"FallbackGuid-{platform.node()}"

    raw_fingerprint = f"Familio-v1|guid={machine_guid}|hw={hw_combined}"
    return hashlib.sha256(raw_fingerprint.encode("utf-8")).hexdigest().lower()


def compute_policy_hmac(policy_obj: dict[str, Any], policy_secret_hex: str) -> str:
    """
    Tính chữ ký HMAC-SHA256 (chuỗi hex viết thường) cho đối tượng policy
    theo chuẩn Canonical JSON của Hợp đồng 1.
    """
    if not isinstance(policy_obj, dict):
        raise ValueError("policy_obj bắt buộc phải là kiểu dict.")
    if not isinstance(policy_secret_hex, str) or not policy_secret_hex.strip():
        raise ValueError("policy_secret_hex không được để trống.")

    try:
        secret_bytes = bytes.fromhex(policy_secret_hex.strip())
    except ValueError as exc:
        raise ValueError(f"policy_secret_hex không phải chuỗi hex hợp lệ: {exc}") from exc

    canonical = json.dumps(
        policy_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    return hmac.new(
        secret_bytes,
        canonical,
        hashlib.sha256,
    ).hexdigest()


def verify_policy_hmac(
    policy_obj: dict[str, Any],
    policy_secret_hex: str,
    expected_signature: str,
) -> bool:
    """
    Kiểm tra tính toàn vẹn của đối tượng policy bằng chữ ký HMAC-SHA256.
    Sử dụng hmac.compare_digest() để chống tấn công timing attack.
    """
    if not isinstance(expected_signature, str) or not expected_signature.strip():
        return False

    try:
        computed_sig = compute_policy_hmac(policy_obj, policy_secret_hex)
    except ValueError:
        return False

    return hmac.compare_digest(
        computed_sig.lower(),
        expected_signature.strip().lower(),
    )
