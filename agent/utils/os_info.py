"""Accurate Windows OS version detection (distinguishes Windows 11 build >= 22000 from Windows 10)."""

from __future__ import annotations

import platform
import re
import sys


def _read_windows_build_from_registry() -> int | None:
    if sys.platform != "win32":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            0,
            winreg.KEY_READ,
        ) as key:
            raw_val, _ = winreg.QueryValueEx(key, "CurrentBuildNumber")
            return int(str(raw_val).strip())
    except Exception:
        return None


def _extract_build_number(
    *,
    build: int | None = None,
    version: str | None = None,
    allow_live_probe: bool = True,
) -> int | None:
    if build is not None:
        return int(build)
    if allow_live_probe and sys.platform == "win32":
        try:
            ver_info = sys.getwindowsversion()
            b = getattr(ver_info, "build", None)
            if isinstance(b, int) and b > 0:
                return b
        except Exception:
            pass
    ver_str = version if version is not None else (platform.version() if allow_live_probe else "")
    if ver_str:
        m = re.search(r"\d+\.\d+\.(\d+)", str(ver_str))
        if m:
            try:
                return int(m.group(1))
            except ValueError:
                pass
    if allow_live_probe:
        return _read_windows_build_from_registry()
    return None


def detect_os_display_name(
    *,
    include_details: bool = False,
    system_name: str | None = None,
    release: str | None = None,
    version: str | None = None,
    build: int | None = None,
    arch: str | None = None,
) -> str:
    """
    Trả về tên hệ điều hành chính xác (phân biệt Windows 11 khi build >= 22000 thay vì báo nhầm Windows 10).
    """
    is_mocked = any(v is not None for v in (system_name, release, version, build, arch))
    sys_name = str(system_name if system_name is not None else platform.system()).strip() or "Windows"
    rel = str(release if release is not None else platform.release()).strip()
    ver = str(version if version is not None else platform.version()).strip()
    machine = str(arch if arch is not None else (platform.machine() or "x64")).strip()

    if sys_name.lower() == "windows":
        build_num = _extract_build_number(
            build=build,
            version=ver,
            allow_live_probe=not is_mocked,
        )
        if rel == "10" and build_num is not None and build_num >= 22000:
            rel = "11"
        base_name = f"Windows {rel}".strip()
        if include_details:
            if ver:
                return f"{base_name} ({ver}) {machine}".strip()
            return f"{base_name} {machine}".strip()
        return base_name

    base_name = f"{sys_name} {rel}".strip()
    if include_details and ver:
        return f"{base_name} ({ver}) {machine}".strip()
    return base_name
