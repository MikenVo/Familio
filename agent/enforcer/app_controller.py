"""
Module kiểm soát ứng dụng (Blacklist), hạn mức thời gian theo nhóm (Group Budgets)
và bộ điều phối kết hợp EnforcerCoordinator (ScreenTimeEnforcer + AppController).

Đặc điểm kỹ thuật:
- Nhận diện ứng dụng 2 tầng: Ưu tiên mã băm SHA-256 (hashlib.file_digest có LRU cache theo
  (exe_path_lower, st_mtime_ns, st_size)) để chống đổi tên file .exe; tự động dự phòng (fallback)
  theo tên tiến trình (.exe) cho các ứng dụng Windows Store/UWP trong WindowsApps khi bị AccessDenied.
- System Whitelist cứng bảo vệ tuyệt đối các tiến trình hệ thống Windows và tiến trình Agent.
- Đóng ứng dụng an toàn: terminate() -> psutil.wait_procs(timeout=2.0s) -> kill().
- Đồng bộ tuyệt đối với ScreenTimeEnforcer qua EnforcerCoordinator trên cùng bảng sync_state SQLite.
"""

import argparse
from collections import OrderedDict
from collections.abc import Callable, Iterable
import ctypes
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import logging
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from typing import Any
import winreg

import psutil

from agent.enforcer.screentime import (
    DEFAULT_TMP_TEST_DIR,
    ScreenTimeEnforcer,
    SystemAudioController,
    _to_utc7_datetime,
    build_default_schedule_7x48,
    validate_test_lock_min,
)
from agent.storage.db import TZ_UTC7, LocalStorage

logger = logging.getLogger(__name__)

# Danh sách tiến trình hệ thống và công cụ cốt lõi tuyệt đối không bao giờ bị đóng
SYSTEM_WHITELIST_EXES: frozenset[str] = frozenset({
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "applicationframehost.exe",
    "taskmgr.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
    "dllhost.exe",
    "spoolsv.exe",
    "audiodg.exe",
    "python.exe",
    "pythonw.exe",
    "pythonservice.exe",
    "familio_agent.exe",
    "familio_tray.exe",
    "familiotray.exe",
    "familio-tray.exe",
    "code.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "windowsterminal.exe",
    "conhost.exe",
})

# Các PID hệ thống đặc biệt của Windows
SYSTEM_PROTECTED_PIDS: frozenset[int] = frozenset({0, 4})

# Tập tiến trình hệ thống/nền Windows bổ sung cần lọc khỏi danh sách ứng dụng thân thiện gửi cho phụ huynh
NON_USER_BACKGROUND_EXES: frozenset[str] = SYSTEM_WHITELIST_EXES | frozenset({
    "searchapp.exe",
    "searchindexer.exe",
    "taskhostw.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "lockapp.exe",
    "logonui.exe",
    "wmiprvse.exe",
    "dashost.exe",
    "lsaiso.exe",
    "ntoskrnl.exe",
    "werfault.exe",
    "wudfhost.exe",
    "msiexec.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
    "sppsvc.exe",
    "vmmem",
    "vmmemwsl",
    "wslhost.exe",
    "widgets.exe",
    "widgetservice.exe",
    "phoneexperiencehost.exe",
    "onedrive.exe",
    "nvcontainer.exe",
    "nvdisplay.container.exe",
    "igfxem.exe",
    "rtkauduservice64.exe",
    "realtek.exe",
    "familio.exe",
    "parentio.exe",
    "uvicorn.exe",
})

# Bảng ánh xạ tên hiển thị thân thiện cho các ứng dụng & trò chơi phổ biến
FRIENDLY_APP_NAMES: dict[str, str] = {
    "chrome.exe": "Google Chrome",
    "msedge.exe": "Microsoft Edge",
    "firefox.exe": "Mozilla Firefox",
    "brave.exe": "Brave",
    "opera.exe": "Opera",
    "coccoc.exe": "Cốc Cốc",
    "browser.exe": "Cốc Cốc",
    "robloxplayerbeta.exe": "Roblox",
    "robloxplayerlauncher.exe": "Roblox",
    "roblox.exe": "Roblox",
    "windows10universal.exe": "Roblox",
    "robloxstudiobeta.exe": "Roblox Studio",
    "minecraft.exe": "Minecraft",
    "minecraftlauncher.exe": "Minecraft",
    "javaw.exe": "Minecraft / Java",
    "acs.exe": "Assetto Corsa",
    "assettocorsa.exe": "Assetto Corsa",
    "content manager.exe": "Assetto Corsa",
    "valorant.exe": "Valorant",
    "valorant-win64-shipping.exe": "Valorant",
    "leagueclient.exe": "League of Legends",
    "league of legends.exe": "League of Legends",
    "genshinimpact.exe": "Genshin Impact",
    "cs2.exe": "Counter-Strike 2",
    "dota2.exe": "Dota 2",
    "gta5.exe": "Grand Theft Auto V",
    "steam.exe": "Steam",
    "epicgameslauncher.exe": "Epic Games",
    "discord.exe": "Discord",
    "telegram.exe": "Telegram",
    "zalo.exe": "Zalo",
    "messenger.exe": "Messenger",
    "spotify.exe": "Spotify",
    "vlc.exe": "VLC Media Player",
    "obs64.exe": "OBS Studio",
    "capcut.exe": "CapCut",
    "zoom.exe": "Zoom",
    "teams.exe": "Microsoft Teams",
    "ms-teams.exe": "Microsoft Teams",
    "winword.exe": "Microsoft Word",
    "excel.exe": "Microsoft Excel",
    "powerpnt.exe": "Microsoft PowerPoint",
    "onenote.exe": "Microsoft OneNote",
    "notepad.exe": "Notepad",
    "mspaint.exe": "Paint",
    "calc.exe": "Calculator",
    "calculatorapp.exe": "Calculator",
    "photoshop.exe": "Adobe Photoshop",
    "premiere.exe": "Adobe Premiere Pro",
    "blender.exe": "Blender",
    "anki.exe": "Anki",
    "scratch.exe": "Scratch",
}

_SAFE_USER_WINDOWS_APPS: frozenset[str] = frozenset({
    "mspaint.exe",
    "notepad.exe",
    "calc.exe",
    "wordpad.exe",
    "snippingtool.exe",
})

_PE_DESC_CACHE: dict[str, str] = {}
_GENERIC_PE_NAMES: frozenset[str] = frozenset({
    "application",
    "host process",
    "windows host process",
    "microsoft® windows® operating system",
    "windows operating system",
    "bootstrapper",
    "launcher",
})


def _read_pe_friendly_name(exe_path: str | None) -> str:
    """Đọc FileDescription / ProductName từ metadata tệp .exe Windows (có cache an toàn)."""
    if not exe_path or sys.platform != "win32":
        return ""
    norm = str(exe_path).strip()
    if not norm:
        return ""
    if norm in _PE_DESC_CACHE:
        return _PE_DESC_CACHE[norm]
    resolved = ""
    try:
        import win32api  # type: ignore[import-untyped]

        trans = win32api.GetFileVersionInfo(norm, r"\VarFileInfo\Translation")
        if trans:
            lang, cp = trans[0]
            for field in ("FileDescription", "ProductName"):
                val = win32api.GetFileVersionInfo(
                    norm, rf"\StringFileInfo\{lang:04X}{cp:04X}\{field}"
                )
                if isinstance(val, str):
                    clean = val.strip()
                    if clean and clean.lower() not in _GENERIC_PE_NAMES and len(clean) <= 64:
                        resolved = clean
                        break
    except Exception:
        resolved = ""
    _PE_DESC_CACHE[norm] = resolved
    return resolved


def resolve_friendly_app_name(exe_name: str, exe_path: str | None = None) -> str:
    """Chuyển tên tệp `.exe` thành tên ứng dụng thân thiện (ưu tiên bảng chuẩn -> PE metadata -> chuẩn hóa tên)."""
    clean_exe = str(exe_name or "").strip().lower()
    if not clean_exe:
        return ""
    if clean_exe in FRIENDLY_APP_NAMES:
        return FRIENDLY_APP_NAMES[clean_exe]
    pe_name = _read_pe_friendly_name(exe_path)
    if pe_name:
        return pe_name
    stem = clean_exe[:-4] if clean_exe.endswith(".exe") else clean_exe
    stem = stem.replace("_", " ").replace("-", " ").strip()
    return " ".join(w.capitalize() for w in stem.split()) or clean_exe


_NOISY_BACKGROUND_SUBSTRINGS: tuple[str, ...] = (
    "crashhandler",
    "crashpad",
    "addinhost",
    "healthmonitor",
    "mousocoreworker",
    "obs-ffmpeg-mux",
    "obs_ffmpeg_mux",
    "vantage",
    "updater",
    "storedesktopextension",
    "edgegameassist",
    "configserviceagent",
    "serviceagent",
)

_NOISY_BACKGROUND_PREFIXES: tuple[str, ...] = (
    "gamebar",
    "vantage",
    "updater",
    "installer",
    "setup",
)


def is_user_reportable_app(
    *,
    pid: int | None = None,
    name: str | None = None,
    exe_path: str | None = None,
    agent_pid: int | None = None,
) -> bool:
    """
    Chỉ giữ ứng dụng người dùng thực sự để báo cáo lên danh sách gạt công tắc của phụ huynh;
    loại bỏ hoàn toàn tiến trình hệ thống Windows, helper/dịch vụ nền nhiễu và chính tiến trình Familio.
    """
    if is_system_whitelisted(pid=pid, name=name, exe_path=exe_path, agent_pid=agent_pid):
        return False
    clean_name = str(name or "").strip().lower()
    if not clean_name or clean_name in NON_USER_BACKGROUND_EXES:
        return False
    if "familio" in clean_name or "parentio" in clean_name:
        return False
    # Ưu tiên tuyệt đối các ứng dụng người dùng phổ biến trong FRIENDLY_APP_NAMES
    # (kể cả khi exe_path=None do AccessDenied hoặc UWP như Windows10Universal.exe / RobloxPlayerBeta.exe)
    if clean_name in FRIENDLY_APP_NAMES:
        return True
    stem = clean_name[:-4] if clean_name.endswith(".exe") else clean_name
    if any(sub in clean_name for sub in _NOISY_BACKGROUND_SUBSTRINGS):
        return False
    if any(stem.startswith(pref) for pref in _NOISY_BACKGROUND_PREFIXES):
        return False
    if stem.endswith("installer"):
        return False
    if exe_path:
        low_path = str(exe_path).replace("/", "\\").lower()
        if "\\familio\\" in low_path and (low_path.endswith("python.exe") or low_path.endswith("pythonw.exe")):
            return False
        if (
            "\\windows\\system32\\" in low_path
            or "\\windows\\syswow64\\" in low_path
            or "\\windows\\systemapps\\" in low_path
            or "\\windows\\immersivecontrolpanel\\" in low_path
        ) and clean_name not in _SAFE_USER_WINDOWS_APPS:
            return False
    return True


def is_system_whitelisted(
    pid: int | None = None,
    name: str | None = None,
    exe_path: str | None = None,
    agent_pid: int | None = None,
) -> bool:
    """
    Kiểm tra tiến trình có thuộc danh sách bảo vệ cứng (System Whitelist) hoặc là chính Agent hay không.
    """
    current_agent_pid = os.getpid() if agent_pid is None else int(agent_pid)
    if pid is not None:
        try:
            pid_int = int(pid)
            if pid_int in SYSTEM_PROTECTED_PIDS or pid_int == current_agent_pid:
                return True
        except (TypeError, ValueError):
            pass

    candidates: list[str] = []
    if name:
        n_low = str(name).strip().lower()
        if n_low:
            candidates.append(n_low)
            if not n_low.endswith(".exe") and f"{n_low}.exe" in SYSTEM_WHITELIST_EXES:
                candidates.append(f"{n_low}.exe")

    if exe_path:
        try:
            base_low = Path(str(exe_path).strip()).name.lower()
            if base_low:
                candidates.append(base_low)
                if (
                    not base_low.endswith(".exe")
                    and f"{base_low}.exe" in SYSTEM_WHITELIST_EXES
                ):
                    candidates.append(f"{base_low}.exe")
        except Exception:
            pass

    return any(c in SYSTEM_WHITELIST_EXES for c in candidates)


class ExeHashCache:
    """
    Bộ nhớ đệm mã băm SHA-256 của tệp thực thi (.exe) tối ưu I/O.
    - Sử dụng hashlib.file_digest(f, "sha256") ở tầng C (Python 3.11+).
    - Khóa cache: (exe_path_lower, st_mtime_ns, st_size).
    - Tự động xoay vòng LRU khi vượt quá max_entries (mặc định 512 mục).
    """

    def __init__(
        self,
        max_entries: int = 512,
        stat_fn: Callable[[str], Any] | None = None,
        digest_fn: Callable[[str], str] | None = None,
    ) -> None:
        self.max_entries: int = max(1, int(max_entries))
        self._stat_fn: Callable[[str], Any] = stat_fn or os.stat
        self._digest_fn: Callable[[str], str] | None = digest_fn
        self._cache: OrderedDict[tuple[str, int, int], str] = OrderedDict()
        self.compute_count: int = 0
        self.hit_count: int = 0

    @property
    def hash_computations(self) -> int:
        """Số lần thực sự phải đọc tệp và tính mã băm SHA-256."""
        return self.compute_count

    @property
    def cache_hits(self) -> int:
        """Số lần lấy mã băm trực tiếp từ bộ nhớ đệm mà không cần đọc lại đĩa."""
        return self.hit_count

    def clear(self) -> None:
        """Xóa toàn bộ bộ nhớ đệm."""
        self._cache.clear()

    def get_sha256(self, exe_path: str | Path | None) -> str | None:
        """
        Trả về mã băm SHA-256 (64 ký tự hex chữ thường) của tệp thực thi.
        Trả về None nếu đường dẫn rỗng hoặc bị từ chối quyền truy cập (PermissionError / OSError).
        """
        if not exe_path:
            return None

        raw_path = str(exe_path).strip()
        if not raw_path:
            return None

        norm_path_lower = os.path.normcase(os.path.normpath(raw_path)).lower()

        try:
            st = self._stat_fn(raw_path)
            mtime_ns = int(
                getattr(st, "st_mtime_ns", int(float(st.st_mtime) * 1_000_000_000))
            )
            file_size = int(st.st_size)
        except (PermissionError, FileNotFoundError, OSError, psutil.AccessDenied):
            return None
        except Exception:
            return None

        if file_size <= 0:
            # App Execution Alias (0-byte reparse point) hoặc tệp rỗng không hợp lệ để băm trực tiếp
            return None

        cache_key = (norm_path_lower, mtime_ns, file_size)
        cached_digest = self._cache.get(cache_key)
        if cached_digest is not None:
            self.hit_count += 1
            self._cache.move_to_end(cache_key)
            return cached_digest

        try:
            if self._digest_fn is not None:
                digest_hex = str(self._digest_fn(raw_path)).strip().lower()
            else:
                with open(raw_path, "rb") as f:
                    digest_hex = hashlib.file_digest(f, "sha256").hexdigest().lower()
        except (PermissionError, FileNotFoundError, OSError, psutil.AccessDenied):
            return None
        except Exception:
            return None

        if not digest_hex:
            return None

        self.compute_count += 1
        self._cache[cache_key] = digest_hex
        self._cache.move_to_end(cache_key)
        while len(self._cache) > self.max_entries:
            self._cache.popitem(last=False)

        return digest_hex


# Bí danh tương thích
SHA256Cache = ExeHashCache


@dataclass(frozen=True)
class AppRule:
    """Quy tắc nhận diện một ứng dụng theo danh sách mã băm SHA-256 và danh sách tên tệp .exe."""

    app_name: str
    sha256_set: frozenset[str] = field(default_factory=frozenset)
    exe_names: frozenset[str] = field(default_factory=frozenset)
    reason: str = "blacklist"
    group_name: str | None = None


@dataclass(frozen=True)
class GroupBudgetConfig:
    """Cấu hình hạn mức thời gian sử dụng trong ngày cho một nhóm ứng dụng (`limit_sec=None` là không giới hạn)."""

    group_name: str
    limit_sec: int | None
    grace_period_sec: int = 60
    kill_on_lock: bool = False
    rules: tuple[AppRule, ...] = field(default_factory=tuple)


@dataclass
class ProcessSnapshot:
    """Thông tin một tiến trình đang chạy thu thập được trong một chu kỳ quét."""

    pid: int
    name: str
    name_lower: str
    exe_path: str | None
    exe_basename_lower: str | None
    sha256: str | None
    raw_proc: Any


@dataclass
class MonitoredSession:
    """Phiên chạy của một tiến trình thuộc nhóm giám sát (phục vụ ghi sự kiện app_start / app_stop)."""

    pid: int
    app_name: str
    group_name: str
    exe_path: str | None
    sha256: str | None
    match_by: str
    start_mono: float
    start_utc_ts: int


def _looks_like_sha256(val: str) -> bool:
    s = val.strip().lower()
    return len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def _normalize_str_set(raw: Any, lower: bool = True) -> set[str]:
    result: set[str] = set()
    if raw is None:
        return result
    if isinstance(raw, str):
        s = raw.strip()
        if s:
            result.add(s.lower() if lower else s)
    elif isinstance(raw, Iterable):
        for item in raw:
            if isinstance(item, str):
                s = item.strip()
                if s:
                    result.add(s.lower() if lower else s)
    return result


def _parse_app_rule(
    raw_rule: Any,
    default_reason: str = "blacklist",
    group_name: str | None = None,
) -> AppRule | None:
    """Chuyển đổi cấu hình rule ứng dụng (str hoặc dict) sang đối tượng AppRule chuẩn hóa."""
    if isinstance(raw_rule, AppRule):
        return raw_rule

    if isinstance(raw_rule, str):
        token = raw_rule.strip()
        if not token:
            return None
        if _looks_like_sha256(token):
            return AppRule(
                app_name=token[:12],
                sha256_set=frozenset({token.lower()}),
                exe_names=frozenset(),
                reason=default_reason,
                group_name=group_name,
            )
        exe_low = token.lower()
        return AppRule(
            app_name=token,
            sha256_set=frozenset(),
            exe_names=frozenset({exe_low}),
            reason=default_reason,
            group_name=group_name,
        )

    if not isinstance(raw_rule, dict):
        return None

    hashes: set[str] = set()
    for h_key in ("sha256", "sha256_list", "hashes", "sha256_hashes"):
        for h_val in _normalize_str_set(raw_rule.get(h_key), lower=True):
            if h_val:
                hashes.add(h_val)

    exes: set[str] = set()
    for e_key in ("exe_names", "exe_name", "exe", "exes", "aliases", "process_names"):
        for e_val in _normalize_str_set(raw_rule.get(e_key), lower=True):
            if e_val:
                exes.add(Path(e_val).name.lower())

    raw_name = (
        raw_rule.get("app_name")
        or raw_rule.get("name")
        or raw_rule.get("label")
        or ""
    )
    app_name = str(raw_name).strip()

    # Nếu name có đuôi .exe và rule không khóa cứng sha256_only, tự động thêm vào tập exe_names dự phòng
    if (
        app_name
        and app_name.lower().endswith(".exe")
        and not bool(raw_rule.get("sha256_only", False))
    ):
        exes.add(Path(app_name).name.lower())

    if not app_name:
        if exes:
            app_name = sorted(exes)[0]
        elif hashes:
            app_name = f"sha256_{sorted(hashes)[0][:12]}"
        else:
            return None

    if not hashes and not exes:
        return None

    reason = str(raw_rule.get("reason") or default_reason).strip() or default_reason
    return AppRule(
        app_name=app_name,
        sha256_set=frozenset(hashes),
        exe_names=frozenset(exes),
        reason=reason,
        group_name=group_name,
    )


def _parse_blacklist_rules(policy_dict: dict[str, Any]) -> list[AppRule]:
    """Trích xuất danh sách quy tắc Blacklist từ policy_dict (hỗ trợ cả cấp gốc và app_control)."""
    raw_list: list[Any] = []
    for key in ("blacklist", "blocked_apps", "app_blacklist"):
        val = policy_dict.get(key)
        if isinstance(val, list):
            raw_list.extend(val)

    app_ctrl = policy_dict.get("app_control")
    if isinstance(app_ctrl, dict):
        for key in ("blacklist", "blocked_apps"):
            val = app_ctrl.get(key)
            if isinstance(val, list):
                raw_list.extend(val)

    rules: list[AppRule] = []
    for item in raw_list:
        parsed = _parse_app_rule(item, default_reason="blacklist", group_name=None)
        if parsed is not None:
            rules.append(parsed)
    return rules


def _parse_app_control_mode(policy_dict: dict[str, Any]) -> str:
    """
    Trích xuất chế độ kiểm soát ứng dụng (`BLOCKLIST` hoặc `ALLOWLIST`) từ policy_dict
    theo Hợp đồng API v1.
    Mặc định hoặc `BLOCKLIST` / bí danh cũ `BLACKLIST` -> `"BLOCKLIST"`; `ALLOWLIST` -> `"ALLOWLIST"`.
    """
    raw_mode: Any = None
    app_ctrl = policy_dict.get("app_control")
    if isinstance(app_ctrl, dict):
        raw_mode = app_ctrl.get("mode")
    if raw_mode is None:
        raw_mode = policy_dict.get("app_control_mode") or policy_dict.get("mode")
    clean = str(raw_mode or "").strip().upper()
    if clean == "ALLOWLIST":
        return "ALLOWLIST"
    return "BLOCKLIST"


def _parse_allowlist_rules(policy_dict: dict[str, Any]) -> list[AppRule]:
    """Trích xuất danh sách quy tắc Allowlist (`allowed_apps`) từ policy_dict."""
    raw_list: list[Any] = []
    for key in ("allowlist", "allowed_apps", "app_allowlist"):
        val = policy_dict.get(key)
        if isinstance(val, list):
            raw_list.extend(val)

    app_ctrl = policy_dict.get("app_control")
    if isinstance(app_ctrl, dict):
        for key in ("allowlist", "allowed_apps"):
            val = app_ctrl.get(key)
            if isinstance(val, list):
                raw_list.extend(val)

    rules: list[AppRule] = []
    for item in raw_list:
        parsed = _parse_app_rule(item, default_reason="allowlist", group_name=None)
        if parsed is not None:
            rules.append(parsed)
    return rules


def _parse_group_budgets(
    policy_dict: dict[str, Any],
    default_grace_sec: int = 60,
) -> dict[str, GroupBudgetConfig]:
    """
    Trích xuất cấu hình hạn mức nhóm (group_budgets) từ policy_dict.
    Hỗ trợ cả định dạng dict {group_name: {...}} lẫn list [{"group_id": ..., ...}].
    Thứ tự ưu tiên tên nhóm (list): group_id -> group -> group_name -> name -> id.
    Hỗ trợ daily_limit_sec (ưu tiên cho test nhanh) hoặc daily_limit_min * 60.
    Khi khóa daily_limit_min (hoặc các khóa limit khác) có mặt với giá trị None (null):
    hiểu là không giới hạn thời gian (`limit_sec = None`).
    Chỉ khi thiếu hẳn mọi khóa giới hạn mới áp dụng mặc định an toàn 3600s.
    """
    raw_groups = policy_dict.get("group_budgets")
    if raw_groups is None:
        raw_groups = policy_dict.get("app_groups")
    if raw_groups is None and isinstance(policy_dict.get("app_control"), dict):
        raw_groups = policy_dict["app_control"].get("group_budgets")

    entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(raw_groups, dict):
        for g_name, g_cfg in raw_groups.items():
            if isinstance(g_cfg, dict):
                entries.append((str(g_name).strip(), g_cfg))
    elif isinstance(raw_groups, list):
        for item in raw_groups:
            if isinstance(item, dict):
                g_name = str(
                    item.get("group_id")
                    or item.get("group")
                    or item.get("group_name")
                    or item.get("name")
                    or item.get("id")
                    or ""
                ).strip()
                if g_name:
                    entries.append((g_name, item))

    result: dict[str, GroupBudgetConfig] = {}
    for g_name, g_cfg in entries:
        if not g_name:
            continue

        limit_sec: int | None
        if "daily_limit_sec" in g_cfg and g_cfg["daily_limit_sec"] is not None:
            limit_sec = max(0, int(g_cfg["daily_limit_sec"]))
        elif "limit_sec" in g_cfg and g_cfg["limit_sec"] is not None:
            limit_sec = max(0, int(g_cfg["limit_sec"]))
        elif "daily_limit_min" in g_cfg and g_cfg["daily_limit_min"] is not None:
            limit_sec = max(0, int(float(g_cfg["daily_limit_min"]) * 60))
        elif "limit_min" in g_cfg and g_cfg["limit_min"] is not None:
            limit_sec = max(0, int(float(g_cfg["limit_min"]) * 60))
        elif any(
            k in g_cfg and g_cfg[k] is None
            for k in ("daily_limit_min", "limit_min", "daily_limit_sec", "limit_sec")
        ):
            # Giá trị null tường minh theo Hợp đồng 1: không giới hạn thời gian nhóm này
            limit_sec = None
        else:
            limit_sec = 3600

        grace_sec = max(
            0, int(g_cfg.get("grace_period_sec", default_grace_sec))
        )
        if "kill_on_lock" in g_cfg and g_cfg["kill_on_lock"] is not None:
            kill_on_lock = bool(g_cfg["kill_on_lock"])
        else:
            # Mặc định: nhóm 'games' có kill_on_lock = True; nhóm 'creative', 'study'... là False
            kill_on_lock = g_name.strip().lower() in ("games", "game", "gaming")

        rules: list[AppRule] = []
        raw_apps = g_cfg.get("apps")
        if isinstance(raw_apps, list):
            for app_item in raw_apps:
                rule = _parse_app_rule(
                    app_item,
                    default_reason="group_budget_exceeded",
                    group_name=g_name,
                )
                if rule is not None:
                    rules.append(rule)

        # Hỗ trợ khai báo trực tiếp sha256 / exe_names ngay trên đối tượng nhóm
        direct_rule = _parse_app_rule(
            {
                "app_name": g_cfg.get("app_name") or g_name,
                "sha256": g_cfg.get("sha256") or g_cfg.get("sha256_list") or g_cfg.get("hashes"),
                "exe_names": g_cfg.get("exe_names") or g_cfg.get("exes") or g_cfg.get("aliases"),
                "sha256_only": g_cfg.get("sha256_only", False),
            },
            default_reason="group_budget_exceeded",
            group_name=g_name,
        )
        if direct_rule is not None:
            rules.append(direct_rule)

        result[g_name] = GroupBudgetConfig(
            group_name=g_name,
            limit_sec=limit_sec,
            grace_period_sec=grace_sec,
            kill_on_lock=kill_on_lock,
            rules=tuple(rules),
        )

    return result


def match_process_against_rules(
    proc_snap: ProcessSnapshot,
    rules: Iterable[AppRule],
) -> tuple[AppRule, str] | None:
    """
    So khớp một tiến trình với danh sách AppRule theo thứ tự ưu tiên:
    1. Ưu tiên 1 (sha256): Khớp mã băm SHA-256 của tệp thực thi -> bắt được cả tệp bị đổi tên.
    2. Ưu tiên 2 (exe_name): Dự phòng khớp theo tên tệp thực thi (.exe) -> tương thích UWP/WindowsApps.
    """
    rule_list = list(rules)
    if not rule_list:
        return None

    # Ưu tiên 1: Khớp theo mã băm SHA-256
    if proc_snap.sha256:
        sha_low = proc_snap.sha256.lower()
        for rule in rule_list:
            if sha_low in rule.sha256_set:
                return rule, "sha256"

    # Ưu tiên 2: Dự phòng khớp theo tên tiến trình / tên file thực thi
    candidate_names: set[str] = set()
    if proc_snap.name_lower:
        candidate_names.add(proc_snap.name_lower)
    if proc_snap.exe_basename_lower:
        candidate_names.add(proc_snap.exe_basename_lower)

    if candidate_names:
        for rule in rule_list:
            if candidate_names & rule.exe_names:
                return rule, "exe_name"

    return None


def _default_wait_procs(
    procs: list[Any],
    timeout: float,
) -> tuple[list[Any], list[Any]]:
    """
    Chờ nhóm tiến trình kết thúc sau terminate().
    - Với tiến trình psutil.Process thực tế: dùng psutil.wait_procs(procs, timeout=timeout).
    - Với đối tượng giả lập (Mock/FakeProcess) trong Unit Test: kiểm tra trạng thái tức thì không sleep.
    """
    if not procs:
        return [], []

    if all(isinstance(p, psutil.Process) for p in procs):
        try:
            gone, alive = psutil.wait_procs(procs, timeout=max(0.0, float(timeout)))
            return list(gone), list(alive)
        except Exception:
            return [], list(procs)

    gone_list: list[Any] = []
    alive_list: list[Any] = []
    for p in procs:
        try:
            if hasattr(p, "is_running") and callable(p.is_running):
                if p.is_running():
                    alive_list.append(p)
                else:
                    gone_list.append(p)
            elif hasattr(p, "alive"):
                if bool(p.alive):
                    alive_list.append(p)
                else:
                    gone_list.append(p)
            else:
                gone_list.append(p)
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            gone_list.append(p)
        except Exception:
            alive_list.append(p)

    return gone_list, alive_list


AFK_COMPUTER_THRESHOLD_SEC: float = 60.0
DEFAULT_COMPUTER_ACTIVITY_LABEL: str = "Máy tính"
APP_LAUNCH_COOLDOWN_SEC: float = 5.0


def _query_process_image_win32(pid: int) -> tuple[str, str | None] | None:
    """Fallback Win32 dùng PROCESS_QUERY_LIMITED_INFORMATION + QueryFullProcessImageNameW khi psutil bị AccessDenied."""
    if sys.platform != "win32" or pid <= 0:
        return None
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    handle = None
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return None
        buf_len = ctypes.c_ulong(1024)
        buf = ctypes.create_unicode_buffer(1024)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
            exe_path = str(buf.value or "").strip()
            if exe_path:
                return (Path(exe_path).name, exe_path)
    except Exception:
        return None
    finally:
        if handle:
            try:
                ctypes.windll.kernel32.CloseHandle(handle)
            except Exception:
                pass
    return None


def _resolve_uwp_child_pid_win32(hwnd: int, host_pid: int) -> int | None:
    """Giải bọc ApplicationFrameHost.exe để lấy PID ứng dụng UWP thực (ví dụ Roblox Windows10Universal.exe)."""
    if sys.platform != "win32" or not hwnd:
        return None
    found_pid: list[int] = []
    try:
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        user32 = ctypes.windll.user32

        def _cb(child_hwnd: int, _lparam: int) -> bool:
            cpid = ctypes.c_ulong(0)
            user32.GetWindowThreadProcessId(child_hwnd, ctypes.byref(cpid))
            val = int(cpid.value)
            if val > 0 and val != host_pid:
                found_pid.append(val)
                return False
            return True

        user32.EnumChildWindows(hwnd, WNDENUMPROC(_cb), 0)
    except Exception:
        return None
    return found_pid[0] if found_pid else None


def _get_foreground_pid_win32() -> int | None:
    """Trả về PID của cửa sổ đang tiêu điểm trên Windows (không gọi OpenProcess)."""
    if sys.platform != "win32":
        return None
    try:
        hwnd = ctypes.windll.user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid_c = ctypes.c_ulong(0)
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_c))
        pid = int(pid_c.value)
        return pid if pid > 0 else None
    except Exception:
        return None


def _default_foreground_process_info() -> tuple[int | None, str, str | None] | None:
    """Lấy (pid, exe_name, exe_path) của cửa sổ đang tiêu điểm trên Windows (hỗ trợ UWP & fallback chống AccessDenied)."""
    if sys.platform != "win32":
        return None
    try:
        hwnd = ctypes.windll.user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid_c = ctypes.c_ulong(0)
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_c))
        pid = int(pid_c.value)
        if pid <= 0:
            return None

        def _lookup_pid(target_pid: int) -> tuple[str, str | None]:
            name_val = ""
            exe_val: str | None = None
            try:
                proc = psutil.Process(target_pid)
                name_val = str(proc.name() or "").strip()
                try:
                    exe_val = str(proc.exe() or "").strip() or None
                except Exception:
                    exe_val = None
            except Exception:
                name_val = ""
                exe_val = None
            if not name_val:
                w32 = _query_process_image_win32(target_pid)
                if w32 is not None:
                    name_val, exe_val = w32
            return name_val, exe_val

        name, exe_path = _lookup_pid(pid)
        if name.lower() == "applicationframehost.exe":
            uwp_pid = _resolve_uwp_child_pid_win32(hwnd, pid)
            if uwp_pid:
                uwp_name, uwp_exe = _lookup_pid(uwp_pid)
                if uwp_name:
                    return (uwp_pid, uwp_name, uwp_exe)
        if not name:
            return None
        return (pid, str(name), str(exe_path) if exe_path else None)
    except Exception:
        return None


class AppController:
    """
    Bộ kiểm soát ứng dụng (Blacklist) và hạn mức thời gian theo nhóm (Group Budgets).
    Nhận trạng thái đồng hồ và trạng thái đếm trực tiếp từ ScreenTimeEnforcer / EnforcerCoordinator.
    """

    def __init__(
        self,
        storage: LocalStorage,
        policy_dict: dict[str, Any] | None = None,
        scan_interval_sec: float = 2.0,
        max_delta_sec: float = 15.0,
        persist_interval_sec: float = 30.0,
        kill_wait_sec: float = 2.0,
        anti_spam_cooldown_sec: float = 15.0,
        dry_run: bool = False,
        hash_cache: ExeHashCache | None = None,
        process_iter_fn: Callable[[], Iterable[Any]] | None = None,
        wait_procs_fn: Callable[[list[Any], float], tuple[list[Any], list[Any]]] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        wall_time_fn: Callable[[], datetime | float | int] | None = None,
        on_block: Callable[[dict[str, Any]], None] | None = None,
        on_group_warning: Callable[[str, int, int, int], None] | None = None,
        on_app_start: Callable[[dict[str, Any]], None] | None = None,
        on_app_stop: Callable[[dict[str, Any]], None] | None = None,
        agent_pid: int | None = None,
        foreground_proc_fn: Callable[[], tuple[int | None, str, str | None] | None] | None = None,
        afk_threshold_sec: float = AFK_COMPUTER_THRESHOLD_SEC,
        launch_cooldown_sec: float = APP_LAUNCH_COOLDOWN_SEC,
    ) -> None:
        self.storage: LocalStorage = storage
        self._fallback_policy: dict[str, Any] = (
            dict(policy_dict) if policy_dict is not None else {}
        )
        self.scan_interval_sec: float = max(0.0, float(scan_interval_sec))
        self.max_delta_sec: float = float(max_delta_sec)
        self.persist_interval_sec: float = float(persist_interval_sec)
        self.kill_wait_sec: float = max(0.0, float(kill_wait_sec))
        self.anti_spam_cooldown_sec: float = max(0.0, float(anti_spam_cooldown_sec))
        self.dry_run: bool = bool(dry_run)
        self.agent_pid: int = os.getpid() if agent_pid is None else int(agent_pid)

        self.hash_cache: ExeHashCache = hash_cache or ExeHashCache(max_entries=512)
        self.process_iter_fn: Callable[[], Iterable[Any]] = process_iter_fn or (
            lambda: psutil.process_iter(["pid", "name", "exe"])
        )
        self.wait_procs_fn: Callable[[list[Any], float], tuple[list[Any], list[Any]]] = (
            wait_procs_fn or _default_wait_procs
        )
        self.monotonic_fn: Callable[[], float] = monotonic_fn or time.monotonic
        self.wall_time_fn: Callable[[], datetime | float | int] = (
            wall_time_fn or (lambda: datetime.now(TZ_UTC7))
        )

        self.on_block: Callable[[dict[str, Any]], None] | None = on_block
        self.on_group_warning: Callable[[str, int, int, int], None] | None = (
            on_group_warning
        )
        self.on_app_start: Callable[[dict[str, Any]], None] | None = on_app_start
        self.on_app_stop: Callable[[dict[str, Any]], None] | None = on_app_stop

        # Cấu hình chính sách
        self.policy_id: int = 1
        self.default_grace_period_sec: int = 60
        self.app_control_mode: str = "BLOCKLIST"
        self.blacklist_rules: list[AppRule] = []
        self.allowlist_rules: list[AppRule] = []
        self.group_budgets: dict[str, GroupBudgetConfig] = {}
        self.reload_policy()

        # Khôi phục trạng thái group_used_json từ SQLite sync_state trong cùng ngày (chống Reboot)
        now_mono = float(self.monotonic_fn())
        now_wall_dt = _to_utc7_datetime(self.wall_time_fn())
        today_str = now_wall_dt.strftime("%Y-%m-%d")

        sync_state = self.storage.get_sync_state()
        saved_date = str(sync_state.get("quota_date") or "")
        saved_groups = sync_state.get("group_used_sec")
        self.fail_open_active: bool = bool(sync_state.get("fail_open_active", False))
        self.pause_until: int = max(0, int(sync_state.get("pause_until") or 0))

        self.quota_date: str = today_str
        self._group_used_float: dict[str, float] = {}
        has_saved_group_usage = isinstance(saved_groups, dict) and any(
            float(v) > 0.0
            for v in saved_groups.values()
            if isinstance(v, (int, float))
        )
        clock_rolled_back = (
            bool(saved_date) and saved_date > today_str and has_saved_group_usage
        )
        if (saved_date == today_str or clock_rolled_back) and isinstance(saved_groups, dict):
            self.quota_date = saved_date
            for g_name, g_sec in saved_groups.items():
                try:
                    self._group_used_float[str(g_name)] = max(0.0, float(g_sec))
                except (TypeError, ValueError):
                    pass

        for g_name in self.group_budgets:
            self._group_used_float.setdefault(g_name, 0.0)

        # Trạng thái đếm ngược ân hạn và hết giờ theo từng nhóm
        self._group_grace_start_mono: dict[str, float] = {}
        self._group_exhausted_today: set[str] = set()
        if not self.fail_open_active:
            for g_name, g_cfg in self.group_budgets.items():
                if (
                    g_cfg.limit_sec is not None
                    and self.get_group_used_sec(g_name) >= g_cfg.limit_sec
                ):
                    self._group_exhausted_today.add(g_name)

        # Bộ cộng dồn delta giữa các chu kỳ quét và theo dõi vòng đời tiến trình
        self._pending_counting_delta: float = 0.0
        self._last_scan_mono: float | None = None
        self._last_persist_mono: float = now_mono
        self._prev_lock_active: bool = False
        self._prev_pause_active: bool = False
        self._last_proc_iter_err_mono: float = -1e9
        self._active_groups_last_scan: set[str] = set()
        self._active_monitored_sessions: dict[int, MonitoredSession] = {}
        self._last_monitored_apps_summary: list[dict[str, Any]] = []

        # Chống spam sự kiện blocked_app: (pid, app_key, reason) -> (last_reported_mono, proc_ref_id)
        self._blocked_spam_guard: dict[tuple[int, str, str], tuple[float, int]] = {}
        # Cache ứng dụng người dùng vừa chạy gần đây (exe_name -> {exe_name, display_name, is_running, last_seen_at})
        self._apps_lock = threading.Lock()
        self._recent_user_apps: dict[str, dict[str, Any]] = {}
        self.foreground_proc_fn = (
            foreground_proc_fn if foreground_proc_fn is not None else _default_foreground_process_info
        )
        self.afk_threshold_sec: float = max(1.0, float(afk_threshold_sec))
        self.launch_cooldown_sec: float = max(0.0, float(launch_cooldown_sec))
        self._foreground_usage_sec: dict[str, float] = {}
        self._foreground_flushed_sec: dict[str, int] = {}
        self._last_scanned_procs_by_pid: dict[int, ProcessSnapshot] = {}
        self._known_running_user_exes: set[str] | None = None
        self._launch_cooldown_mono: dict[str, float] = {}
        self.scan_count: int = 0

        if saved_date != today_str and not clock_rolled_back:
            self.persist_state()

    @property
    def group_used_sec(self) -> dict[str, int]:
        """Trả về dict thời lượng đã sử dụng (giây nguyên) của tất cả các nhóm trong ngày."""
        result: dict[str, int] = {}
        all_groups = set(self.group_budgets.keys()) | set(self._group_used_float.keys())
        for g_name in sorted(all_groups):
            result[g_name] = int(round(self._group_used_float.get(g_name, 0.0)))
        return result

    def get_group_used_sec(self, group_name: str) -> int:
        """Lấy số giây đã sử dụng trong ngày của một nhóm ứng dụng."""
        return int(round(self._group_used_float.get(group_name, 0.0)))

    def get_group_remaining_sec(self, group_name: str) -> int | None:
        """Lấy số giây hạn mức còn lại trong ngày của một nhóm ứng dụng (`None` nếu không giới hạn)."""
        g_cfg = self.group_budgets.get(group_name)
        if g_cfg is None:
            return 0
        if g_cfg.limit_sec is None:
            return None
        return max(0, g_cfg.limit_sec - self.get_group_used_sec(group_name))

    def is_group_in_grace(self, group_name: str) -> bool:
        """Trả về True nếu nhóm đang trong thời gian đếm ngược ân hạn trước khi đóng ứng dụng."""
        return (
            group_name in self._group_grace_start_mono
            and group_name not in self._group_exhausted_today
        )

    def get_group_grace_remaining_sec(
        self, group_name: str, now_mono: float | None = None
    ) -> float:
        """Lấy số giây ân hạn còn lại của nhóm ứng dụng (đo bằng Monotonic Clock)."""
        g_cfg = self.group_budgets.get(group_name)
        if g_cfg is None:
            return 0.0
        if group_name in self._group_exhausted_today:
            return 0.0
        start_mono = self._group_grace_start_mono.get(group_name)
        if start_mono is None:
            return float(g_cfg.grace_period_sec)
        curr_mono = float(self.monotonic_fn()) if now_mono is None else float(now_mono)
        elapsed = max(0.0, curr_mono - start_mono)
        return max(0.0, float(g_cfg.grace_period_sec) - elapsed)

    def _log_process_iter_error(self, exc: Exception, context: str) -> None:
        """Ghi cảnh báo có giới hạn tần suất (30s/lần) khi quét danh sách tiến trình gặp lỗi."""
        now_m = float(self.monotonic_fn())
        if (now_m - getattr(self, "_last_proc_iter_err_mono", -1e9)) >= 30.0:
            self._last_proc_iter_err_mono = now_m
            logger.warning(
                "[APP_CTRL] Lỗi khi liệt kê tiến trình (%s): %s",
                context,
                exc,
            )

    def collect_user_apps(self, now_ts: int | None = None) -> list[dict[str, Any]]:
        """
        Thu thập danh sách ứng dụng người dùng đang mở / vừa dùng gần đây (tên thân thiện + exe gốc),
        tự động lọc bỏ tiến trình hệ thống Windows và chính tiến trình Familio để tránh chặn nhầm.
        """
        ts = int(now_ts if now_ts is not None else time.time())
        cutoff = ts - 86400
        running_now: dict[str, tuple[str, str | None]] = {}
        try:
            raw_iter = self.process_iter_fn()
        except Exception as exc:
            self._log_process_iter_error(exc, "collect_user_apps")
            raw_iter = []

        for raw_proc in raw_iter:
            try:
                info = raw_proc if isinstance(raw_proc, dict) else getattr(raw_proc, "info", None)
                if isinstance(info, dict):
                    pid_val = info.get("pid")
                    p_name = info.get("name")
                    p_exe = info.get("exe")
                else:
                    pid_val = getattr(raw_proc, "pid", None)
                    try:
                        p_name = raw_proc.name() if callable(getattr(raw_proc, "name", None)) else None
                    except Exception:
                        p_name = None
                    try:
                        p_exe = raw_proc.exe() if callable(getattr(raw_proc, "exe", None)) else None
                    except Exception:
                        p_exe = None
                if not p_name and p_exe:
                    try:
                        p_name = Path(str(p_exe)).name
                    except Exception:
                        p_name = None
                if not p_name:
                    continue
                if not is_user_reportable_app(pid=pid_val, name=str(p_name), exe_path=p_exe):
                    continue
                exe_low = str(p_name).strip().lower()
                if exe_low not in running_now or (not running_now[exe_low][1] and p_exe):
                    running_now[exe_low] = (str(p_name).strip(), str(p_exe) if p_exe else None)
            except Exception:
                continue

        with self._apps_lock:
            for item in self._recent_user_apps.values():
                item["is_running"] = False
            for exe_low, (_orig_name, exe_path) in running_now.items():
                disp = resolve_friendly_app_name(exe_low, exe_path)
                self._recent_user_apps[exe_low] = {
                    "exe_name": exe_low,
                    "display_name": disp,
                    "is_running": True,
                    "last_seen_at": ts,
                }
            for k in list(self._recent_user_apps.keys()):
                if not self._recent_user_apps[k]["is_running"] and int(self._recent_user_apps[k].get("last_seen_at") or 0) < cutoff:
                    self._recent_user_apps.pop(k, None)
            items = [dict(v) for v in self._recent_user_apps.values()]
        items.sort(key=lambda x: (not x["is_running"], -int(x["last_seen_at"]), x["display_name"].lower()))
        return items

    def resolve_active_activity_subject(self, idle_sec: float = 0.0) -> str:
        """
        Xác định tên hoạt động đang tiêu điểm:
        - Nếu thời gian rảnh (AFK) >= 60 giây -> trả về 'Máy tính'.
        - Nếu cửa sổ tiêu điểm là ứng dụng người dùng hợp lệ -> trả về tên thân thiện (không .exe).
        - Nếu không có ứng dụng người dùng nào đang tiêu điểm -> trả về 'Máy tính'.
        """
        if float(idle_sec or 0.0) >= self.afk_threshold_sec:
            return DEFAULT_COMPUTER_ACTIVITY_LABEL
        try:
            fg = self.foreground_proc_fn()
        except Exception:
            fg = None
        if not fg:
            # Fallback khi OpenProcess bị từ chối (ví dụ chống gian lận Roblox Hyperion):
            # tra cứu trực tiếp PID cửa sổ tiêu điểm trong bảng tiến trình vừa quét được.
            if self.foreground_proc_fn is _default_foreground_process_info:
                fg_pid_fb = _get_foreground_pid_win32()
                if fg_pid_fb is not None:
                    snap_fb = self._last_scanned_procs_by_pid.get(fg_pid_fb)
                    if snap_fb is not None:
                        fg = (snap_fb.pid, snap_fb.name, snap_fb.exe_path)
            if not fg:
                return DEFAULT_COMPUTER_ACTIVITY_LABEL
        fg_pid, fg_name, fg_exe = fg
        if not is_user_reportable_app(
            pid=fg_pid, name=fg_name, exe_path=fg_exe, agent_pid=self.agent_pid
        ):
            return DEFAULT_COMPUTER_ACTIVITY_LABEL
        friendly = resolve_friendly_app_name(fg_name, fg_exe)
        return friendly or DEFAULT_COMPUTER_ACTIVITY_LABEL

    def detect_new_user_app_launches(
        self,
        now_mono: float,
        now_utc_ts: int,
        scanned_procs: list[ProcessSnapshot] | None = None,
    ) -> list[dict[str, Any]]:
        """
        Phát hiện ứng dụng người dùng mới khởi chạy (lọc bỏ tiến trình hệ thống Windows/Familio),
        áp dụng debounce/cooldown (mặc định 5 giây theo từng app) để tránh spam khi app mở nhiều tiến trình con.
        """
        current_user_apps: dict[str, str] = {}
        if scanned_procs is not None:
            for snap in scanned_procs:
                if not is_user_reportable_app(
                    pid=snap.pid, name=snap.name, exe_path=snap.exe_path, agent_pid=self.agent_pid
                ):
                    continue
                exe_low = snap.name_lower
                if exe_low not in current_user_apps:
                    current_user_apps[exe_low] = resolve_friendly_app_name(snap.name, snap.exe_path)
        else:
            for item in self.collect_user_apps(now_ts=now_utc_ts):
                if item.get("is_running"):
                    current_user_apps[str(item["exe_name"]).lower()] = str(item["display_name"])

        current_set = set(current_user_apps.keys())
        if self._known_running_user_exes is None:
            self._known_running_user_exes = current_set
            return []

        newly_opened = sorted(current_set - self._known_running_user_exes)
        self._known_running_user_exes = current_set

        launched: list[dict[str, Any]] = []
        for exe_low in newly_opened:
            last_m = self._launch_cooldown_mono.get(exe_low)
            if last_m is not None and (now_mono - last_m) < self.launch_cooldown_sec:
                continue
            self._launch_cooldown_mono[exe_low] = now_mono
            friendly = current_user_apps[exe_low]
            self._enqueue_db_event(
                now_utc_ts=now_utc_ts,
                event_type="app_start",
                subject=friendly,
                duration_sec=0,
            )
            ev = {
                "type": "app_start",
                "subject": friendly,
                "exe_name": exe_low,
                "ts": now_utc_ts,
            }
            launched.append(ev)
            if self.on_app_start is not None:
                try:
                    self.on_app_start(ev)
                except Exception as exc:
                    logger.warning("Lỗi trong callback on_app_start (%s): %s", exe_low, exc)
        return launched

    def _record_foreground_activity(self, delta: float, idle_sec: float, now_utc_ts: int) -> str:
        subject = self.resolve_active_activity_subject(idle_sec=idle_sec)
        with self._apps_lock:
            self._foreground_usage_sec[subject] = self._foreground_usage_sec.get(subject, 0.0) + max(0.0, float(delta))
            total_int = int(self._foreground_usage_sec[subject])
            flushed = self._foreground_flushed_sec.get(subject, 0)
            unflushed = total_int - flushed
            if unflushed >= 15:
                self._foreground_flushed_sec[subject] = total_int
                should_enqueue = unflushed
            else:
                should_enqueue = 0
        if should_enqueue > 0:
            self._enqueue_db_event(
                now_utc_ts=now_utc_ts,
                event_type="app_stop",
                subject=subject,
                duration_sec=should_enqueue,
            )
        return subject

    def get_live_today_activity_apps(self) -> list[dict[str, Any]]:
        """Trả về tổng thời gian sử dụng trực tiếp theo từng ứng dụng / 'Máy tính' (bao gồm phần chưa flush)."""
        with self._apps_lock:
            live_deltas = {
                subj: max(0, int(round(val)) - self._foreground_flushed_sec.get(subj, 0))
                for subj, val in self._foreground_usage_sec.items()
            }
        summary = self.storage.get_today_activity_summary(quota_date=self.quota_date)
        merged: dict[str, dict[str, Any]] = {}
        for row in summary.get("apps", []):
            raw_name = str(row.get("name") or "").strip()
            if not raw_name:
                continue
            name = (
                resolve_friendly_app_name(raw_name, None)
                if raw_name.lower().endswith(".exe") or raw_name.lower() in FRIENDLY_APP_NAMES
                else raw_name
            )
            if name in merged:
                merged[name]["duration_sec"] += int(row.get("duration_sec") or 0)
                merged[name]["count"] += int(row.get("count") or 0)
            else:
                merged[name] = {
                    "name": name,
                    "duration_sec": int(row.get("duration_sec") or 0),
                    "count": int(row.get("count") or 0),
                }
        for subj, extra_sec in live_deltas.items():
            if extra_sec <= 0 and subj not in merged:
                continue
            if subj in merged:
                merged[subj]["duration_sec"] += extra_sec
            else:
                merged[subj] = {"name": subj, "duration_sec": extra_sec, "count": 1}
        now_mono = float(self.monotonic_fn())
        for sess in list(self._active_monitored_sessions.values()):
            sess_elapsed = max(0, int(round(now_mono - sess.start_mono)))
            if sess_elapsed <= 0:
                continue
            friendly_sess = resolve_friendly_app_name(sess.app_name, sess.exe_path)
            if not friendly_sess:
                continue
            if friendly_sess in merged:
                merged[friendly_sess]["duration_sec"] = max(
                    int(merged[friendly_sess]["duration_sec"]), sess_elapsed
                )
            else:
                merged[friendly_sess] = {
                    "name": friendly_sess,
                    "duration_sec": sess_elapsed,
                    "count": 1,
                }
        out = list(merged.values())
        out.sort(key=lambda r: (-int(r["duration_sec"]), r["name"].lower()))
        return out[:20]

    def reload_policy(self, policy_dict: dict[str, Any] | None = None) -> None:
        """
        Nạp nóng cấu hình chính sách từ policy_dict được truyền vào hoặc từ policy_cache trong LocalStorage
        mà không làm mất group_used_sec hiện tại trong ngày.
        Nếu hạn mức nhóm được tăng lên lớn hơn thời gian đã dùng, tự động gỡ cờ exhausted của nhóm đó.
        """
        if policy_dict is not None:
            self._fallback_policy = dict(policy_dict)
            active_policy = dict(policy_dict)
        else:
            cached = self.storage.get_policy()
            if cached is not None and isinstance(cached.get("policy"), dict):
                active_policy = dict(cached["policy"])
                if "policy_id" not in active_policy and "policy_id" in cached:
                    active_policy["policy_id"] = cached["policy_id"]
            else:
                active_policy = dict(self._fallback_policy)

        self.policy_id = int(active_policy.get("policy_id", 1))
        self.default_grace_period_sec = max(
            0, int(active_policy.get("grace_period_sec", 60))
        )
        self.app_control_mode = _parse_app_control_mode(active_policy)
        self.blacklist_rules = _parse_blacklist_rules(active_policy)
        self.allowlist_rules = _parse_allowlist_rules(active_policy)
        self.group_budgets = _parse_group_budgets(
            active_policy,
            default_grace_sec=self.default_grace_period_sec,
        )

        if hasattr(self, "_group_used_float"):
            for g_name, g_cfg in self.group_budgets.items():
                self._group_used_float.setdefault(g_name, 0.0)
                if (
                    g_cfg.limit_sec is None
                    or self.get_group_used_sec(g_name) < g_cfg.limit_sec
                ):
                    if hasattr(self, "_group_exhausted_today"):
                        self._group_exhausted_today.discard(g_name)
                    if hasattr(self, "_group_grace_start_mono"):
                        self._group_grace_start_mono.pop(g_name, None)

    def _get_device_identity(self) -> tuple[str, int]:
        """Lấy (device_id, child_id) từ device_config (không giải mã DPAPI) hoặc dùng định danh mặc định."""
        try:
            if hasattr(self.storage, "get_device_identity"):
                ident = self.storage.get_device_identity()
                if ident is not None:
                    return str(ident[0]), int(ident[1])
            else:
                cfg = self.storage.get_device_config()
                if cfg is not None:
                    return str(cfg["device_id"]), int(cfg["child_id"])
        except Exception:
            pass

        fallback_device_id = str(
            self._fallback_policy.get(
                "device_id", "0-00000000-0000-0000-0000-000000000000"
            )
        )
        fallback_child_id = int(self._fallback_policy.get("child_id", 1))
        return fallback_device_id, max(1, fallback_child_id)

    def _enqueue_db_event(
        self,
        now_utc_ts: int,
        event_type: str,
        subject: str,
        duration_sec: int = 0,
    ) -> int:
        """Ghi sự kiện chuẩn Hợp đồng 1 vào bảng event_queue của LocalStorage."""
        device_id, child_id = self._get_device_identity()
        safe_subject = str(subject).strip() or "unknown_app"
        if "://" in safe_subject:
            safe_subject = safe_subject.replace("://", "_")
        return self.storage.enqueue_event(
            ts=max(0, int(now_utc_ts)),
            device_id=device_id,
            child_id=child_id,
            event_type=event_type,
            subject=safe_subject,
            duration_sec=max(0, int(duration_sec)),
            policy_id=max(0, int(self.policy_id)),
        )

    def persist_state(self, clear_groups: bool = False) -> dict[str, Any]:
        """
        Lưu group_used_json vào bảng sync_state của SQLite mà không ghi đè quota_used_sec
        hay trạng thái khóa của ScreenTimeEnforcer.
        """
        self._last_persist_mono = float(self.monotonic_fn())
        return self.storage.update_sync_state(
            quota_date=self.quota_date,
            group_used={} if clear_groups else self.group_used_sec,
            fail_open_active=self.fail_open_active,
        )

    def is_paused(self, now_utc_ts: int | None = None) -> bool:
        if self.pause_until <= 0:
            return False
        ts_now = (
            int(_to_utc7_datetime(self.wall_time_fn()).timestamp())
            if now_utc_ts is None
            else int(now_utc_ts)
        )
        return self.pause_until > ts_now

    def set_pause_until(self, pause_until_ts: int) -> None:
        new_ts = max(0, int(pause_until_ts))
        if new_ts == self.pause_until:
            return
        self.pause_until = new_ts
        self._group_grace_start_mono.clear()
        self._group_exhausted_today.clear()

    def set_fail_open(self, active: bool) -> None:
        """
        Cập nhật cờ `fail_open_active` từ tầng đồng bộ mạng (`SyncClient`) và lưu xuống SQLite.
        Khi vào hoặc thoát khỏi Fail-Open, xóa mốc ân hạn & cờ exhausted để cấp lại ân hạn mới.
        """
        new_state = bool(active)
        if new_state != self.fail_open_active:
            self.fail_open_active = new_state
            self._group_grace_start_mono.clear()
            self._group_exhausted_today.clear()
        self.persist_state()

    def reset_usage(self, today_str: str | None = None) -> dict[str, Any]:
        """
        Đặt lại toàn bộ thời gian sử dụng nhóm (creative, games, ...) về 0,
        xóa cờ nhóm đã vượt hạn mức (_group_exhausted_today), xóa bộ đếm ân hạn nhóm,
        reset trạng thái cảnh báo nhóm và ghi group_used_json = '{}' vào sync_state.
        Lưu ý: Blacklist (như Notepad) vẫn giữ nguyên hiệu lực chặn theo chính sách.
        """
        if today_str is not None and str(today_str).strip():
            self.quota_date = str(today_str).strip()
        self._group_used_float = {g: 0.0 for g in self.group_budgets}
        self._group_grace_start_mono.clear()
        self._group_exhausted_today.clear()
        self._pending_counting_delta = 0.0
        self._blocked_spam_guard.clear()
        with self._apps_lock:
            self._foreground_usage_sec.clear()
            self._foreground_flushed_sec.clear()
        return self.persist_state(clear_groups=True)

    def _inspect_process(self, raw_proc: Any) -> ProcessSnapshot | None:
        """
        Đọc an toàn thông tin (pid, name, exe_path, sha256) của một tiến trình.
        Bọc đầy đủ NoSuchProcess, AccessDenied, ZombieProcess, PermissionError.
        """
        try:
            if isinstance(raw_proc, dict):
                pid = int(raw_proc["pid"])
            else:
                pid = int(raw_proc.pid)
        except (
            psutil.NoSuchProcess,
            psutil.ZombieProcess,
            psutil.AccessDenied,
            KeyError,
            TypeError,
            ValueError,
        ):
            return None
        except Exception:
            return None

        name_str = ""
        exe_str: str | None = None

        # Ưu tiên lấy từ dict info của psutil.process_iter(['pid', 'name', 'exe']) nếu có
        info_dict = getattr(raw_proc, "info", None)
        if isinstance(raw_proc, dict):
            info_dict = raw_proc

        if isinstance(info_dict, dict):
            if info_dict.get("name"):
                name_str = str(info_dict["name"]).strip()
            if info_dict.get("exe"):
                exe_str = str(info_dict["exe"]).strip()

        if not name_str:
            try:
                name_attr = getattr(raw_proc, "name", None)
                val = name_attr() if callable(name_attr) else name_attr
                if val:
                    name_str = str(val).strip()
            except (
                psutil.NoSuchProcess,
                psutil.ZombieProcess,
                psutil.AccessDenied,
                PermissionError,
                OSError,
            ):
                pass
            except Exception:
                pass

        if exe_str is None:
            try:
                exe_attr = getattr(raw_proc, "exe", None)
                val = exe_attr() if callable(exe_attr) else exe_attr
                if val:
                    exe_str = str(val).strip()
            except (
                psutil.NoSuchProcess,
                psutil.ZombieProcess,
                psutil.AccessDenied,
                PermissionError,
                OSError,
            ):
                exe_str = None
            except Exception:
                exe_str = None

        if not name_str and exe_str:
            try:
                name_str = Path(exe_str).name
            except Exception:
                name_str = ""

        name_lower = name_str.lower()
        exe_basename_lower: str | None = None
        if exe_str:
            try:
                exe_basename_lower = Path(exe_str).name.lower()
            except Exception:
                exe_basename_lower = None

        # Kiểm tra System Whitelist trước khi đọc đĩa băm SHA-256 để tiết kiệm I/O và bảo vệ tuyệt đối
        if is_system_whitelisted(
            pid=pid,
            name=name_str,
            exe_path=exe_str,
            agent_pid=self.agent_pid,
        ):
            return None

        sha256_hex: str | None = None
        if exe_str:
            sha256_hex = self.hash_cache.get_sha256(exe_str)

        return ProcessSnapshot(
            pid=pid,
            name=name_str or (exe_basename_lower or f"pid_{pid}"),
            name_lower=name_lower or (exe_basename_lower or ""),
            exe_path=exe_str,
            exe_basename_lower=exe_basename_lower,
            sha256=sha256_hex,
            raw_proc=raw_proc,
        )

    def terminate_processes(
        self,
        proc_snapshots: Iterable[ProcessSnapshot],
    ) -> list[dict[str, Any]]:
        """
        Đóng danh sách tiến trình theo quy trình an toàn:
        1. Bỏ qua mọi tiến trình thuộc System Whitelist hoặc PID của chính Agent.
        2. Gọi proc.terminate() trên toàn bộ tiến trình mục tiêu.
        3. Chờ tối đa kill_wait_sec (2.0 giây) qua wait_procs_fn (psutil.wait_procs).
        4. Nếu tiến trình vẫn còn sống sau thời gian chờ, cưỡng chế bằng proc.kill().
        """
        safe_targets: list[ProcessSnapshot] = []
        for snap in proc_snapshots:
            if is_system_whitelisted(
                pid=snap.pid,
                name=snap.name,
                exe_path=snap.exe_path,
                agent_pid=self.agent_pid,
            ):
                continue
            safe_targets.append(snap)

        if not safe_targets:
            return []

        results: list[dict[str, Any]] = []
        if self.dry_run:
            for snap in safe_targets:
                results.append({
                    "pid": snap.pid,
                    "name": snap.name,
                    "exe_path": snap.exe_path,
                    "sha256": snap.sha256,
                    "action": "dry_run",
                    "success": True,
                })
            return results

        wait_candidates: list[Any] = []
        snap_by_raw_id: dict[int, ProcessSnapshot] = {}
        action_by_pid: dict[int, str] = {}
        success_by_pid: dict[int, bool] = {}

        for snap in safe_targets:
            raw = snap.raw_proc
            try:
                term_fn = getattr(raw, "terminate", None)
                if callable(term_fn):
                    term_fn()
                    action_by_pid[snap.pid] = "terminated"
                    success_by_pid[snap.pid] = True
                    wait_candidates.append(raw)
                    snap_by_raw_id[id(raw)] = snap
                else:
                    action_by_pid[snap.pid] = "no_terminate_method"
                    success_by_pid[snap.pid] = False
            except psutil.NoSuchProcess:
                action_by_pid[snap.pid] = "already_exited"
                success_by_pid[snap.pid] = True
            except (psutil.AccessDenied, psutil.ZombieProcess, PermissionError, OSError):
                # Nếu terminate() bị từ chối hoặc lỗi, vẫn đưa vào danh sách thử kill()
                action_by_pid[snap.pid] = "terminate_denied"
                success_by_pid[snap.pid] = False
                wait_candidates.append(raw)
                snap_by_raw_id[id(raw)] = snap
            except Exception:
                action_by_pid[snap.pid] = "terminate_error"
                success_by_pid[snap.pid] = False

        if wait_candidates:
            _gone, alive = self.wait_procs_fn(wait_candidates, self.kill_wait_sec)
            for raw_alive in alive:
                snap = snap_by_raw_id.get(id(raw_alive))
                pid_val = snap.pid if snap is not None else getattr(raw_alive, "pid", -1)
                try:
                    kill_fn = getattr(raw_alive, "kill", None)
                    if callable(kill_fn):
                        kill_fn()
                        action_by_pid[pid_val] = "killed"
                        success_by_pid[pid_val] = True
                except psutil.NoSuchProcess:
                    action_by_pid[pid_val] = "terminated"
                    success_by_pid[pid_val] = True
                except (
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                    PermissionError,
                    OSError,
                ):
                    action_by_pid[pid_val] = "kill_denied"
                    success_by_pid[pid_val] = False
                except Exception:
                    action_by_pid[pid_val] = "kill_error"
                    success_by_pid[pid_val] = False

        for snap in safe_targets:
            results.append({
                "pid": snap.pid,
                "name": snap.name,
                "exe_path": snap.exe_path,
                "sha256": snap.sha256,
                "action": action_by_pid.get(snap.pid, "terminated"),
                "success": bool(success_by_pid.get(snap.pid, False)),
            })

        return results

    def _should_emit_blocked_event(
        self,
        pid: int,
        app_key: str,
        reason: str,
        raw_proc: Any,
        now_mono: float,
    ) -> bool:
        """
        Kiểm tra chống spam sự kiện blocked_app cho cùng một (pid, app_key, reason):
        Nếu cùng một đối tượng tiến trình (cùng PID và cùng instance) vẫn chưa thoát từ nhịp trước
        và đang trong khoảng anti_spam_cooldown_sec thì không chèn trùng sự kiện vào event_queue.
        """
        guard_key = (int(pid), app_key.lower(), reason)
        proc_id = id(raw_proc)
        prev = self._blocked_spam_guard.get(guard_key)
        if prev is not None:
            last_mono, last_proc_id = prev
            if (
                last_proc_id == proc_id
                and (now_mono - last_mono) < self.anti_spam_cooldown_sec
            ):
                return False

        self._blocked_spam_guard[guard_key] = (now_mono, proc_id)
        return True

    def _record_session_stop(
        self,
        session: MonitoredSession,
        now_mono: float,
        now_utc_ts: int,
        events_out: list[dict[str, Any]],
    ) -> None:
        """Ghi sự kiện app_stop kèm thời lượng chạy (duration_sec) khi tiến trình giám sát kết thúc."""
        duration_sec = max(0, int(round(now_mono - session.start_mono)))
        self._enqueue_db_event(
            now_utc_ts=now_utc_ts,
            event_type="app_stop",
            subject=session.app_name,
            duration_sec=duration_sec,
        )
        stop_ev: dict[str, Any] = {
            "type": "app_stop",
            "db_type": "app_stop",
            "pid": session.pid,
            "app_name": session.app_name,
            "subject": session.app_name,
            "group": session.group_name,
            "exe_path": session.exe_path,
            "sha256": session.sha256,
            "match_by": session.match_by,
            "duration_sec": duration_sec,
        }
        events_out.append(stop_ev)
        if self.on_app_stop is not None:
            self.on_app_stop(stop_ev)

    def tick(
        self,
        now_mono: float,
        delta: float,
        is_counting: bool,
        fail_open: bool,
        today_str: str,
        lock_active: bool = False,
        idle_sec: float = 0.0,
    ) -> dict[str, Any]:
        """
        Thực hiện một nhịp kiểm soát ứng dụng và hạn mức nhóm, đồng bộ với ScreenTimeEnforcer:
        - Cộng dồn pending_delta khi is_counting == True và không phải cú nhảy Sleep.
        - Chỉ quét psutil.process_iter mỗi scan_interval_sec (2.0s), khi chạm mốc hạn mức/hết ân hạn,
          hoặc ngay thời điểm máy chuyển sang trạng thái khóa (lock_active == True).
        - Khi lock_active == True: đóng ngay các ứng dụng thuộc nhóm có kill_on_lock == True (như 'games')
          với reason='locked_kill_games', đồng thời giữ nguyên nhóm 'creative', 'study' và trình duyệt.
        - Xử lý Blacklist (đóng ngay lập tức), Group Budgets (cộng 1*delta/nhóm, ân hạn, chống mở lại)
          và theo dõi vòng đời app_start / app_stop.
        """
        now_mono_f = float(now_mono)
        raw_delta_f = max(0.0, float(delta))
        is_sleep_jump = raw_delta_f > self.max_delta_sec
        lock_active_b = bool(lock_active)
        just_entered_lock = lock_active_b and not self._prev_lock_active
        self._prev_lock_active = lock_active_b

        wall_dt = _to_utc7_datetime(self.wall_time_fn())
        now_utc_ts = int(wall_dt.timestamp())
        clean_today = str(today_str).strip() or wall_dt.strftime("%Y-%m-%d")

        # 2a. Xác định trạng thái Tạm nghỉ (pause_until) tách biệt hoàn toàn với Fail-Open
        if self.pause_until > 0 and now_utc_ts >= self.pause_until:
            self.pause_until = 0
        paused = self.is_paused(now_utc_ts)

        effective_tick_delta = (
            raw_delta_f
            if (bool(is_counting) and not is_sleep_jump and not lock_active_b and not paused)
            else 0.0
        )

        state_changed_should_persist = False
        events_this_tick: list[dict[str, Any]] = []

        # 1. Kiểm tra bước sang ngày mới (UTC+7, M6: chỉ reset khi tiến sang ngày lớn hơn)
        if clean_today > self.quota_date:
            self.reset_usage(clean_today)
            state_changed_should_persist = False

        # 2. Kiểm tra chuyển đổi trạng thái Fail-Open (> 4 ngày) và Tạm nghỉ độc lập nhau
        if paused != getattr(self, "_prev_pause_active", False):
            self._prev_pause_active = paused
            self._group_grace_start_mono.clear()
            self._group_exhausted_today.clear()

        new_fail_open = bool(fail_open)
        if new_fail_open != self.fail_open_active:
            self.fail_open_active = new_fail_open
            # Khi vào hoặc thoát khỏi Fail-Open, xóa mốc ân hạn & cờ exhausted để cấp lại đủ ân hạn mới
            self._group_grace_start_mono.clear()
            self._group_exhausted_today.clear()
            state_changed_should_persist = True

        enforcement_suspended = self.fail_open_active or paused

        if is_sleep_jump and self._last_scan_mono is not None:
            self._last_scan_mono = now_mono_f

        # 3. Cộng dồn pending_delta và quyết định có quét tiến trình ở nhịp này hay không
        self._pending_counting_delta += effective_tick_delta

        time_since_last_scan = (
            float("inf")
            if self._last_scan_mono is None
            else max(0.0, now_mono_f - self._last_scan_mono)
        )

        # Kiểm tra xem có nhóm đang hoạt động nào vừa chạm ngưỡng limit_sec hoặc vừa hết ân hạn ở đúng nhịp này
        urgent_threshold_reached = just_entered_lock
        if not enforcement_suspended and not urgent_threshold_reached:
            for g_name in self._active_groups_last_scan:
                g_cfg = self.group_budgets.get(g_name)
                if g_cfg is None or g_cfg.limit_sec is None:
                    continue
                curr_used = self._group_used_float.get(g_name, 0.0)
                if (
                    curr_used < float(g_cfg.limit_sec)
                    and (curr_used + self._pending_counting_delta)
                    >= float(g_cfg.limit_sec) - 1e-9
                ):
                    urgent_threshold_reached = True
                    break

            if not urgent_threshold_reached:
                for g_name, start_m in self._group_grace_start_mono.items():
                    g_cfg = self.group_budgets.get(g_name)
                    if (
                        g_cfg is not None
                        and g_name not in self._group_exhausted_today
                        and (now_mono_f - start_m)
                        >= float(g_cfg.grace_period_sec) - 1e-9
                    ):
                        urgent_threshold_reached = True
                        break

        should_scan = (
            self._last_scan_mono is None
            or self.scan_interval_sec <= 0.0
            or time_since_last_scan >= (self.scan_interval_sec - 1e-9)
            or urgent_threshold_reached
        )

        blocked_this_tick: list[dict[str, Any]] = []
        group_warnings_this_tick: list[dict[str, Any]] = []

        if should_scan:
            self.scan_count += 1
            self._last_scan_mono = now_mono_f
            scan_delta = self._pending_counting_delta
            self._pending_counting_delta = 0.0

            # Quét toàn bộ tiến trình hiện hành
            inspected_procs: list[ProcessSnapshot] = []
            seen_pids: set[int] = set()
            try:
                raw_iter = self.process_iter_fn()
            except Exception as exc:
                self._log_process_iter_error(exc, "tick")
                raw_iter = []

            for raw_proc in raw_iter:
                snap = self._inspect_process(raw_proc)
                if snap is not None and snap.pid not in seen_pids:
                    seen_pids.add(snap.pid)
                    inspected_procs.append(snap)
            self._last_scanned_procs_by_pid = {s.pid: s for s in inspected_procs}

            # Dọn dẹp spam guard cho các PID đã thoát hẳn
            for guard_key in list(self._blocked_spam_guard.keys()):
                if guard_key[0] not in seen_pids:
                    self._blocked_spam_guard.pop(guard_key, None)

            blacklist_targets: list[
                tuple[ProcessSnapshot, AppRule, str]
            ] = []
            group_matched_procs: dict[
                str, list[tuple[ProcessSnapshot, AppRule, str]]
            ] = {g: [] for g in self.group_budgets}

            # Phân loại từng tiến trình: Blacklist / Allowlist (ưu tiên cao nhất) -> Group Budgets
            for snap in inspected_procs:
                if self.app_control_mode == "ALLOWLIST":
                    # System Whitelist đã được lọc bảo vệ tuyệt đối trong _inspect_process();
                    # chỉ cho phép chạy các tiến trình khớp allowed_apps.
                    al_match = match_process_against_rules(snap, self.allowlist_rules)
                    if al_match is None:
                        allowlist_block_rule = AppRule(
                            app_name=snap.name,
                            reason="allowlist_not_permitted",
                        )
                        blacklist_targets.append(
                            (snap, allowlist_block_rule, "allowlist")
                        )
                        continue
                else:
                    bl_match = match_process_against_rules(snap, self.blacklist_rules)
                    if bl_match is not None:
                        bl_rule, bl_match_by = bl_match
                        blacklist_targets.append((snap, bl_rule, bl_match_by))
                        continue

                for g_name, g_cfg in self.group_budgets.items():
                    grp_match = match_process_against_rules(snap, g_cfg.rules)
                    if grp_match is not None:
                        grp_rule, grp_match_by = grp_match
                        group_matched_procs[g_name].append(
                            (snap, grp_rule, grp_match_by)
                        )
                        break

            # 4. Xử lý Blacklist / Allowlist (đóng ngay lập tức nếu không ở trạng thái Fail-Open / Tạm nghỉ)
            if blacklist_targets and not enforcement_suspended:
                snaps_to_kill = [t[0] for t in blacklist_targets]
                term_results = {
                    r["pid"]: r for r in self.terminate_processes(snaps_to_kill)
                }
                for snap, rule, match_by in blacklist_targets:
                    t_res = term_results.get(snap.pid, {})
                    if t_res.get("success", False) and not self.dry_run:
                        # Đánh dấu PID đã bị đóng để không tính vào phiên đang chạy
                        seen_pids.discard(snap.pid)

                    block_reason = (
                        "allowlist_not_permitted"
                        if rule.reason == "allowlist_not_permitted"
                        else "blacklist"
                    )

                    if self._should_emit_blocked_event(
                        pid=snap.pid,
                        app_key=rule.app_name,
                        reason=block_reason,
                        raw_proc=snap.raw_proc,
                        now_mono=now_mono_f,
                    ):
                        self._enqueue_db_event(
                            now_utc_ts=now_utc_ts,
                            event_type="blocked_app",
                            subject=rule.app_name,
                            duration_sec=0,
                        )
                        block_ev: dict[str, Any] = {
                            "type": "blocked_app",
                            "db_type": "blocked_app",
                            "pid": snap.pid,
                            "app_name": rule.app_name,
                            "process_name": snap.name,
                            "subject": rule.app_name,
                            "exe_path": snap.exe_path,
                            "sha256": snap.sha256,
                            "match_by": match_by,
                            "reason": block_reason,
                            "group": None,
                            "action": t_res.get("action", "terminated"),
                            "metadata": {
                                "app_name": rule.app_name,
                                "exe_path": snap.exe_path,
                                "sha256": snap.sha256,
                                "match_by": match_by,
                                "reason": block_reason,
                            },
                        }
                        blocked_this_tick.append(block_ev)
                        events_this_tick.append(block_ev)
                        state_changed_should_persist = True
                        if self.on_block is not None:
                            self.on_block(block_ev)

            # 5. Xử lý Group Budgets & Theo dõi vòng đời app_start / app_stop
            active_groups_now: set[str] = set()
            currently_alive_monitored_pids: set[int] = set()
            monitored_summary: list[dict[str, Any]] = []

            for g_name, g_cfg in self.group_budgets.items():
                matched_list = group_matched_procs.get(g_name, [])
                has_running = len(matched_list) > 0

                if has_running:
                    active_groups_now.add(g_name)
                    # Quy tắc Hợp đồng 1: Dù mở >= 1 tiến trình cùng nhóm, chỉ cộng đúng 1 lần scan_delta
                    if scan_delta > 0.0 and not paused and g_name not in self._group_exhausted_today:
                        self._group_used_float[g_name] = (
                            self._group_used_float.get(g_name, 0.0) + scan_delta
                        )

                used_sec = self.get_group_used_sec(g_name)
                budget_exceeded = (
                    g_cfg.limit_sec is not None and used_sec >= g_cfg.limit_sec
                )

                if enforcement_suspended:
                    # Trong chế độ Fail-Open hoặc Tạm nghỉ: chỉ theo dõi vòng đời, không đóng ứng dụng
                    self._group_grace_start_mono.pop(g_name, None)
                    self._group_exhausted_today.discard(g_name)
                    for snap, rule, match_by in matched_list:
                        currently_alive_monitored_pids.add(snap.pid)
                        monitored_summary.append({
                            "pid": snap.pid,
                            "app_name": rule.app_name,
                            "process_name": snap.name,
                            "group": g_name,
                            "exe_path": snap.exe_path,
                            "sha256": snap.sha256,
                            "match_by": match_by,
                        })
                        if snap.pid not in self._active_monitored_sessions:
                            session = MonitoredSession(
                                pid=snap.pid,
                                app_name=rule.app_name,
                                group_name=g_name,
                                exe_path=snap.exe_path,
                                sha256=snap.sha256,
                                match_by=match_by,
                                start_mono=now_mono_f,
                                start_utc_ts=now_utc_ts,
                            )
                            self._active_monitored_sessions[snap.pid] = session
                            self._enqueue_db_event(
                                now_utc_ts=now_utc_ts,
                                event_type="app_start",
                                subject=rule.app_name,
                                duration_sec=0,
                            )
                            start_ev = {
                                "type": "app_start",
                                "db_type": "app_start",
                                "pid": snap.pid,
                                "app_name": rule.app_name,
                                "subject": rule.app_name,
                                "group": g_name,
                                "exe_path": snap.exe_path,
                                "sha256": snap.sha256,
                                "match_by": match_by,
                                "duration_sec": 0,
                            }
                            events_this_tick.append(start_ev)
                            if self.on_app_start is not None:
                                self.on_app_start(start_ev)
                    continue

                # Khi máy đang ở trạng thái khóa (lock_active == True) và nhóm có kill_on_lock == True (ví dụ 'games'):
                # Đóng ngay toàn bộ tiến trình thuộc nhóm này với reason='locked_kill_games',
                # nhưng giữ nguyên các nhóm có kill_on_lock == False ('creative', 'study') và trình duyệt.
                if lock_active_b and g_cfg.kill_on_lock:
                    if matched_list:
                        snaps_to_kill = [t[0] for t in matched_list]
                        term_results = {
                            r["pid"]: r
                            for r in self.terminate_processes(snaps_to_kill)
                        }
                        for snap, rule, match_by in matched_list:
                            t_res = term_results.get(snap.pid, {})
                            existing_sess = self._active_monitored_sessions.pop(
                                snap.pid, None
                            )
                            if existing_sess is not None:
                                self._record_session_stop(
                                    existing_sess,
                                    now_mono_f,
                                    now_utc_ts,
                                    events_this_tick,
                                )

                            if self._should_emit_blocked_event(
                                pid=snap.pid,
                                app_key=rule.app_name,
                                reason="locked_kill_games",
                                raw_proc=snap.raw_proc,
                                now_mono=now_mono_f,
                            ):
                                self._enqueue_db_event(
                                    now_utc_ts=now_utc_ts,
                                    event_type="blocked_app",
                                    subject=rule.app_name,
                                    duration_sec=used_sec,
                                )
                                block_ev = {
                                    "type": "blocked_app",
                                    "db_type": "blocked_app",
                                    "pid": snap.pid,
                                    "app_name": rule.app_name,
                                    "process_name": snap.name,
                                    "subject": rule.app_name,
                                    "exe_path": snap.exe_path,
                                    "sha256": snap.sha256,
                                    "match_by": match_by,
                                    "reason": "locked_kill_games",
                                    "group": g_name,
                                    "action": t_res.get("action", "terminated"),
                                    "metadata": {
                                        "app_name": rule.app_name,
                                        "exe_path": snap.exe_path,
                                        "sha256": snap.sha256,
                                        "match_by": match_by,
                                        "reason": "locked_kill_games",
                                        "group": g_name,
                                    },
                                }
                                blocked_this_tick.append(block_ev)
                                events_this_tick.append(block_ev)
                                state_changed_should_persist = True
                                if self.on_block is not None:
                                    self.on_block(block_ev)
                    continue

                # Khi không ở Fail-Open: Kiểm tra nhóm đã hết sạch giờ + ân hạn trong ngày chưa
                if g_name in self._group_exhausted_today:
                    if matched_list:
                        snaps_to_kill = [t[0] for t in matched_list]
                        term_results = {
                            r["pid"]: r
                            for r in self.terminate_processes(snaps_to_kill)
                        }
                        for snap, rule, match_by in matched_list:
                            t_res = term_results.get(snap.pid, {})
                            # Nếu tiến trình đang được theo dõi từ trước thì đóng phiên app_stop
                            existing_sess = self._active_monitored_sessions.pop(
                                snap.pid, None
                            )
                            if existing_sess is not None:
                                self._record_session_stop(
                                    existing_sess,
                                    now_mono_f,
                                    now_utc_ts,
                                    events_this_tick,
                                )

                            if self._should_emit_blocked_event(
                                pid=snap.pid,
                                app_key=rule.app_name,
                                reason="group_budget_exceeded",
                                raw_proc=snap.raw_proc,
                                now_mono=now_mono_f,
                            ):
                                self._enqueue_db_event(
                                    now_utc_ts=now_utc_ts,
                                    event_type="blocked_app",
                                    subject=rule.app_name,
                                    duration_sec=used_sec,
                                )
                                block_ev = {
                                    "type": "blocked_app",
                                    "db_type": "blocked_app",
                                    "pid": snap.pid,
                                    "app_name": rule.app_name,
                                    "process_name": snap.name,
                                    "subject": rule.app_name,
                                    "exe_path": snap.exe_path,
                                    "sha256": snap.sha256,
                                    "match_by": match_by,
                                    "reason": "group_budget_exceeded",
                                    "group": g_name,
                                    "action": t_res.get("action", "terminated"),
                                    "metadata": {
                                        "app_name": rule.app_name,
                                        "exe_path": snap.exe_path,
                                        "sha256": snap.sha256,
                                        "match_by": match_by,
                                        "reason": "group_budget_exceeded",
                                        "group": g_name,
                                    },
                                }
                                blocked_this_tick.append(block_ev)
                                events_this_tick.append(block_ev)
                                state_changed_should_persist = True
                                if self.on_block is not None:
                                    self.on_block(block_ev)
                    continue

                # Ghi nhận app_start cho các tiến trình mới mở của nhóm (khi nhóm chưa bị khóa cứng)
                for snap, rule, match_by in matched_list:
                    currently_alive_monitored_pids.add(snap.pid)
                    monitored_summary.append({
                        "pid": snap.pid,
                        "app_name": rule.app_name,
                        "process_name": snap.name,
                        "group": g_name,
                        "exe_path": snap.exe_path,
                        "sha256": snap.sha256,
                        "match_by": match_by,
                    })
                    if snap.pid not in self._active_monitored_sessions:
                        session = MonitoredSession(
                            pid=snap.pid,
                            app_name=rule.app_name,
                            group_name=g_name,
                            exe_path=snap.exe_path,
                            sha256=snap.sha256,
                            match_by=match_by,
                            start_mono=now_mono_f,
                            start_utc_ts=now_utc_ts,
                        )
                        self._active_monitored_sessions[snap.pid] = session
                        self._enqueue_db_event(
                            now_utc_ts=now_utc_ts,
                            event_type="app_start",
                            subject=rule.app_name,
                            duration_sec=0,
                        )
                        start_ev = {
                            "type": "app_start",
                            "db_type": "app_start",
                            "pid": snap.pid,
                            "app_name": rule.app_name,
                            "subject": rule.app_name,
                            "group": g_name,
                            "exe_path": snap.exe_path,
                            "sha256": snap.sha256,
                            "match_by": match_by,
                            "duration_sec": 0,
                        }
                        events_this_tick.append(start_ev)
                        if self.on_app_start is not None:
                            self.on_app_start(start_ev)

                # Kiểm tra nếu nhóm vừa chạm/vượt hạn mức -> Bắt đầu hoặc tiếp tục đếm ngược ân hạn
                if budget_exceeded:
                    if g_name not in self._group_grace_start_mono:
                        self._group_grace_start_mono[g_name] = now_mono_f
                        self._enqueue_db_event(
                            now_utc_ts=now_utc_ts,
                            event_type="quota_warning",
                            subject=f"group_warning:{g_name}",
                            duration_sec=used_sec,
                        )
                        warn_ev: dict[str, Any] = {
                            "type": "group_warning",
                            "db_type": "quota_warning",
                            "group": g_name,
                            "subject": f"group_warning:{g_name}",
                            "used_sec": used_sec,
                            "limit_sec": g_cfg.limit_sec,
                            "grace_period_sec": g_cfg.grace_period_sec,
                        }
                        group_warnings_this_tick.append(warn_ev)
                        events_this_tick.append(warn_ev)
                        state_changed_should_persist = True
                        if self.on_group_warning is not None:
                            self.on_group_warning(
                                g_name,
                                g_cfg.grace_period_sec,
                                used_sec,
                                g_cfg.limit_sec,
                            )

                    grace_elapsed = max(
                        0.0, now_mono_f - self._group_grace_start_mono[g_name]
                    )
                    if grace_elapsed >= float(g_cfg.grace_period_sec) - 1e-9:
                        # Hết thời gian ân hạn của nhóm -> Đánh dấu exhausted và đóng toàn bộ ứng dụng thuộc nhóm
                        self._group_exhausted_today.add(g_name)
                        state_changed_should_persist = True

                        if matched_list:
                            snaps_to_kill = [t[0] for t in matched_list]
                            term_results = {
                                r["pid"]: r
                                for r in self.terminate_processes(snaps_to_kill)
                            }
                            for snap, rule, match_by in matched_list:
                                t_res = term_results.get(snap.pid, {})
                                currently_alive_monitored_pids.discard(snap.pid)
                                monitored_summary = [
                                    m
                                    for m in monitored_summary
                                    if m["pid"] != snap.pid
                                ]
                                existing_sess = self._active_monitored_sessions.pop(
                                    snap.pid, None
                                )
                                if existing_sess is not None:
                                    self._record_session_stop(
                                        existing_sess,
                                        now_mono_f,
                                        now_utc_ts,
                                        events_this_tick,
                                    )

                                if self._should_emit_blocked_event(
                                    pid=snap.pid,
                                    app_key=rule.app_name,
                                    reason="group_budget_exceeded",
                                    raw_proc=snap.raw_proc,
                                    now_mono=now_mono_f,
                                ):
                                    self._enqueue_db_event(
                                        now_utc_ts=now_utc_ts,
                                        event_type="blocked_app",
                                        subject=rule.app_name,
                                        duration_sec=used_sec,
                                    )
                                    block_ev = {
                                        "type": "blocked_app",
                                        "db_type": "blocked_app",
                                        "pid": snap.pid,
                                        "app_name": rule.app_name,
                                        "process_name": snap.name,
                                        "subject": rule.app_name,
                                        "exe_path": snap.exe_path,
                                        "sha256": snap.sha256,
                                        "match_by": match_by,
                                        "reason": "group_budget_exceeded",
                                        "group": g_name,
                                        "action": t_res.get("action", "terminated"),
                                        "metadata": {
                                            "app_name": rule.app_name,
                                            "exe_path": snap.exe_path,
                                            "sha256": snap.sha256,
                                            "match_by": match_by,
                                            "reason": "group_budget_exceeded",
                                            "group": g_name,
                                        },
                                    }
                                    blocked_this_tick.append(block_ev)
                                    events_this_tick.append(block_ev)
                                    if self.on_block is not None:
                                        self.on_block(block_ev)

            # 6. Phát hiện các tiến trình giám sát đã tự thoát -> ghi sự kiện app_stop
            for tracked_pid in list(self._active_monitored_sessions.keys()):
                if tracked_pid not in currently_alive_monitored_pids:
                    ended_session = self._active_monitored_sessions.pop(tracked_pid)
                    self._record_session_stop(
                        ended_session,
                        now_mono_f,
                        now_utc_ts,
                        events_this_tick,
                    )

            self._active_groups_last_scan = active_groups_now
            self._last_monitored_apps_summary = monitored_summary

            # 6b. Phát hiện ứng dụng người dùng mới mở (debounce 5s, bỏ qua tiến trình hệ thống)
            if not lock_active_b:
                launched_evs = self.detect_new_user_app_launches(
                    now_mono=now_mono_f,
                    now_utc_ts=now_utc_ts,
                    scanned_procs=inspected_procs,
                )
                if launched_evs:
                    events_this_tick.extend(launched_evs)

        # 6c. Theo dõi thời gian ứng dụng tiêu điểm & AFK >= 60s -> 'Máy tính'
        if effective_tick_delta > 0.0:
            self._record_foreground_activity(effective_tick_delta, idle_sec, now_utc_ts)

        # 7. Lưu định kỳ vào SQLite mỗi persist_interval_sec hoặc khi có sự kiện chặn/đổi trạng thái
        if state_changed_should_persist or (
            (now_mono_f - self._last_persist_mono) >= self.persist_interval_sec
        ):
            self.persist_state()

        group_status: dict[str, dict[str, Any]] = {}
        for g_name, g_cfg in self.group_budgets.items():
            used_s = self.get_group_used_sec(g_name)
            is_active_grp = g_name in self._active_groups_last_scan
            exhausted = g_name in self._group_exhausted_today
            live_used_s = int(
                round(
                    self._group_used_float.get(g_name, 0.0)
                    + (
                        self._pending_counting_delta
                        if (is_active_grp and not exhausted)
                        else 0.0
                    )
                )
            )
            rem_s = (
                None if g_cfg.limit_sec is None else max(0, g_cfg.limit_sec - used_s)
            )
            in_grace = self.is_group_in_grace(g_name)
            grace_rem = self.get_group_grace_remaining_sec(g_name, now_mono=now_mono_f)
            group_status[g_name] = {
                "used_sec": used_s,
                "live_used_sec": live_used_s,
                "limit_sec": g_cfg.limit_sec,
                "remaining_sec": rem_s,
                "in_grace_period": in_grace,
                "grace_remaining_sec": grace_rem,
                "exhausted": exhausted,
                "exceeded": bool(
                    (g_cfg.limit_sec is not None and used_s >= g_cfg.limit_sec)
                    or exhausted
                ),
                "kill_on_lock": bool(g_cfg.kill_on_lock),
                "active": is_active_grp,
            }

        return {
            "now_mono": now_mono_f,
            "quota_date": self.quota_date,
            "scanned": should_scan,
            "scan_count": self.scan_count,
            "pending_delta": self._pending_counting_delta,
            "is_counting": bool(is_counting) and not is_sleep_jump and not paused,
            "fail_open_active": self.fail_open_active,
            "pause_active": paused,
            "group_used_sec": self.group_used_sec,
            "group_status": group_status,
            "active_monitored_apps": list(self._last_monitored_apps_summary),
            "blocked_apps": blocked_this_tick,
            "group_warnings": group_warnings_this_tick,
            "events": events_this_tick,
        }

    def stop(self) -> None:
        """Dừng bộ kiểm soát ứng dụng và lưu ngay trạng thái group_used_json xuống SQLite."""
        self.persist_state()


class EnforcerCoordinator:
    """
    Bộ điều phối kết hợp ScreenTimeEnforcer và AppController trên cùng một nhịp vòng lặp
    và cùng một cơ sở dữ liệu LocalStorage (sẵn sàng cho Windows Service).
    """

    def __init__(
        self,
        storage: LocalStorage,
        policy_dict: dict[str, Any] | None = None,
        screentime: ScreenTimeEnforcer | None = None,
        app_controller: AppController | None = None,
        tick_interval: float = 1.0,
        scan_interval_sec: float = 2.0,
        max_delta_sec: float = 15.0,
        persist_interval_sec: float = 30.0,
        kill_wait_sec: float = 2.0,
        dry_run_lock: bool = False,
        dry_run_apps: bool = False,
        lock_duration_sec: float | None = None,
        relock_check_interval_sec: float = 0.5,
        relock_cooldown_sec: float = 1.5,
        lock_persist_interval_sec: float = 5.0,
        monotonic_fn: Callable[[], float] | None = None,
        wall_time_fn: Callable[[], datetime | float | int] | None = None,
        idle_sec_fn: Callable[[], float] | None = None,
        is_locked_fn: Callable[[], bool] | None = None,
        lock_workstation_fn: Callable[[], bool] | None = None,
        process_iter_fn: Callable[[], Iterable[Any]] | None = None,
        wait_procs_fn: Callable[[list[Any], float], tuple[list[Any], list[Any]]] | None = None,
        hash_cache: ExeHashCache | None = None,
        audio_controller: SystemAudioController | None = None,
        on_quota_warning: Callable[[int, int], None] | None = None,
        on_lock: Callable[[str], None] | None = None,
        on_relock: Callable[[str, float], None] | None = None,
        on_unlock: Callable[[str], None] | None = None,
        on_block: Callable[[dict[str, Any]], None] | None = None,
        on_group_warning: Callable[[str, int, int, int], None] | None = None,
        on_app_start: Callable[[dict[str, Any]], None] | None = None,
        on_app_stop: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.storage: LocalStorage = storage
        self.tick_interval: float = float(tick_interval)
        self._running: bool = False
        self._last_is_counting: bool = False
        self._last_is_idle: bool = False
        self._last_is_locked_screen: bool = False

        # Khởi tạo AppController trước hoặc cùng lúc với ScreenTimeEnforcer để đồng bộ quota_date
        if app_controller is not None:
            self.app_controller: AppController = app_controller
        else:
            self.app_controller = AppController(
                storage=storage,
                policy_dict=policy_dict,
                scan_interval_sec=scan_interval_sec,
                max_delta_sec=max_delta_sec,
                persist_interval_sec=persist_interval_sec,
                kill_wait_sec=kill_wait_sec,
                dry_run=dry_run_apps,
                hash_cache=hash_cache,
                process_iter_fn=process_iter_fn,
                wait_procs_fn=wait_procs_fn,
                monotonic_fn=monotonic_fn,
                wall_time_fn=wall_time_fn,
                on_block=on_block,
                on_group_warning=on_group_warning,
                on_app_start=on_app_start,
                on_app_stop=on_app_stop,
            )

        if screentime is not None:
            self.screentime: ScreenTimeEnforcer = screentime
        else:
            self.screentime = ScreenTimeEnforcer(
                storage=storage,
                policy_dict=policy_dict,
                tick_interval=tick_interval,
                max_delta_sec=max_delta_sec,
                persist_interval_sec=persist_interval_sec,
                dry_run=dry_run_lock,
                monotonic_fn=monotonic_fn,
                wall_time_fn=wall_time_fn,
                idle_sec_fn=idle_sec_fn,
                is_locked_fn=is_locked_fn,
                lock_workstation_fn=lock_workstation_fn,
                on_warning=on_quota_warning,
                on_lock=on_lock,
                lock_duration_sec=lock_duration_sec,
                relock_check_interval_sec=relock_check_interval_sec,
                relock_cooldown_sec=relock_cooldown_sec,
                lock_persist_interval_sec=lock_persist_interval_sec,
                on_relock=on_relock,
                on_unlock=on_unlock,
                audio_controller=audio_controller,
            )

    def reload_policy(self, policy_dict: dict[str, Any] | None = None) -> bool:
        """
        Nạp nóng chính sách cho cả ScreenTimeEnforcer và AppController.
        Trả về True nếu máy đang khóa và vừa được gỡ khóa tức thì nhờ chính sách mới.
        """
        unlocked = self.screentime.reload_policy(policy_dict)
        self.app_controller.reload_policy(policy_dict)
        return unlocked

    def get_status_snapshot(self) -> dict[str, Any]:
        """
        Trả về dict trạng thái tổng hợp chuẩn hóa (chỉ dùng kiểu nguyên thủy JSON-serializable)
        phục vụ giao tiếp IPC với Tray UI (Hợp đồng 2).
        """
        group_usage: dict[str, dict[str, Any]] = {}
        for g_name, g_cfg in self.app_controller.group_budgets.items():
            used_sec = int(self.app_controller.get_group_used_sec(g_name))
            limit_sec = int(g_cfg.limit_sec) if g_cfg.limit_sec is not None else None
            remaining_sec = (
                max(0, limit_sec - used_sec) if limit_sec is not None else None
            )
            exceeded = bool(
                (limit_sec is not None and used_sec >= limit_sec)
                or g_name in self.app_controller._group_exhausted_today
            )
            group_usage[str(g_name)] = {
                "used_sec": used_sec,
                "limit_sec": limit_sec,
                "remaining_sec": remaining_sec,
                "exceeded": exceeded,
                "kill_on_lock": bool(g_cfg.kill_on_lock),
            }

        active_app_names: list[str] = []
        seen_names: set[str] = set()
        for app_info in self.app_controller._last_monitored_apps_summary:
            app_name = str(app_info.get("app_name") or "").strip()
            if app_name and app_name not in seen_names:
                seen_names.add(app_name)
                active_app_names.append(app_name)

        return {
            "quota_date": str(self.screentime.quota_date),
            "daily_quota_sec": int(self.screentime.daily_quota_sec),
            "quota_used_sec": int(self.screentime.quota_used_sec),
            "quota_remaining_sec": int(self.screentime.remaining_sec),
            "is_counting": bool(self._last_is_counting),
            "is_idle": bool(self._last_is_idle),
            "is_locked_screen": bool(self._last_is_locked_screen),
            "fail_open_active": bool(self.screentime.fail_open_active),
            "lock_active": bool(self.screentime.lock_active),
            "lock_remaining_sec": round(
                float(self.screentime.lock_remaining_sec), 2
            ),
            "lock_reason": str(self.screentime.lock_reason),
            "group_usage": group_usage,
            "active_monitored_apps": active_app_names,
        }

    def persist_state(self) -> dict[str, Any]:
        """Lưu đồng thời trạng thái của cả hai module xuống bảng sync_state."""
        self.screentime.persist_state()
        return self.app_controller.persist_state()

    def tick(self) -> dict[str, Any]:
        """
        Thực hiện một nhịp điều phối đồng bộ:
        1. Gọi ScreenTimeEnforcer.tick() để lấy delta, is_counting, lock_active, cycle_reset_required, fail_open, today_str.
        2. Nếu cycle_reset_required == True (vừa hết thời gian khóa test hoặc qua ngày mới):
           gọi ngay app_controller.reset_usage(today_str) để mở khóa và cấp lại hạn mức cho creative & games.
        3. Khi lock_active == True, ép is_counting = False sang AppController để không cộng oan giờ nhóm.
        """
        screen_snap = self.screentime.tick()
        now_mono = float(screen_snap.get("now_mono", self.screentime.prev_mono))
        delta = float(screen_snap["delta"])
        lock_active = bool(screen_snap.get("lock_active", False))
        cycle_reset_required = bool(
            screen_snap.get("cycle_reset_required", False)
        )
        today_str = str(screen_snap.get("today_str", screen_snap["quota_date"]))
        fail_open = bool(screen_snap["fail_open_active"])
        pause_active = bool(screen_snap.get("pause_active", False))
        pause_until = int(screen_snap.get("pause_until", 0) or 0)
        self.app_controller.pause_until = pause_until

        if cycle_reset_required:
            self.app_controller.reset_usage(today_str)

        is_counting = (
            False
            if (lock_active or pause_active)
            else bool(
                screen_snap.get(
                    "is_counting", screen_snap["effective_delta"] > 0.0
                )
            )
        )
        self._last_is_counting = is_counting
        self._last_is_idle = bool(screen_snap.get("is_idle", False))
        self._last_is_locked_screen = bool(
            screen_snap.get("is_locked", screen_snap["is_workstation_locked"])
        )

        app_snap = self.app_controller.tick(
            now_mono=now_mono,
            delta=delta,
            is_counting=is_counting,
            fail_open=fail_open,
            today_str=today_str,
            lock_active=lock_active,
            idle_sec=float(screen_snap.get("idle_sec") or 0.0),
        )

        combined_events = list(screen_snap.get("events", [])) + list(
            app_snap.get("events", [])
        )

        return {
            "wall_time": screen_snap["wall_time"],
            "now_mono": now_mono,
            "today_str": today_str,
            "delta": delta,
            "effective_delta": screen_snap["effective_delta"],
            "is_counting": is_counting,
            "is_idle": bool(screen_snap.get("is_idle", False)),
            "is_locked": bool(
                screen_snap.get("is_locked", screen_snap["is_workstation_locked"])
            ),
            "is_sleep_jump": screen_snap["is_sleep_jump"],
            "idle_sec": screen_snap["idle_sec"],
            "fail_open_active": fail_open,
            "pause_active": pause_active,
            "pause_until": pause_until,
            "quota_used_sec": screen_snap["quota_used_sec"],
            "daily_quota_sec": screen_snap["daily_quota_sec"],
            "remaining_sec": screen_snap["remaining_sec"],
            "in_grace_period": screen_snap["in_grace_period"],
            "grace_remaining_sec": screen_snap["grace_remaining_sec"],
            "lock_active": lock_active,
            "lock_remaining_sec": float(
                screen_snap.get("lock_remaining_sec", 0.0)
            ),
            "lock_reason": str(screen_snap.get("lock_reason", "")),
            "locked_triggered": bool(
                screen_snap.get("locked_triggered", False)
            ),
            "relock_triggered": bool(
                screen_snap.get("relock_triggered", False)
            ),
            "relock_count": int(screen_snap.get("relock_count", 0)),
            "unlocked_triggered": bool(
                screen_snap.get("unlocked_triggered", False)
            ),
            "cycle_reset_required": cycle_reset_required,
            "screentime_status": screen_snap["status"],
            "group_used_sec": app_snap["group_used_sec"],
            "group_status": app_snap["group_status"],
            "active_monitored_apps": app_snap["active_monitored_apps"],
            "blocked_apps": app_snap["blocked_apps"],
            "group_warnings": app_snap["group_warnings"],
            "events": combined_events,
            "screentime": screen_snap,
            "app_controller": app_snap,
        }

    def stop(self) -> None:
        """Dừng vòng lặp điều phối và lưu bền vững trạng thái của cả 2 module xuống SQLite."""
        self._running = False
        self.screentime.stop()
        self.app_controller.stop()

    def run(
        self,
        max_ticks: int | None = None,
        stop_on_lock: bool = False,
        on_tick: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        """
        Chạy vòng lặp điều phối với nhịp linh hoạt:
        - Khi lock_active == True: tự động rút nhịp lặp xuống 0.5s (relock_check_interval_sec) để Re-lock tức thì.
        - Khi hoạt động bình thường: giữ nhịp 1.0s (tick_interval), AppController vẫn quét tiến trình mỗi 2.0s.
        """
        self._running = True
        ticks_count = 0
        try:
            while self._running:
                snapshot = self.tick()
                ticks_count += 1
                if on_tick is not None:
                    on_tick(snapshot)
                if stop_on_lock and snapshot["screentime"]["locked_triggered"]:
                    break
                if max_ticks is not None and ticks_count >= max_ticks:
                    break
                sleep_sec = (
                    self.screentime.relock_check_interval_sec
                    if snapshot.get("lock_active", False)
                    else self.tick_interval
                )
                time.sleep(sleep_sec)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


def discover_local_test_app_hashes(
    hash_cache: ExeHashCache | None = None,
) -> dict[str, list[tuple[str, str]]]:
    """
    Tự động tìm đường dẫn thực tế và tính mã băm SHA-256 trên máy hiện tại cho 3 ứng dụng test:
    - notepad (C:\\Windows\\System32\\notepad.exe và WindowsApps\\Microsoft.WindowsNotepad*)
    - mspaint (C:\\Windows\\System32\\mspaint.exe và WindowsApps\\Microsoft.Paint*)
    - solitaire (WindowsApps\\Microsoft.MicrosoftSolitaireCollection*)
    Trả về dict: {"notepad": [(path, sha256), ...], "mspaint": [...], "solitaire": [...]}.
    """
    cache = hash_cache or ExeHashCache()
    discovered: dict[str, list[tuple[str, str]]] = {
        "notepad": [],
        "mspaint": [],
        "solitaire": [],
    }

    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidate_paths: dict[str, list[Path]] = {
        "notepad": [
            sys_root / "System32" / "notepad.exe",
            sys_root / "notepad.exe",
        ],
        "mspaint": [
            sys_root / "System32" / "mspaint.exe",
        ],
        "solitaire": [],
    }

    # Tra cứu thư mục cài đặt gói UWP/MSIX từ Registry của người dùng hiện tại
    reg_key_path = (
        r"Software\Classes\Local Settings\Software\Microsoft\Windows"
        r"\CurrentVersion\AppModel\Repository\Packages"
    )
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_key_path) as key:
            idx = 0
            while True:
                try:
                    subkey_name = winreg.EnumKey(key, idx)
                    idx += 1
                except OSError:
                    break

                sub_low = subkey_name.lower()
                try:
                    with winreg.OpenKey(key, subkey_name) as subkey:
                        pkg_root_val, _ = winreg.QueryValueEx(
                            subkey, "PackageRootFolder"
                        )
                        pkg_root = Path(str(pkg_root_val))
                except OSError:
                    continue

                if "windowsnotepad" in sub_low:
                    candidate_paths["notepad"].extend([
                        pkg_root / "Notepad" / "Notepad.exe",
                        pkg_root / "Notepad.exe",
                    ])
                elif "microsoft.paint" in sub_low:
                    candidate_paths["mspaint"].extend([
                        pkg_root / "PaintApp" / "mspaint.exe",
                        pkg_root / "mspaint.exe",
                    ])
                elif "microsoftsolitairecollection" in sub_low or "solitaire" in sub_low:
                    candidate_paths["solitaire"].extend([
                        pkg_root / "Solitaire.exe",
                        pkg_root / "Microsoft.MicrosoftSolitaireCollection.exe",
                    ])
    except OSError:
        pass

    for app_key, paths in candidate_paths.items():
        seen_hashes: set[str] = set()
        for p in paths:
            sha = cache.get_sha256(p)
            if sha and sha not in seen_hashes:
                seen_hashes.add(sha)
                discovered[app_key].append((str(p), sha))

    return discovered


def _run_cli(
    argv: list[str] | None = None,
    countdown_sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    """
    Chế độ chạy sống kết hợp CLI: bật đồng thời ScreenTimeEnforcer + AppController
    qua EnforcerCoordinator trên DB SQLite tạm (trong .tmp_test/ hoặc --db-path cố định)
    và kiểm chứng thực tế trên Notepad (Blacklist), Paint (Group 'creative'),
    Solitaire & Casual Games (Group 'games'), cùng Re-lock chống đăng nhập lại & chống Reboot.
    """
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(
        description=(
            "Familio EnforcerCoordinator (ScreenTime + AppController) — "
            "Chế độ chạy sống kiểm chứng thực tế trên Notepad, Paint, Solitaire & Re-lock"
        )
    )
    parser.add_argument(
        "--use-min",
        type=float,
        default=None,
        help="Thời gian sử dụng trước khi khóa máy (phút, hỗ trợ số lẻ như 0.5 = 30 giây).",
    )
    parser.add_argument(
        "--lock-min",
        type=float,
        default=None,
        help=(
            "Thời gian khóa máy ở chế độ Test (phút, hỗ trợ số lẻ như 0.5 = 30 giây). "
            "VAN AN TOÀN: bắt buộc 0 < lock-min <= 5.0 phút (tối đa 300 giây)."
        ),
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=None,
        help="Đường dẫn tệp SQLite cố định (ví dụ .tmp_test/reboot_test.db) để kiểm chứng kịch bản Reboot.",
    )
    parser.add_argument(
        "--paint-limit-sec",
        type=int,
        default=30,
        help="Hạn mức thời gian cho nhóm 'creative' - Paint (giây, mặc định: 30).",
    )
    parser.add_argument(
        "--solitaire-limit-sec",
        type=int,
        default=45,
        help="Hạn mức thời gian cho nhóm 'games' - Solitaire (giây, mặc định: 45).",
    )
    parser.add_argument(
        "--app-grace-sec",
        type=int,
        default=10,
        help="Thời gian ân hạn trước khi đóng ứng dụng hết hạn mức nhóm (giây, mặc định: 10).",
    )
    parser.add_argument(
        "--quota-min",
        type=float,
        default=5.0,
        help="Hạn mức tổng thời gian sử dụng máy tính trong ngày (phút, mặc định: 5).",
    )
    parser.add_argument(
        "--lock-grace-sec",
        type=int,
        default=10,
        help="Thời gian ân hạn trước khi khóa màn hình khi hết tổng screentime (giây, mặc định: 10).",
    )
    parser.add_argument(
        "--scan-interval-sec",
        type=float,
        default=2.0,
        help="Chu kỳ quét danh sách tiến trình psutil.process_iter (giây, mặc định: 2.0).",
    )
    parser.add_argument(
        "--tick-sec",
        type=float,
        default=1.0,
        help="Chu kỳ mỗi nhịp vòng lặp chính (giây, mặc định: 1.0).",
    )
    parser.add_argument(
        "--idle-sec",
        type=int,
        default=300,
        help="Ngưỡng không thao tác phím/chuột để tạm dừng cộng giờ (giây, mặc định: 300).",
    )
    parser.add_argument(
        "--dry-run-apps",
        action="store_true",
        help="Chỉ ghi nhận và in log khi phát hiện/hết giờ ứng dụng, không tắt ứng dụng thật.",
    )
    parser.add_argument(
        "--real-lock",
        action="store_true",
        help="Cho phép gọi LockWorkStation() khóa màn hình thật khi hết tổng quota screentime.",
    )
    parser.add_argument(
        "--dry-run-lock",
        action="store_true",
        help="Chỉ mô phỏng log khóa màn hình, không gọi LockWorkStation() thật kể cả khi có --lock-min.",
    )
    parser.add_argument(
        "--no-audio-control",
        action="store_true",
        help="Bỏ qua điều khiển dừng media (VK_MEDIA_STOP) và tắt tiếng loa (pycaw) khi khóa máy.",
    )
    parser.add_argument(
        "--max-ticks",
        type=int,
        default=None,
        help="Số nhịp chạy tối đa trước khi tự dừng (tùy chọn).",
    )
    args = parser.parse_args(argv)

    # Kiểm tra VAN AN TOÀN bắt buộc cho --lock-min (0 < lock_min <= 5.0 phút)
    try:
        validated_lock_min = validate_test_lock_min(args.lock_min)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    effective_quota_min = (
        float(args.use_min) if args.use_min is not None else float(args.quota_min)
    )
    lock_duration_sec = (
        validated_lock_min * 60.0 if validated_lock_min is not None else None
    )

    # Khi truyền --lock-min, tự động bật khóa máy thật (trừ khi có --dry-run-lock)
    if args.dry_run_lock:
        real_lock_enabled = False
    elif validated_lock_min is not None:
        real_lock_enabled = True
    else:
        real_lock_enabled = bool(args.real_lock)

    audio_control_enabled = (not args.no_audio_control) and (
        real_lock_enabled or validated_lock_min is not None
    ) and (not args.dry_run_lock)

    shared_cache = ExeHashCache(max_entries=512)
    discovered = discover_local_test_app_hashes(hash_cache=shared_cache)

    notepad_hashes = [sha for _p, sha in discovered["notepad"]]
    paint_hashes = [sha for _p, sha in discovered["mspaint"]]
    solitaire_hashes = [sha for _p, sha in discovered["solitaire"]]

    DEFAULT_TMP_TEST_DIR.mkdir(parents=True, exist_ok=True)
    temp_dir_ctx = (
        None
        if args.db_path
        else tempfile.TemporaryDirectory(
            prefix="familio_enforcer_live_", dir=str(DEFAULT_TMP_TEST_DIR)
        )
    )
    storage: LocalStorage | None = None
    try:
        if args.db_path:
            temp_db_path = Path(args.db_path).resolve()
            temp_db_path.parent.mkdir(parents=True, exist_ok=True)
            db_mode_label = f"{temp_db_path} (BỀN VỮNG — hỗ trợ test giả lập Reboot)"
        else:
            assert temp_dir_ctx is not None
            temp_db_path = Path(temp_dir_ctx.name) / "temp_ogk_agent.db"
            db_mode_label = f"{temp_db_path} (TẠM — tự xóa khi thoát)"

        storage = LocalStorage(db_path=temp_db_path)

        live_policy: dict[str, Any] = {
            "policy_id": 301,
            "child_id": 1,
            "policy_version": 1,
            "daily_quota_min": effective_quota_min,
            "grace_period_sec": args.lock_grace_sec,
            "idle_timeout_sec": args.idle_sec,
            "schedule_7x48": build_default_schedule_7x48(1),
            "blacklist": [
                {
                    "app_name": "notepad.exe",
                    "sha256": notepad_hashes,
                    "exe_names": ["notepad.exe"],
                    "reason": "blacklist",
                }
            ],
            "group_budgets": {
                "creative": {
                    "daily_limit_sec": args.paint_limit_sec,
                    "grace_period_sec": args.app_grace_sec,
                    "kill_on_lock": False,
                    "apps": [
                        {
                            "app_name": "mspaint.exe",
                            "sha256": paint_hashes,
                            "exe_names": ["mspaint.exe"],
                        }
                    ],
                },
                "games": {
                    "daily_limit_sec": args.solitaire_limit_sec,
                    "grace_period_sec": args.app_grace_sec,
                    "kill_on_lock": True,
                    "apps": [
                        {
                            "app_name": "Solitaire.exe",
                            "sha256": solitaire_hashes,
                            "exe_names": [
                                "solitaire.exe",
                                "microsoft.microsoftsolitairecollection.exe",
                            ],
                        },
                        {
                            "app_name": "RobloxPlayerBeta.exe",
                            "exe_names": ["robloxplayerbeta.exe"],
                        },
                    ],
                },
            },
        }

        app_mode_str = (
            "DRY-RUN (chỉ in log)"
            if args.dry_run_apps
            else "REAL ENFORCEMENT (TẮT THẬT ứng dụng vi phạm & tắt nhóm 'games' khi khóa máy)"
        )
        lock_mode_str = (
            "REAL LOCK + RE-LOCK (Khóa màn hình thật & chống đăng nhập lại)"
            if real_lock_enabled
            else "SAFE MODE (Không gọi LockWorkStation thật)"
        )
        audio_mode_str = (
            "BẬT (Gửi VK_MEDIA_STOP dừng YouTube/Media + Mute loa qua pycaw & khôi phục khi mở khóa)"
            if audio_control_enabled
            else "TẮT (Không tác động loa hệ thống)"
        )
        lock_duration_label = (
            f"Chế độ Test chu kỳ: khóa {lock_duration_sec:.0f}s ({validated_lock_min} phút) -> tự mở khóa & reset"
            if lock_duration_sec is not None
            else "Chế độ Chuẩn Đồ án (Hợp đồng 1): khóa tới khi sang ngày mới / đổi lịch"
        )

        print("=" * 104)
        print(
            "FAMILIO ENFORCER COORDINATOR — CHẾ ĐỘ CHẠY SỐNG KẾT HỢP (SCREENTIME + AUDIO + RE-LOCK + APP CONTROLLER)"
        )
        print(f"- DB SQLite            : {db_mode_label}")
        print(f"- Chế độ đóng ứng dụng : {app_mode_str}")
        print(f"- Chế độ khóa màn hình : {lock_mode_str}")
        print(f"- Điều khiển âm thanh  : {audio_mode_str}")
        print(f"- Cơ chế thời hạn khóa : {lock_duration_label}")
        print(
            f"- Tổng ScreenTime      : {effective_quota_min} phút ({int(round(effective_quota_min * 60))}s) | "
            f"ân hạn khóa máy: {args.lock_grace_sec}s | idle_timeout: {args.idle_sec}s"
        )
        print(
            f"- Chu kỳ nhịp          : active tick={args.tick_sec}s | "
            f"re-lock check=0.5s (debounce=1.5s) | quét tiến trình psutil={args.scan_interval_sec}s"
        )
        print("-" * 104)
        print("CẤU HÌNH 3 NHÓM ỨNG DỤNG KIỂM CHỨNG THỰC TẾ:")
        print(
            f"  1. [BLACKLIST - Tắt ngay] Notepad (notepad.exe) "
            f"| SHA-256: {', '.join(h[:12] + '...' for h in notepad_hashes) or 'fallback:notepad.exe'}"
        )
        print(
            f"  2. [GROUP 'creative' | kill_on_lock=False] Paint (mspaint.exe) — Hạn mức: {args.paint_limit_sec}s, "
            f"Ân hạn: {args.app_grace_sec}s (GIỮ NGUYÊN khi khóa máy) "
            f"| SHA-256: {', '.join(h[:12] + '...' for h in paint_hashes) or 'fallback:mspaint.exe'}"
        )
        print(
            f"  3. [GROUP 'games'    | kill_on_lock=True]  Solitaire (Solitaire.exe) & Roblox — Hạn mức: {args.solitaire_limit_sec}s, "
            f"Ân hạn: {args.app_grace_sec}s (TẮT NGAY khi khóa máy) "
            f"| SHA-256: {', '.join(h[:12] + '...' for h in solitaire_hashes) or 'fallback:solitaire.exe'}"
        )
        print("- Nhấn Ctrl+C bất kỳ lúc nào để dừng êm và xem tổng kết sự kiện trong SQLite.")
        print("=" * 104)

        if real_lock_enabled and validated_lock_min is not None:
            print(
                f"!!! [CẢNH BÁO KHÓA THẬT] Bạn đã truyền --lock-min {validated_lock_min} "
                f"(khóa màn hình thật trong {lock_duration_sec:.0f} giây sau khi hết quota + ân hạn)."
            )
            for sec_left in (3, 2, 1):
                print(
                    f"    Bắt đầu chạy sau {sec_left} giây... (Nhấn Ctrl+C ngay nếu muốn hủy)"
                )
                countdown_sleep_fn(1.0)

        def _on_app_start(ev: dict[str, Any]) -> None:
            sha_tag = (
                f"sha256:{ev['sha256'][:12]}"
                if ev.get("sha256")
                else f"fallback:{ev.get('match_by', 'exe_name')}"
            )
            print(
                f"  >>> [APP_START] Phát hiện {ev['app_name']} (PID={ev['pid']}, "
                f"nhóm={ev['group']!r}, khớp={ev['match_by']} [{sha_tag}])"
            )

        def _on_app_stop(ev: dict[str, Any]) -> None:
            print(
                f"  >>> [APP_STOP]  Tiến trình {ev['app_name']} (PID={ev['pid']}, "
                f"nhóm={ev['group']!r}) đã đóng — thời lượng chạy: {ev['duration_sec']}s"
            )

        def _on_group_warning(
            group_name: str, grace_sec: int, used_sec: int, limit_sec: int
        ) -> None:
            print(
                f"  >>> [GRACE]     Nhóm {group_name!r} chạm hạn mức ({used_sec}/{limit_sec}s)! "
                f"Bắt đầu đếm ngược {grace_sec}s ân hạn trước khi đóng ứng dụng..."
            )

        def _on_block(ev: dict[str, Any]) -> None:
            sha_tag = (
                f"sha256:{ev['sha256'][:12]}"
                if ev.get("sha256")
                else "fallback:name"
            )
            action_tag = "DRY-RUN" if args.dry_run_apps else "BLOCKED/KILLED"
            print(
                f"  >>> [{action_tag}] Đã đóng {ev['app_name']} (PID={ev['pid']}, "
                f"lý do={ev['reason']!r}, khớp={ev['match_by']} [{sha_tag}], "
                f"kết quả={ev.get('action')})"
            )

        def _on_quota_warning(threshold_sec: int, remaining_sec: int) -> None:
            print(
                f"  >>> [QUOTA_WARNING] Tổng ScreenTime chỉ còn {remaining_sec}s "
                f"(mốc cảnh báo {threshold_sec}s)!"
            )

        def _on_lock(reason: str) -> None:
            tag = "ENFORCED-LOCK" if real_lock_enabled else "SAFE-DRY-LOCK"
            print(
                f"  >>> [{tag}] Kích hoạt khóa màn hình (lý do: {reason})!"
            )

        def _on_relock(reason: str, remaining_lock_sec: float) -> None:
            tag = "RE-LOCK ENFORCED" if real_lock_enabled else "RE-LOCK DRY-RUN"
            print(
                f"  >>> [{tag}] Phát hiện mở khóa trái phép khi đang trong giờ khóa "
                f"(lý do: {reason}, còn {remaining_lock_sec:.1f}s) -> Đã chặn và khóa lại ngay!"
            )

        def _on_unlock(reason: str) -> None:
            print(
                f"  >>> [UNLOCKED - RESET QUOTA & CREATIVE/GAMES] Hết thời gian khóa ({reason})! "
                f"Đã mở khóa và đặt lại toàn bộ hạn mức ScreenTime, Paint ('creative') & Solitaire ('games') về 0s."
            )

        audio_ctrl = SystemAudioController(enabled=audio_control_enabled)

        coordinator = EnforcerCoordinator(
            storage=storage,
            policy_dict=live_policy,
            tick_interval=args.tick_sec,
            scan_interval_sec=args.scan_interval_sec,
            dry_run_lock=not real_lock_enabled,
            dry_run_apps=args.dry_run_apps,
            lock_duration_sec=lock_duration_sec,
            hash_cache=shared_cache,
            audio_controller=audio_ctrl,
            on_quota_warning=_on_quota_warning,
            on_lock=_on_lock,
            on_relock=_on_relock,
            on_unlock=_on_unlock,
            on_block=_on_block,
            on_group_warning=_on_group_warning,
            on_app_start=_on_app_start,
            on_app_stop=_on_app_stop,
        )

        if coordinator.screentime.lock_active:
            print(
                f"  >>> [CHỐNG REBOOT] Khôi phục trạng thái ĐANG KHÓA từ SQLite "
                f"(còn {coordinator.screentime.lock_remaining_sec:.1f}s, lý do: {coordinator.screentime.lock_reason}) -> "
                f"Bỏ qua ân hạn, bật Re-lock ngay lập tức!"
            )

        def _print_tick(snap: dict[str, Any]) -> None:
            if snap["unlocked_triggered"]:
                phase_tag = "[UNLOCKED - RESET QUOTA & CREATIVE/GAMES]"
            elif snap["lock_active"]:
                if lock_duration_sec is not None:
                    phase_tag = (
                        f"[LOCKED - RE-LOCK ACTIVE | còn {snap['lock_remaining_sec']:.1f}s | "
                        f"đã chặn mở khóa: {snap['relock_count']} lần]"
                    )
                else:
                    phase_tag = (
                        f"[LOCKED - RE-LOCK ACTIVE | chế độ chuẩn | "
                        f"đã chặn mở khóa: {snap['relock_count']} lần]"
                    )
            elif snap["in_grace_period"]:
                phase_tag = (
                    f"[LOCK_GRACE | còn {snap['grace_remaining_sec']:.1f}s ân hạn]"
                )
            elif not snap["is_counting"]:
                if snap["is_idle"]:
                    phase_tag = "[PAUSED-IDLE]"
                elif snap["is_locked"]:
                    phase_tag = "[PAUSED-LOCKED]"
                else:
                    phase_tag = f"[{snap['screentime_status']}]"
            else:
                phase_tag = "[ACTIVE]"

            running_apps_parts: list[str] = []
            for app in snap["active_monitored_apps"]:
                ident = (
                    f"sha256:{app['sha256'][:12]}"
                    if app.get("sha256")
                    else "fallback:name"
                )
                running_apps_parts.append(
                    f"{app['app_name']}(PID={app['pid']},{ident})"
                )
            running_str = (
                ", ".join(running_apps_parts) if running_apps_parts else "không"
            )

            grp_parts: list[str] = []
            for g_name in ("creative", "games"):
                g_info = snap["group_status"].get(g_name)
                if g_info is None:
                    continue
                disp_used = g_info.get("live_used_sec", g_info["used_sec"])
                lim_disp = (
                    "unlimited"
                    if g_info["limit_sec"] is None
                    else f"{g_info['limit_sec']}s"
                )
                g_str = f"{g_name}={disp_used}/{lim_disp}"
                if g_info["in_grace_period"]:
                    g_str += f" [GRACE:{g_info['grace_remaining_sec']:.0f}s]"
                elif g_info["exhausted"]:
                    g_str += " [HẾT GIỜ]"
                grp_parts.append(g_str)

            print(
                f"[{snap['wall_time']}] {phase_tag} "
                f"ScreenTime={snap['quota_used_sec']}/{snap['daily_quota_sec']}s "
                f"(idle={snap['idle_sec']:.0f}s) | "
                f"{' | '.join(grp_parts)} | "
                f"App đang chạy: {running_str}"
            )

        coordinator.run(
            max_ticks=args.max_ticks,
            on_tick=_print_tick,
        )

        final_state = storage.get_sync_state()
        batch = storage.get_unsynced_batch(limit=500)
        events = batch[1] if batch is not None else []
        print("-" * 104)
        print(
            f"Trạng thái sync_state cuối cùng trong SQLite:\n"
            f"  - quota_date         : {final_state['quota_date']}\n"
            f"  - quota_used_sec     : {final_state['quota_used_sec']}s\n"
            f"  - group_used_json    : {final_state['group_used_json']}\n"
            f"  - lock_active        : {final_state['lock_active']}\n"
            f"  - lock_remaining_sec : {final_state['lock_remaining_sec']:.1f}s\n"
            f"  - lock_reason        : {final_state['lock_reason']!r}\n"
            f"  - fail_open_active   : {final_state['fail_open_active']}\n"
            f"  - SHA-256 Cache      : computed={shared_cache.hash_computations}, hits={shared_cache.cache_hits}"
        )
        print(f"Tổng số sự kiện đã ghi vào bảng event_queue: {len(events)}")
        for idx, ev in enumerate(events, start=1):
            print(
                f"  {idx:02d}. [{ev['type']}] subject={ev['subject']!r} | duration_sec={ev['duration_sec']}s"
            )
        print("=" * 104)
        return 0
    finally:
        if storage is not None:
            storage.close()
        if temp_dir_ctx is not None:
            temp_dir_ctx.cleanup()


if __name__ == "__main__":
    sys.exit(_run_cli())
