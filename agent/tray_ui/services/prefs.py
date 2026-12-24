"""Local-only UI preferences (Dark/Light Mode & local avatar) for Child Tray UI.

All runtime artifacts are strictly stored inside `<repo>/.runtime/tray/` (or `FAMILIO_RUNTIME_DIR/tray`).
Local avatar is NEVER uploaded or synced to OGK-Server.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QImage

ALLOWED_AVATAR_EXTS: frozenset[str] = frozenset({".png", ".jpg", ".jpeg", ".webp"})
MAX_AVATAR_BYTES: int = 5 * 1024 * 1024  # 5 MB
AVATAR_TARGET_SIZE: int = 256
VALID_THEMES: frozenset[str] = frozenset({"light", "dark"})


def get_tray_runtime_dir(runtime_dir: Path | None = None) -> Path:
    if runtime_dir is not None:
        base = Path(runtime_dir)
    else:
        env_dir = os.environ.get("FAMILIO_RUNTIME_DIR", "").strip()
        if env_dir:
            base = Path(env_dir) / "tray"
        else:
            base = Path(__file__).resolve().parents[3] / ".runtime" / "tray"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _prefs_path(runtime_dir: Path | None = None) -> Path:
    return get_tray_runtime_dir(runtime_dir) / "ui_prefs.json"


def load_tray_prefs(runtime_dir: Path | None = None) -> dict[str, Any]:
    path = _prefs_path(runtime_dir)
    default = {"theme": "light", "avatar_file": ""}
    if not path.is_file():
        return dict(default)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return dict(default)
        theme = str(raw.get("theme") or "light").strip().lower()
        if theme not in VALID_THEMES:
            theme = "light"
        avatar_file = str(raw.get("avatar_file") or "").strip()
        return {"theme": theme, "avatar_file": avatar_file}
    except Exception:
        return dict(default)


def save_tray_prefs(prefs: dict[str, Any], runtime_dir: Path | None = None) -> dict[str, Any]:
    current = load_tray_prefs(runtime_dir)
    if "theme" in prefs:
        t = str(prefs["theme"] or "light").strip().lower()
        current["theme"] = t if t in VALID_THEMES else "light"
    if "avatar_file" in prefs:
        current["avatar_file"] = str(prefs["avatar_file"] or "").strip()
    path = _prefs_path(runtime_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(current, ensure_ascii=False, indent=2), encoding="utf-8")
    return current


def get_tray_theme(runtime_dir: Path | None = None) -> str:
    return str(load_tray_prefs(runtime_dir).get("theme") or "light")


def set_tray_theme(mode: str, runtime_dir: Path | None = None) -> str:
    clean = str(mode or "light").strip().lower()
    if clean not in VALID_THEMES:
        clean = "light"
    save_tray_prefs({"theme": clean}, runtime_dir)
    return clean


def get_local_avatar_path(runtime_dir: Path | None = None) -> Path | None:
    prefs = load_tray_prefs(runtime_dir)
    rel = str(prefs.get("avatar_file") or "").strip()
    if not rel:
        return None
    tray_dir = get_tray_runtime_dir(runtime_dir)
    candidate = (tray_dir / Path(rel).name).resolve()
    if candidate.is_file():
        return candidate
    return None


def save_local_avatar(src_path: str | Path, runtime_dir: Path | None = None) -> Path:
    """Validate local image file (ext & <= 5 MB), square-crop & scale to 256x256 PNG inside `.runtime/tray/`."""
    src = Path(src_path)
    if not src.is_file():
        raise ValueError("Không tìm thấy tệp ảnh đã chọn.")
    ext = src.suffix.lower()
    if ext not in ALLOWED_AVATAR_EXTS:
        raise ValueError("Chỉ hỗ trợ tệp ảnh định dạng PNG, JPG, JPEG hoặc WEBP.")
    size_bytes = src.stat().st_size
    if size_bytes <= 0:
        raise ValueError("Tệp ảnh rỗng hoặc không hợp lệ.")
    if size_bytes > MAX_AVATAR_BYTES:
        raise ValueError("Tệp ảnh vượt quá dung lượng tối đa 5 MB.")

    img = QImage(str(src))
    if img.isNull() or img.width() <= 0 or img.height() <= 0:
        raise ValueError("Không thể đọc dữ liệu ảnh. Vui lòng chọn ảnh hợp lệ khác.")

    side = min(img.width(), img.height())
    x = (img.width() - side) // 2
    y = (img.height() - side) // 2
    cropped = img.copy(x, y, side, side).scaled(
        AVATAR_TARGET_SIZE,
        AVATAR_TARGET_SIZE,
        Qt.AspectRatioMode.KeepAspectRatioByExpanding,
        Qt.TransformationMode.SmoothTransformation,
    )
    tray_dir = get_tray_runtime_dir(runtime_dir)
    dest = tray_dir / "child_avatar.png"
    if not cropped.save(str(dest), "PNG"):
        raise ValueError("Không thể lưu ảnh đại diện cục bộ.")
    save_tray_prefs({"avatar_file": dest.name}, runtime_dir)
    return dest


def reset_local_avatar(runtime_dir: Path | None = None) -> None:
    tray_dir = get_tray_runtime_dir(runtime_dir)
    dest = tray_dir / "child_avatar.png"
    if dest.is_file():
        try:
            dest.unlink()
        except OSError:
            pass
    save_tray_prefs({"avatar_file": ""}, runtime_dir)
