"""Local UI preferences (Dark/Light Mode) for Parentio Desktop UI stored in `.runtime/parent_ui/`."""

from __future__ import annotations

import json
import os
from pathlib import Path

VALID_THEMES: frozenset[str] = frozenset({"light", "dark"})


def get_parent_runtime_dir(runtime_dir: Path | None = None) -> Path:
    if runtime_dir is not None:
        base = Path(runtime_dir)
    else:
        env_dir = os.environ.get("FAMILIO_RUNTIME_DIR", "").strip()
        if env_dir:
            base = Path(env_dir) / "parent_ui"
        else:
            base = Path(__file__).resolve().parents[2] / ".runtime" / "parent_ui"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _prefs_path(runtime_dir: Path | None = None) -> Path:
    return get_parent_runtime_dir(runtime_dir) / "ui_prefs.json"


def get_parent_theme(runtime_dir: Path | None = None) -> str:
    path = _prefs_path(runtime_dir)
    if not path.is_file():
        return "light"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        t = str(raw.get("theme") or "light").strip().lower()
        return t if t in VALID_THEMES else "light"
    except Exception:
        return "light"


def set_parent_theme(mode: str, runtime_dir: Path | None = None) -> str:
    clean = str(mode or "light").strip().lower()
    if clean not in VALID_THEMES:
        clean = "light"
    path = _prefs_path(runtime_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"theme": clean}, ensure_ascii=False, indent=2), encoding="utf-8")
    return clean
