"""Resources are relative to the UI package, including in PyInstaller builds."""
from functools import lru_cache
from pathlib import Path

from PySide6.QtWidgets import QApplication

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "assets"

_CURRENT_THEME = "light"


def current_theme() -> str:
    return _CURRENT_THEME


def is_dark_theme() -> bool:
    return _CURRENT_THEME == "dark"


def set_current_theme(mode: str) -> str:
    global _CURRENT_THEME
    clean = str(mode or "light").strip().lower()
    _CURRENT_THEME = "dark" if clean == "dark" else "light"
    return _CURRENT_THEME


@lru_cache(maxsize=16)
def _read_qss(filename: str) -> str:
    return (ROOT / "styles" / filename).read_text(encoding="utf-8")


def stylesheet(name: str, theme: str | None = None) -> str:
    active = (theme or _CURRENT_THEME).strip().lower()
    if active == "dark":
        stem = name[:-4] if name.endswith(".qss") else name
        dark_path = ROOT / "styles" / f"{stem}_dark.qss"
        if dark_path.is_file():
            return _read_qss(dark_path.name)
    return _read_qss(name)


def apply_app_theme(mode: str, app: QApplication | None = None) -> str:
    active = set_current_theme(mode)
    target_app = app or QApplication.instance()
    if target_app is not None:
        target_app.setStyleSheet(stylesheet("theme.qss", active))
    return active
