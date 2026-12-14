"""Resources are relative to the UI package, including in PyInstaller builds."""
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "assets"


@lru_cache(maxsize=8)
def stylesheet(name):
    return (ROOT / "styles" / name).read_text(encoding="utf-8")
