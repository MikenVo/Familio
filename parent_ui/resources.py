from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QFontDatabase, QIcon
from PySide6.QtWidgets import QApplication

from parent_ui.services.prefs import get_parent_theme, set_parent_theme

ROOT = Path(__file__).resolve().parent

_ACTIVE_THEME = "light"


def icon(name):
    return QIcon(str(ROOT / "assets" / "icons" / f"{name}.svg"))


def current_theme() -> str:
    return _ACTIVE_THEME


def apply_theme(mode: str, app: QApplication | None = None, *, persist: bool = True) -> str:
    global _ACTIVE_THEME
    clean = "dark" if str(mode or "light").strip().lower() == "dark" else "light"
    _ACTIVE_THEME = clean
    if persist:
        set_parent_theme(clean)
    target = app or QApplication.instance()
    if target is not None:
        target.styleHints().setColorScheme(
            Qt.ColorScheme.Dark if clean == "dark" else Qt.ColorScheme.Light
        )
        sheet_name = "theme_dark.qss" if clean == "dark" else "theme.qss"
        sheet = (ROOT / "styles" / sheet_name).read_text(encoding="utf-8")
        target.setStyleSheet(sheet.replace("@icons", (ROOT / "assets/icons").as_posix()))
    return clean


def configure(app):
    app.setStyle("Fusion")
    app.setPalette(app.style().standardPalette())
    for font in (ROOT / "assets" / "fonts").glob("*.ttf"):
        QFontDatabase.addApplicationFont(str(font))
    app.setFont(QFont("Be Vietnam Pro"))
    app.setWindowIcon(icon("parentio"))
    apply_theme(get_parent_theme(), app, persist=False)
