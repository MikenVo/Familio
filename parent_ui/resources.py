from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QFontDatabase, QIcon

ROOT = Path(__file__).resolve().parent


def icon(name):
    return QIcon(str(ROOT / "assets" / "icons" / f"{name}.svg"))


def configure(app):
    app.setStyle("Fusion")
    app.styleHints().setColorScheme(Qt.ColorScheme.Light)
    app.setPalette(app.style().standardPalette())
    for font in (ROOT / "assets" / "fonts").glob("*.ttf"):
        QFontDatabase.addApplicationFont(str(font))
    app.setFont(QFont("Be Vietnam Pro"))
    app.setWindowIcon(icon("parentio"))
    sheet = (ROOT / "styles" / "theme.qss").read_text(encoding="utf-8")
    app.setStyleSheet(sheet.replace("@icons", (ROOT / "assets/icons").as_posix()))
