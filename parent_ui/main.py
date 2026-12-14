import argparse

from PySide6.QtWidgets import QApplication

from parent_ui.resources import configure
from parent_ui.windows.main import DemoWindow


def main():
    parser = argparse.ArgumentParser(description="Parentio Demo")
    parser.add_argument("--demo", action="store_true", required=True)
    parser.add_argument("--demo-family", choices=("multiple", "single", "empty"), default="multiple")
    args = parser.parse_args()
    app = QApplication(["Parentio"])
    configure(app)
    window = DemoWindow(args.demo_family)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
