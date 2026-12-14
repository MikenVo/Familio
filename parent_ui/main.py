import argparse
import os

from PySide6.QtWidgets import QApplication

from parent_ui.api.http_client import DEFAULT_SERVER_URL, HttpClient
from parent_ui.resources import configure
from parent_ui.windows.main import ParentWindow


def main(argv=None):
    parser = argparse.ArgumentParser(description="Parentio — Giao diện Phụ huynh Familio")
    parser.add_argument("--demo", action="store_true", help="Chạy chế độ mô phỏng cục bộ (không kết nối OGK-Server)")
    parser.add_argument("--demo-family", choices=("multiple", "single", "empty"), default="multiple")
    parser.add_argument(
        "--server",
        default=os.getenv("FAMILIO_SERVER_URL", DEFAULT_SERVER_URL),
        help="Địa chỉ HTTPS của OGK-Server (mặc định đọc từ FAMILIO_SERVER_URL hoặc https://127.0.0.1:8443)",
    )
    parser.add_argument(
        "--ca-cert",
        default=None,
        help="Đường dẫn tệp chứng chỉ Root CA (.crt) để xác thực TLS 1.2+",
    )
    parser.add_argument("--check-startup", action="store_true", help="Kiểm tra khởi tạo cửa sổ rồi thoát ngay")
    args = parser.parse_args(argv)

    app = QApplication(["Parentio"])
    configure(app)
    if args.demo:
        window = ParentWindow(args.demo_family)
    else:
        client = HttpClient(base_url=args.server, ca_cert=args.ca_cert)
        window = ParentWindow(client=client)

    window.show()
    if args.check_startup:
        app.processEvents()
        window.close()
        return 0
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
