"""
Giao diện dòng lệnh quản trị Windows Service (`python -m agent.service`) cho Familio Agent (Bước 7).

Hỗ trợ các lệnh quản trị chuẩn sản phẩm:
- `python -m agent.service install [--startup auto|manual] [--server URL] [--offline] [--safe-mode] ...`
- `python -m agent.service start`
- `python -m agent.service stop`
- `python -m agent.service restart`
- `python -m agent.service status [--json]`
- `python -m agent.service uninstall [--purge-config]`
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

import pywintypes
import winerror

from agent.config import DATA_DIR, DB_PATH, LOG_DIR
from agent.ipc.pipe_server import DEFAULT_PIPE_NAME
from agent.main import (
    DEFAULT_SYNC_INTERVAL_SEC,
    DEFAULT_TICK_INTERVAL_SEC,
    DEFAULT_TRAY_GRACE_SEC,
)
from agent.network.auth_manager import (
    DEFAULT_DPAPI_CREDENTIALS_PATH,
    DPAPI_SCOPE_CURRENT_USER,
    DPAPI_SCOPE_LOCAL_MACHINE,
)
from agent.network.tls_client import (
    DEFAULT_ROOT_CA_CERT_PATH,
    DEFAULT_ROOT_CA_PIN_PATH,
)
from agent.service.config import (
    DEFAULT_SERVICE_CONFIG_PATH,
    DEFAULT_SERVICE_DPAPI_SCOPE,
    ServiceConfigError,
)
from agent.service.win_service import (
    SERVICE_DISPLAY_NAME,
    SERVICE_NAME,
    get_service_status,
    install_service,
    restart_service,
    start_service,
    stop_service,
    uninstall_service,
)


def _configure_utf8_streams() -> None:
    """Cấu hình UTF-8 an toàn cho stdout/stderr trên Windows (tránh lỗi cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m agent.service",
        description=(
            f"Công cụ quản trị Windows Service {SERVICE_DISPLAY_NAME} ({SERVICE_NAME}) — "
            "cài đặt LocalSystem, cấu hình SCM Recovery (5s -> 15s -> 60s), khóa NTFS ACL và kiểm tra trạng thái."
        ),
    )
    subparsers = parser.add_subparsers(
        dest="command",
        title="Lệnh quản trị",
        metavar="{install,start,stop,restart,status,uninstall}",
    )

    # ---- install ----
    p_install = subparsers.add_parser(
        "install",
        help="Cài đặt (hoặc cập nhật) Windows Service LocalSystem, khóa NTFS ACL và cấu hình SCM Recovery.",
    )
    p_install.add_argument(
        "--startup",
        choices=("auto", "manual"),
        default="auto",
        help="Chế độ khởi động dịch vụ cùng Windows (mặc định: auto).",
    )
    p_install.add_argument(
        "--server",
        metavar="URL",
        type=str,
        default=None,
        help="Địa chỉ máy chủ OGK-Server (ví dụ: https://172.16.0.33:8443).",
    )
    p_install.add_argument(
        "--offline",
        action="store_true",
        help="Chạy dịch vụ ở chế độ ngoại tuyến (không kết nối Server).",
    )
    p_install.add_argument(
        "--safe-mode",
        action="store_true",
        help="Chạy chế độ an toàn (không sửa DNS Windows, không gọi LockWorkStation).",
    )
    p_install.add_argument(
        "--interval",
        metavar="SEC",
        type=float,
        default=DEFAULT_SYNC_INTERVAL_SEC,
        help=f"Chu kỳ đồng bộ Heartbeat/Events (giây, mặc định: {DEFAULT_SYNC_INTERVAL_SEC:.0f}).",
    )
    p_install.add_argument(
        "--tick-interval",
        metavar="SEC",
        type=float,
        default=DEFAULT_TICK_INTERVAL_SEC,
        help=f"Chu kỳ vòng lặp giám sát Enforcer (giây, mặc định: {DEFAULT_TICK_INTERVAL_SEC:.1f}).",
    )
    p_install.add_argument(
        "--pipe-name",
        metavar="NAME",
        type=str,
        default=DEFAULT_PIPE_NAME,
        help=f"Tên Windows Named Pipe IPC (mặc định: {DEFAULT_PIPE_NAME}).",
    )
    p_install.add_argument(
        "--db-path",
        metavar="PATH",
        type=str,
        default=str(DB_PATH),
        help=f"Đường dẫn tệp SQLite LocalStorage (mặc định: {DB_PATH}).",
    )
    p_install.add_argument(
        "--dpapi-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_DPAPI_CREDENTIALS_PATH),
        help=f"Đường dẫn tệp DPAPI credentials (mặc định: {DEFAULT_DPAPI_CREDENTIALS_PATH}).",
    )
    p_install.add_argument(
        "--dpapi-scope",
        choices=(DPAPI_SCOPE_LOCAL_MACHINE, DPAPI_SCOPE_CURRENT_USER),
        default=DEFAULT_SERVICE_DPAPI_SCOPE,
        help=f"Phạm vi mã hóa DPAPI cho Service (mặc định: {DEFAULT_SERVICE_DPAPI_SCOPE}).",
    )
    p_install.add_argument(
        "--cert-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_ROOT_CA_CERT_PATH),
        help=f"Đường dẫn chứng chỉ Root CA (mặc định: {DEFAULT_ROOT_CA_CERT_PATH}).",
    )
    p_install.add_argument(
        "--pin-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_ROOT_CA_PIN_PATH),
        help=f"Đường dẫn tệp mã băm SHA-256 Root CA (mặc định: {DEFAULT_ROOT_CA_PIN_PATH}).",
    )
    p_install.add_argument(
        "--dns-port",
        metavar="PORT",
        type=int,
        default=None,
        help="Cổng UDP cho LocalDnsProxy (mặc định: 53 khi chạy thật, 0 khi --safe-mode).",
    )
    p_install.add_argument(
        "--log-dir",
        metavar="PATH",
        type=str,
        default=str(LOG_DIR),
        help=f"Thư mục lưu tệp log xoay vòng (mặc định: {LOG_DIR}).",
    )
    p_install.add_argument(
        "--config-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_SERVICE_CONFIG_PATH),
        help=f"Đường dẫn tệp service_config.json (mặc định: {DEFAULT_SERVICE_CONFIG_PATH}).",
    )
    p_install.add_argument(
        "--allow-headless",
        action="store_true",
        help=(
            "Tắt cơ chế chống chạy ẩn F5 (cho phép Service chạy không cần Tray UI). "
            "Mặc định Service BẬT chống chạy ẩn (require_tray=True)."
        ),
    )
    p_install.add_argument(
        "--tray-grace-sec",
        metavar="SEC",
        type=float,
        default=DEFAULT_TRAY_GRACE_SEC,
        help=(
            f"Thời gian ân hạn chờ Tray UI kết nối trước khi Service tự dừng sạch F5 "
            f"(>= 1.0 giây, mặc định: {DEFAULT_TRAY_GRACE_SEC:.0f})."
        ),
    )
    p_install.add_argument(
        "--verbose",
        action="store_true",
        help="Bật nhật ký nền chi tiết mức DEBUG.",
    )

    # ---- start ----
    subparsers.add_parser("start", help="Khởi động Windows Service FamilioAgent.")

    # ---- stop ----
    subparsers.add_parser("stop", help="Dừng an toàn Windows Service FamilioAgent.")

    # ---- restart ----
    subparsers.add_parser("restart", help="Khởi động lại Windows Service FamilioAgent.")

    # ---- status ----
    p_status = subparsers.add_parser(
        "status",
        help="Kiểm tra trạng thái dịch vụ, kiểu startup, SCM Recovery, NTFS ACL và service_config.json.",
    )
    p_status.add_argument(
        "--config-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_SERVICE_CONFIG_PATH),
        help=f"Đường dẫn tệp service_config.json cần kiểm tra (mặc định: {DEFAULT_SERVICE_CONFIG_PATH}).",
    )
    p_status.add_argument(
        "--data-dir",
        metavar="PATH",
        type=str,
        default=str(DATA_DIR),
        help=f"Đường dẫn thư mục dữ liệu cần kiểm tra NTFS ACL (mặc định: {DATA_DIR}).",
    )
    p_status.add_argument(
        "--json",
        action="store_true",
        help="Xuất toàn bộ trạng thái dưới dạng JSON chuẩn.",
    )

    # ---- uninstall ----
    p_uninstall = subparsers.add_parser(
        "uninstall",
        help="Dừng an toàn và gỡ bỏ Windows Service FamilioAgent khỏi SCM.",
    )
    p_uninstall.add_argument(
        "--purge-config",
        action="store_true",
        help="Xóa luôn tệp service_config.json sau khi gỡ dịch vụ.",
    )
    p_uninstall.add_argument(
        "--config-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_SERVICE_CONFIG_PATH),
        help=f"Đường dẫn tệp service_config.json (mặc định: {DEFAULT_SERVICE_CONFIG_PATH}).",
    )

    return parser


def _print_status_report(status: dict[str, Any]) -> None:
    scm = status["scm"]
    acl = status["acl"]
    cfg = status["config"]

    print("=" * 78)
    print(f"TRẠNG THÁI WINDOWS SERVICE — {status['display_name']} ({status['service_name']})")
    print("-" * 78)
    print(f"- Trạng thái SCM : {scm['state']} (installed={scm['installed']})")
    if scm.get("startup"):
        print(f"- Kiểu khởi động : {scm['startup']} | Tài khoản: {scm.get('account')}")
    if scm.get("error"):
        print(f"- Lưu ý SCM      : {scm['error']}")

    rec = scm.get("recovery")
    if rec:
        steps = " -> ".join(
            f"{a['action']}({a['delay_ms']}ms)" for a in rec.get("actions", [])
        )
        print(
            f"- SCM Recovery   : ResetPeriod={rec.get('reset_period_sec')}s | "
            f"NonCrashFlag={rec.get('failure_actions_on_non_crash')} | Actions={steps or 'N/A'}"
        )
    else:
        print("- SCM Recovery   : (chưa cấu hình hoặc không đọc được)")

    print("-" * 78)
    acl_ok = bool(acl.get("is_valid"))
    print(
        f"- NTFS ACL       : {'HỢP LỆ (Protected DACL: SYSTEM + Administrators)' if acl_ok else 'CHƯA ĐẠT CHUẨN'} "
        f"| path={acl.get('path')}"
    )
    if acl.get("forbidden_sids"):
        print(f"  ! Phát hiện SID không được phép: {', '.join(acl['forbidden_sids'])}")
    if acl.get("error"):
        print(f"  ! Lỗi đọc ACL: {acl['error']}")

    print("-" * 78)
    if not cfg.get("exists"):
        print(f"- Service Config : CHƯA TỒN TẠI ({cfg.get('path')})")
    elif not cfg.get("valid"):
        print(f"- Service Config : LỖI ({cfg.get('path')}) -> {cfg.get('error')}")
    else:
        vals = cfg.get("values") or {}
        print(f"- Service Config : HỢP LỆ ({cfg.get('path')})")
        print(f"  + project_root : {vals.get('project_root')}")
        print(f"  + server_url   : {vals.get('server_url') or '(ngoại tuyến / chưa cấu hình)'}")
        print(
            f"  + mode         : offline={vals.get('offline')} | safe_mode={vals.get('safe_mode')} | "
            f"dpapi_scope={vals.get('dpapi_scope')}"
        )
        allow_headless = bool(vals.get("allow_headless", False))
        require_tray = not allow_headless
        tray_grace = vals.get("tray_grace_sec", DEFAULT_TRAY_GRACE_SEC)
        print(
            f"  + anti_hidden  : {'BẬT' if require_tray else 'TẮT'} "
            f"(require_tray={require_tray}, allow_headless={allow_headless}, "
            f"tray_grace_sec={tray_grace}s)"
        )
        print(f"  + db_path      : {vals.get('db_path')}")
        print(f"  + log_dir      : {vals.get('log_dir')}")
        print(
            f"  + DPAPI creds  : exists={cfg.get('dpapi_credentials_exists')} "
            f"(scope={cfg.get('dpapi_detected_scope')}; token đã ẩn bảo mật)"
        )
    print("=" * 78)


def main(argv: list[str] | None = None) -> int:
    _configure_utf8_streams()

    parser = _build_cli_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 1

    try:
        if args.command == "install":
            res = install_service(
                startup=args.startup,
                server_url=args.server,
                offline=bool(args.offline),
                safe_mode=bool(args.safe_mode),
                interval=float(args.interval),
                tick_interval=float(args.tick_interval),
                pipe_name=str(args.pipe_name),
                db_path=Path(args.db_path),
                dpapi_path=Path(args.dpapi_path),
                dpapi_scope=str(args.dpapi_scope),
                cert_path=Path(args.cert_path),
                pin_path=Path(args.pin_path) if args.pin_path else None,
                dns_port=args.dns_port,
                log_dir=Path(args.log_dir),
                allow_headless=bool(args.allow_headless),
                tray_grace_sec=float(args.tray_grace_sec),
                verbose=bool(args.verbose),
                config_path=Path(args.config_path),
            )
            print(
                f"[SERVICE {res['action'].upper()}] {res['display_name']} ({res['service_name']}) | "
                f"account={res['account']} | startup={res['startup']} | "
                f"recovery=5s->15s->60s (ResetPeriod=86400s, NonCrashFlag=True) | "
                f"config={res['config_path']}"
            )
            return 0

        if args.command == "start":
            res = start_service()
            print(f"[SERVICE START] {res['service_name']} -> {res['state']}")
            return 0

        if args.command == "stop":
            res = stop_service()
            print(f"[SERVICE STOP] {res['service_name']} -> {res['state']}")
            return 0

        if args.command == "restart":
            res = restart_service()
            print(f"[SERVICE RESTART] {res['service_name']} -> {res['state']}")
            return 0

        if args.command == "status":
            res = get_service_status(
                config_path=Path(args.config_path),
                data_dir=Path(args.data_dir),
            )
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                _print_status_report(res)
            return 0

        if args.command == "uninstall":
            res = uninstall_service(
                purge_config=bool(args.purge_config),
                config_path=Path(args.config_path),
            )
            print(
                f"[SERVICE UNINSTALL] Đã gỡ bỏ {res['service_name']} khỏi SCM "
                f"(config_purged={res['config_purged']})."
            )
            return 0

        parser.print_help()
        return 1
    except PermissionError as exc:
        print(f"[THIẾU QUYỀN QUẢN TRỊ] {exc}", file=sys.stderr)
        return 5
    except ServiceConfigError as exc:
        print(f"[LỖI CẤU HÌNH DỊCH VỤ] {exc}", file=sys.stderr)
        return 2
    except pywintypes.error as exc:
        if exc.winerror == winerror.ERROR_ACCESS_DENIED:
            print(
                "[THIẾU QUYỀN QUẢN TRỊ] Windows SCM từ chối truy cập (Error 5). "
                "Vui lòng mở PowerShell bằng 'Run as Administrator'.",
                file=sys.stderr,
            )
            return 5
        if exc.winerror == winerror.ERROR_SERVICE_DOES_NOT_EXIST:
            print(
                f"[CHƯA CÀI ĐẶT] Dịch vụ '{SERVICE_NAME}' chưa được cài đặt trong SCM.",
                file=sys.stderr,
            )
            return 4
        print(f"[LỖI WINDOWS SCM] ({exc.winerror}) {exc.strerror}", file=sys.stderr)
        return 6
    except ValueError as exc:
        print(f"[LỖI THAM SỐ] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[LỖI DỊCH VỤ] {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
