"""
Công cụ CLI chạy đồng bộ thực tế (`python -m agent.network.sync_runner`) với OGK-Server (Bước 4b).

Hỗ trợ 2 chế độ vận hành trực quan trên PowerShell:
1. `--server <URL> --once [--safe-mode]`:
   Chạy 1 vòng đồng bộ đầy đủ (Heartbeat -> tải & xác thực HMAC-SHA256 Policy -> nạp nóng 3 Enforcer
   -> đẩy lô sự kiện `/api/v1/events/batch`), in tóm tắt kết quả từng bước và thoát.
2. `--server <URL> --live [--interval 60] [--safe-mode]`:
   Chạy song song vòng lặp đồng bộ REST định kỳ (Heartbeat + Policy + Events) và luồng WebSocket
   (`wss://<server>/api/v1/ws/agent`) nhận lệnh khẩn thời gian thực (< 5s); hỗ trợ `Ctrl+C` dừng gọn gàng.

Tuyệt đối không in `access_token`, `refresh_token`, `policy_secret` ra stdout/stderr/log.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
from pathlib import Path
import sys
import time
from typing import Any

from agent.config import DB_PATH
from agent.enforcer.app_controller import AppController
from agent.enforcer.dns_proxy import LocalDnsProxy
from agent.enforcer.screentime import ScreenTimeEnforcer
from agent.network.auth_manager import (
    DEFAULT_DPAPI_CREDENTIALS_PATH,
    AuthError,
    AuthManager,
    CredentialStorageError,
    DeviceRevokedError,
    ReEnrollmentRequiredError,
)
from agent.network.command_dispatcher import CommandDispatcher
from agent.network.sync_client import SyncClient
from agent.network.tls_client import (
    DEFAULT_ROOT_CA_CERT_PATH,
    DEFAULT_ROOT_CA_PIN_PATH,
    CertificatePinningError,
)
from agent.network.ws_client import WsClient
from agent.storage.db import LocalStorage


def _configure_console_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="[%(asctime)s] [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    # Giảm bớt log ồn của httpx/httpcore và websockets
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("websockets").setLevel(logging.WARNING)


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m agent.network.sync_runner",
        description="CLI đồng bộ REST (Heartbeat/Policy/Events) và WebSocket lệnh khẩn cho Familio Agent.",
    )
    parser.add_argument(
        "--server",
        metavar="URL",
        type=str,
        default=None,
        help="Địa chỉ máy chủ OGK-Server (ví dụ: https://172.16.0.33:8443).",
    )
    mode_group = parser.add_mutually_exclusive_group(required=False)
    mode_group.add_argument(
        "--once",
        action="store_true",
        help="Chạy 1 vòng đồng bộ đầy đủ (Heartbeat -> HMAC Policy -> Events Batch) rồi thoát.",
    )
    mode_group.add_argument(
        "--live",
        action="store_true",
        help="Chạy song song vòng lặp Heartbeat định kỳ và luồng WebSocket nhận lệnh khẩn.",
    )
    parser.add_argument(
        "--interval",
        metavar="SEC",
        type=float,
        default=60.0,
        help="Chu kỳ gửi Heartbeat định kỳ trong chế độ --live (giây, mặc định: 60).",
    )
    parser.add_argument(
        "--safe-mode",
        action="store_true",
        help="Bật chế độ an toàn: không gọi Win32 LockWorkStation, không sửa DNS Windows.",
    )
    parser.add_argument(
        "--enroll",
        metavar="CODE",
        type=str,
        default=None,
        help="Tùy chọn ghép đôi thiết bị bằng mã 8 ký tự trước khi bắt đầu đồng bộ.",
    )
    parser.add_argument(
        "--dpapi-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_DPAPI_CREDENTIALS_PATH),
        help="Đường dẫn tệp lưu trữ DPAPI.",
    )
    parser.add_argument(
        "--db-path",
        metavar="PATH",
        type=str,
        default=str(DB_PATH),
        help="Đường dẫn tệp cơ sở dữ liệu SQLite cục bộ.",
    )
    parser.add_argument(
        "--cert-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_ROOT_CA_CERT_PATH),
        help="Đường dẫn chứng chỉ Root CA (root_ca.crt).",
    )
    parser.add_argument(
        "--pin-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_ROOT_CA_PIN_PATH),
        help="Đường dẫn tệp mã băm SHA-256 của Root CA (root_ca_sha256.txt).",
    )
    parser.add_argument(
        "--dns-port",
        metavar="PORT",
        type=int,
        default=0,
        help="Cổng UDP cho LocalDnsProxy (mặc định 0: tự chọn cổng ngẫu nhiên an toàn).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Hiển thị log chi tiết phục vụ gỡ lỗi.",
    )
    return parser


def _print_cycle_summary(
    cycle_num: int,
    result: dict[str, Any],
    *,
    safe_mode: bool,
) -> None:
    hb = result.get("heartbeat", {})
    pol = result.get("policy", {})
    ev = result.get("events", {})

    mode_tag = "[SAFE_MODE]" if safe_mode else "[REAL_MODE]"
    print("-" * 76)
    print(f"{mode_tag} TÓM TẮT VÒNG ĐỒNG BỘ #{cycle_num}")
    print(
        f"  1. Heartbeat : ok={hb.get('ok')} | offline={hb.get('offline')} | "
        f"server_time={hb.get('server_time', 'N/A')} | "
        f"clock_skew_sec={hb.get('clock_skew_detected_sec', 0)} | "
        f"fail_open={hb.get('fail_open_active')} | "
        f"pending_cmds={len(hb.get('pending_commands', []))}"
    )
    print(
        f"  2. Policy    : ok={pol.get('ok')} | synced={pol.get('synced')} | "
        f"hmac_valid={pol.get('hmac_valid', 'N/A')} | "
        f"policy_version={pol.get('policy_version', 'N/A')}"
    )
    print(
        f"  3. Events    : ok={ev.get('ok')} | batches_sent={ev.get('batches_sent', 0)} | "
        f"events_sent={ev.get('events_sent', 0)}"
    )
    print("-" * 76)


def _sync_device_identity_to_storage(
    storage: LocalStorage,
    auth_mgr: AuthManager,
) -> bool:
    """
    Đồng bộ thông tin định danh thiết bị (`device_id`, `child_id`, `refresh_token`,
    `policy_secret`) từ `AuthManager` sang bảng `device_config` của `LocalStorage`,
    khớp hành vi với `agent/main.py` để tránh lỗi 403 `DEVICE_MISMATCH / CHILD_ID_MISMATCH`.
    """
    dev_id = auth_mgr.device_id
    child_id = auth_mgr.child_id
    pol_secret = auth_mgr.policy_secret
    ref_tok = getattr(auth_mgr, "_refresh_token", None)
    if dev_id and child_id and int(child_id) > 0 and ref_tok and pol_secret:
        storage.save_device_config(
            device_id=str(dev_id),
            child_id=int(child_id),
            refresh_token=str(ref_tok),
            policy_secret=str(pol_secret),
        )
        return True
    return False


async def _run_live_loop(
    sync_client: SyncClient,
    ws_client: WsClient,
    *,
    interval_sec: float,
    safe_mode: bool,
) -> None:
    """
    Chạy song song vòng lặp Heartbeat định kỳ và luồng WebSocket nhận lệnh khẩn.
    Dừng gọn gàng khi người dùng nhấn `Ctrl+C` hoặc khi thiết bị bị thu hồi (`4003` / `403`).
    """
    stop_event = asyncio.Event()

    async def periodic_sync_task() -> None:
        cycle = 0
        while not stop_event.is_set():
            cycle += 1
            res = await asyncio.to_thread(sync_client.sync_once)
            _print_cycle_summary(cycle, res, safe_mode=safe_mode)
            wait_sec = max(1.0, float(interval_sec))
            if res.get("rate_limited") and res.get("retry_after_sec") is not None:
                wait_sec = max(0.1, float(res["retry_after_sec"]))
            try:
                await asyncio.wait_for(
                    stop_event.wait(),
                    timeout=wait_sec,
                )
            except asyncio.TimeoutError:
                continue

    async def ws_listener_task() -> None:
        try:
            await ws_client.run_forever()
        finally:
            stop_event.set()

    sync_task = asyncio.create_task(periodic_sync_task(), name="FamilioPeriodicSync")
    ws_task = asyncio.create_task(ws_listener_task(), name="FamilioWsListener")

    try:
        done, _pending = await asyncio.wait(
            {sync_task, ws_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in done:
            exc = task.exception()
            if exc is not None:
                raise exc
    finally:
        stop_event.set()
        await ws_client.stop()
        for task in (sync_task, ws_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(sync_task, ws_task, return_exceptions=True)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = _build_cli_parser()
    args = parser.parse_args(argv)

    if not (args.once or args.live):
        parser.print_help()
        return 1

    _configure_console_logging(verbose=args.verbose)
    safe_mode = bool(args.safe_mode)

    storage = LocalStorage(db_path=Path(args.db_path))
    screentime = ScreenTimeEnforcer(
        storage=storage,
        dry_run=safe_mode,
    )
    app_controller = AppController(
        storage=storage,
        dry_run=safe_mode,
    )
    dns_proxy = LocalDnsProxy(
        storage=storage,
        host="127.0.0.1",
        port=int(args.dns_port),
    )

    bound_host, bound_port = dns_proxy.start()
    print(
        f"[INIT] Đã khởi tạo LocalStorage ({storage.db_path}) và 3 Enforcer "
        f"(LocalDnsProxy UDP {bound_host}:{bound_port} | safe_mode={safe_mode})."
    )

    try:
        with AuthManager(
            server_url=args.server,
            dpapi_path=Path(args.dpapi_path),
            cert_path=Path(args.cert_path),
            pin_path=Path(args.pin_path),
        ) as auth_mgr:
            if args.enroll:
                if not args.server:
                    print(
                        "[LỖI] Vui lòng truyền --server <URL> khi dùng --enroll.",
                        file=sys.stderr,
                    )
                    return 2
                enroll_res = auth_mgr.enroll(
                    server_url=args.server,
                    enroll_code=args.enroll,
                )
                _sync_device_identity_to_storage(storage, auth_mgr)
                print(
                    f"[ENROLL OK] device_id={enroll_res['device_id']} | "
                    f"child_id={enroll_res['child_id']} (Token đã ẩn bảo mật)."
                )
            elif auth_mgr.is_enrolled:
                _sync_device_identity_to_storage(storage, auth_mgr)

            dispatcher = CommandDispatcher(
                storage=storage,
                dns_proxy=dns_proxy,
                app_controller=app_controller,
                screentime=screentime,
                auth_manager=auth_mgr,
                safe_mode=safe_mode,
            )
            sync_client = SyncClient(
                auth_manager=auth_mgr,
                storage=storage,
                command_dispatcher=dispatcher,
                dns_proxy=dns_proxy,
                app_controller=app_controller,
                screentime=screentime,
                safe_mode=safe_mode,
            )
            dispatcher.set_sync_policy_callback(sync_client.sync_policy_if_needed)

            if args.once:
                print("[SYNC --once] Bắt đầu chạy 1 vòng đồng bộ đầy đủ...")
                t0 = time.monotonic()
                result = sync_client.sync_once()
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                _print_cycle_summary(1, result, safe_mode=safe_mode)
                print(f"[HOÀN TẤT --once] Thời gian thực thi: {elapsed_ms:.1f} ms.")
                return 0

            # Chế độ --live
            ws_client = WsClient(
                auth_manager=auth_mgr,
                command_dispatcher=dispatcher,
                cert_path=Path(args.cert_path),
                pin_path=Path(args.pin_path),
                on_ack_sent=lambda ack: print(
                    f"[WS LỆNH KHẨN] Đã thực thi và gửi ACK: command_id={ack.get('command_id')} "
                    f"| status={ack.get('status')} | detail={ack.get('detail')}"
                ),
            )
            print(
                f"[SYNC --live] Đang chạy đồng bộ định kỳ (chu kỳ {args.interval}s) "
                f"kết hợp WebSocket ({ws_client.resolve_ws_url()}). Nhấn Ctrl+C để dừng..."
            )
            try:
                asyncio.run(
                    _run_live_loop(
                        sync_client,
                        ws_client,
                        interval_sec=args.interval,
                        safe_mode=safe_mode,
                    )
                )
            except KeyboardInterrupt:
                print("\n[DỪNG] Nhận tín hiệu Ctrl+C -> Đã đóng kết nối gọn gàng.")
            return 0

    except CertificatePinningError as exc:
        print(f"[LỖI BẢO MẬT TLS/PINNING] {exc}", file=sys.stderr)
        return 3
    except CredentialStorageError as exc:
        print(f"[LỖI LƯU TRỮ DPAPI] {exc}", file=sys.stderr)
        return 4
    except DeviceRevokedError as exc:
        print(f"[THIẾT BỊ BỊ THU HỒI - REVOKED] {exc}", file=sys.stderr)
        return 5
    except ReEnrollmentRequiredError as exc:
        print(f"[YÊU CẦU GHÉP ĐÔI LẠI] {exc}", file=sys.stderr)
        return 6
    except AuthError as exc:
        print(f"[LỖI XÁC THỰC] {exc}", file=sys.stderr)
        return 7
    except KeyboardInterrupt:
        print("\n[DỪNG] Người dùng hủy thực thi (Ctrl+C).")
        return 0
    finally:
        dns_proxy.stop()
        screentime.stop()
        app_controller.stop()
        storage.close()


if __name__ == "__main__":
    raise SystemExit(main())
