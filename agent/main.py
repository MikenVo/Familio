"""
Tiến trình tổng Agent Daemon (`agent/main.py`) cho Familio Agent (Bước 6).

Điều phối trọn vòng đời cả 5 phân hệ trong một tiến trình duy nhất:
1. `LocalStorage` (SQLite WAL + DPAPI + HMAC)
2. 3 Enforcer thực tế (`ScreenTimeEnforcer`, `AppController`/`EnforcerCoordinator`, `LocalDnsProxy` + `WindowsDnsManager`)
3. Local IPC Named Pipe Server (`IpcPipeServer` tại `\\\\.\\pipe\\FamilioAgent`)
4. Network REST Sync (`AuthManager`, `CommandDispatcher`, `SyncClient`)
5. Network WebSocket lệnh khẩn (`WsClient` kết nối `wss://.../api/v1/ws/agent`)

Nguyên tắc vận hành:
- **Offline-First**: Khởi động SQLite, 3 Enforcer và Named Pipe IPC trước; chạy bền bỉ ngay cả khi
  `--offline`, chưa ghép đôi hoặc Server tạm mất kết nối.
- **Graceful Shutdown (`< 3s`)**: Bắt tín hiệu `SIGINT`/`SIGTERM`, bọc thân chạy chính trong `try...finally`,
  dừng theo thứ tự ngược và **BẮT BUỘC khôi phục DNS Windows (`restore_dns()`)** nếu trước đó đã sửa đổi.
- **Bảo mật tuyệt đối**: Không bao giờ in `access_token`, `refresh_token`, `policy_secret` ra log/stdout/stderr.
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Iterable
import inspect
import logging
import os
from pathlib import Path
import signal
import sys
import threading
import time
from typing import Any

import httpx

from agent.config import DB_PATH
from agent.enforcer.app_controller import AppController, EnforcerCoordinator
from agent.enforcer.dns_proxy import (
    DEFAULT_DNS_BACKUP_PATH,
    LocalDnsProxy,
    WindowsDnsManager,
)
from agent.enforcer.screentime import (
    IpcDelegatedAudioController,
    ScreenTimeEnforcer,
    create_hybrid_idle_provider,
    get_idle_duration_sec,
    is_workstation_locked,
)
from agent.enforcer.session_wts import (
    has_unlocked_interactive_user,
    is_running_in_session_zero,
)
from agent.ipc.pipe_server import DEFAULT_PIPE_NAME, IpcPipeServer
from agent.network.auth_manager import (
    DEFAULT_DPAPI_CREDENTIALS_PATH,
    DPAPI_SCOPE_CURRENT_USER,
    DPAPI_SCOPE_LOCAL_MACHINE,
    AuthError,
    AuthManager,
    CredentialStorageError,
    DeviceRevokedError,
    ReEnrollmentRequiredError,
    normalize_dpapi_scope,
)
from agent.network.command_dispatcher import CommandDispatcher
from agent.network.sync_client import SyncClient
from agent.network.tls_client import (
    DEFAULT_ROOT_CA_CERT_PATH,
    DEFAULT_ROOT_CA_PIN_PATH,
    CertificatePinningError,
)
from agent.network.ws_client import (
    DEFAULT_BACKOFF_BASE_SEC,
    DEFAULT_BACKOFF_MAX_SEC,
    WsClient,
    compute_backoff_delay,
)
from agent.storage.db import LocalStorage

logger = logging.getLogger(__name__)

DEFAULT_SYNC_INTERVAL_SEC: float = 60.0
DEFAULT_TICK_INTERVAL_SEC: float = 1.0
DEFAULT_DNS_PORT_REAL: int = 53
DEFAULT_DNS_PORT_SAFE: int = 0
DEFAULT_SHUTDOWN_TIMEOUT_SEC: float = 3.0
DEFAULT_TRAY_GRACE_SEC: float = 90.0
DEFAULT_PURGE_INTERVAL_SEC: float = 21600.0
DEFAULT_EVENT_RETENTION_DAYS: int = 90
STOP_REASON_ANTI_HIDDEN: str = "anti_hidden_missing_tray"


def _configure_utf8_streams() -> None:
    """Cấu hình UTF-8 an toàn cho stdout/stderr trên Windows (tránh lỗi cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _configure_console_logging(verbose: bool = False) -> None:
    """Thiết lập logging chuẩn hóa cho tiến trình Daemon, giảm nhiễu từ thư viện mạng."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="[%(asctime)s] [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("websockets").setLevel(logging.WARNING)


def _call_apply_local_dns(dns_manager: Any) -> Any:
    """
    Gọi `dns_manager.apply_local_dns(...)` tương thích cả `WindowsDnsManager` thật
    (truyền `register_hooks=False` vì Daemon tự quản lý signal & `try...finally`)
    lẫn các đối tượng Spy/Mock trong kiểm thử tự động.
    """
    fn = dns_manager.apply_local_dns
    try:
        sig = inspect.signature(fn)
        if "register_hooks" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            return fn(register_hooks=False)
    except (TypeError, ValueError):
        pass
    return fn()


class FamilioAgentDaemon:
    """
    Tiến trình tổng điều phối toàn bộ 5 phân hệ của Familio Agent:
    `LocalStorage` + 3 Enforcer (`ScreenTime`, `AppController`, `LocalDnsProxy`)
    + `IpcPipeServer` + `SyncClient` + `WsClient`.

    Hỗ trợ Dependency Injection đầy đủ cho kiểm thử tự động và factory mặc định 100% thực tế.
    """

    def __init__(
        self,
        *,
        server_url: str | None = None,
        offline: bool = False,
        safe_mode: bool = False,
        enroll_code: str | None = None,
        interval_sec: float = DEFAULT_SYNC_INTERVAL_SEC,
        tick_interval_sec: float = DEFAULT_TICK_INTERVAL_SEC,
        pipe_name: str = DEFAULT_PIPE_NAME,
        ipc_mode: str = "pipe",
        ipc_port: int = 47890,
        db_path: Path | str = DB_PATH,
        dpapi_path: Path | str = DEFAULT_DPAPI_CREDENTIALS_PATH,
        dpapi_scope: str = DPAPI_SCOPE_CURRENT_USER,
        cert_path: Path | str = DEFAULT_ROOT_CA_CERT_PATH,
        pin_path: Path | str | None = DEFAULT_ROOT_CA_PIN_PATH,
        dns_host: str = "127.0.0.1",
        dns_port: int | None = None,
        dns_backup_path: Path | str = DEFAULT_DNS_BACKUP_PATH,
        enable_dns_watchdog: bool = True,
        dns_watchdog_interval_sec: float = 25.0,
        ws_url: str | None = None,
        ws_backoff_base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
        ws_backoff_max_sec: float = DEFAULT_BACKOFF_MAX_SEC,
        # Chống chạy ẩn F5 (Tray Watchdog) & cầu nối dừng nội bộ cho Windows Service
        require_tray: bool = False,
        tray_grace_sec: float = DEFAULT_TRAY_GRACE_SEC,
        interactive_user_check_fn: Callable[[], bool] | None = None,
        on_internal_stop: Callable[[str], None] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        session_zero_fn: Callable[[], bool] | None = None,
        # Dependency Injection tùy chọn (mặc định None -> tạo thành phần thật 100%)
        storage: LocalStorage | None = None,
        screentime: ScreenTimeEnforcer | None = None,
        app_controller: AppController | None = None,
        coordinator: EnforcerCoordinator | None = None,
        dns_proxy: LocalDnsProxy | None = None,
        dns_manager: Any | None = None,
        ipc_server: IpcPipeServer | None = None,
        auth_manager: AuthManager | None = None,
        command_dispatcher: CommandDispatcher | None = None,
        sync_client: SyncClient | None = None,
        ws_client: WsClient | None = None,
        upstream_dns_resolver: Callable[[bytes, tuple[str, int], float], bytes] | None = None,
        process_iter_fn: Callable[[], Iterable[Any]] | None = None,
    ) -> None:
        self.server_url: str | None = server_url.strip() if server_url else None
        self.offline: bool = bool(offline)
        self.safe_mode: bool = bool(safe_mode)
        self.enroll_code: str | None = enroll_code.strip() if enroll_code else None
        self.interval_sec: float = max(0.5, float(interval_sec))
        self.tick_interval_sec: float = max(0.1, float(tick_interval_sec))
        self.pipe_name: str = str(pipe_name).strip() or DEFAULT_PIPE_NAME
        clean_ipc_mode = str(ipc_mode or "pipe").strip().lower()
        if clean_ipc_mode not in ("pipe", "tcp"):
            raise ValueError(f"ipc_mode phải là 'pipe' hoặc 'tcp', nhận được: {ipc_mode!r}.")
        self.ipc_mode: str = clean_ipc_mode
        self.ipc_port: int = int(ipc_port)
        self.db_path: Path = Path(db_path)
        self.dpapi_path: Path = Path(dpapi_path)
        self.dpapi_scope: str = normalize_dpapi_scope(dpapi_scope)
        self.cert_path: Path = Path(cert_path)
        self.pin_path: Path | None = Path(pin_path) if pin_path is not None else None
        self.dns_host: str = str(dns_host).strip() or "127.0.0.1"
        self.dns_port: int | None = int(dns_port) if dns_port is not None else None
        self.dns_backup_path: Path = Path(dns_backup_path)
        self.enable_dns_watchdog: bool = bool(enable_dns_watchdog)
        self.dns_watchdog_interval_sec: float = max(0.5, float(dns_watchdog_interval_sec))
        self.ws_url: str | None = ws_url.strip() if ws_url else None
        self.ws_backoff_base_sec: float = max(0.05, float(ws_backoff_base_sec))
        self.ws_backoff_max_sec: float = max(
            self.ws_backoff_base_sec, float(ws_backoff_max_sec)
        )

        # Cấu hình chống chạy ẩn F5 (Tray Watchdog)
        self.require_tray: bool = bool(require_tray)
        tray_grace_val = float(tray_grace_sec)
        if tray_grace_val < 1.0:
            raise ValueError(
                f"tray_grace_sec phải >= 1.0 giây, nhận được: {tray_grace_sec!r}."
            )
        self.tray_grace_sec: float = tray_grace_val
        self._monotonic_fn: Callable[[], float] = monotonic_fn or time.monotonic
        self._session_zero_fn: Callable[[], bool] = (
            session_zero_fn or is_running_in_session_zero
        )
        self._interactive_user_check_fn: Callable[[], bool] = (
            interactive_user_check_fn
            if interactive_user_check_fn is not None
            else self._default_has_interactive_user
        )
        self._on_internal_stop: Callable[[str], None] | None = on_internal_stop
        self.stop_reason: str | None = None
        self._tray_missing_since_mono: float | None = None
        self._internal_stop_triggered: bool = False
        self._async_flush_lock = threading.Lock()
        self._async_flush_inflight: bool = False
        self._async_flush_pending: bool = False
        self._async_hb_lock = threading.Lock()
        self._async_hb_inflight: bool = False
        self._async_hb_pending: bool = False
        self._last_purge_mono: float = 0.0

        # Lưu các dependency được tiêm sẵn (nếu có)
        self._injected_storage = storage
        self._injected_screentime = screentime
        self._injected_app_controller = app_controller
        self._injected_coordinator = coordinator
        self._injected_dns_proxy = dns_proxy
        self._injected_dns_manager = dns_manager
        self._injected_ipc_server = ipc_server
        self._injected_auth_manager = auth_manager
        self._injected_command_dispatcher = command_dispatcher
        self._injected_sync_client = sync_client
        self._injected_ws_client = ws_client
        self._upstream_dns_resolver = upstream_dns_resolver
        self._process_iter_fn = process_iter_fn

        # Các phân hệ runtime đang hoạt động
        self.storage: LocalStorage | None = storage
        self.screentime: ScreenTimeEnforcer | None = screentime
        self.app_controller: AppController | None = app_controller
        self.coordinator: EnforcerCoordinator | None = coordinator
        self.dns_proxy: LocalDnsProxy | None = dns_proxy
        self.dns_manager: Any | None = dns_manager
        self.ipc_server: IpcPipeServer | None = ipc_server
        self.auth_manager: AuthManager | None = auth_manager
        self.command_dispatcher: CommandDispatcher | None = command_dispatcher
        self.sync_client: SyncClient | None = sync_client
        self.ws_client: WsClient | None = ws_client

        self._owns_auth_manager: bool = False
        self.dns_bound_host: str | None = None
        self.dns_bound_port: int | None = None

        # Quản lý vòng đời & đồng bộ hóa luồng
        self._lifecycle_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._running: bool = False
        self._network_active: bool = False
        self._revoked_notified: bool = False
        self._dns_applied: bool = False
        self._dns_restored: bool = False
        self._enforcer_ticks: int = 0
        self._sync_cycles: int = 0
        self.stop_order: list[str] = []

        # Các luồng nền & event loop WebSocket
        self._enforcer_thread: threading.Thread | None = None
        self._sync_thread: threading.Thread | None = None
        self._ws_thread: threading.Thread | None = None
        self._ws_loop_lock = threading.Lock()
        self._ws_loop: asyncio.AbstractEventLoop | None = None
        self._ws_task: asyncio.Task[Any] | None = None

    # -------------------------------------------------------------------------
    # Thuộc tính trạng thái
    # -------------------------------------------------------------------------

    @property
    def is_running(self) -> bool:
        """Trả về True nếu Daemon đang chạy."""
        with self._lifecycle_lock:
            return self._running

    @property
    def is_network_active(self) -> bool:
        """Trả về True nếu luồng mạng (Heartbeat + WebSocket) đang hoạt động."""
        with self._lifecycle_lock:
            return self._network_active

    @property
    def enforcer_ticks(self) -> int:
        """Số nhịp giám sát Enforcer đã thực thi."""
        return self._enforcer_ticks

    @property
    def sync_cycles(self) -> int:
        """Số vòng đồng bộ Heartbeat/Policy/Events đã thực thi."""
        return self._sync_cycles

    def get_alive_threads(self) -> list[threading.Thread]:
        """Trả về danh sách các luồng nền do Daemon tạo ra mà hiện vẫn còn sống."""
        candidates: list[threading.Thread | None] = [
            self._ws_thread,
            self._sync_thread,
            self._enforcer_thread,
            getattr(self.ipc_server, "_accept_thread", None),
            getattr(self.ipc_server, "_tcp_accept_thread", None),
            getattr(self.dns_proxy, "_server_thread", None),
            getattr(self.dns_manager, "_watchdog_thread", None),
        ]
        return [t for t in candidates if t is not None and t.is_alive()]

    # -------------------------------------------------------------------------
    # Các hàm hỗ trợ đấu dây nội bộ (KHÔNG lộ bí mật)
    # -------------------------------------------------------------------------

    def _effective_dns_port(self) -> int:
        if self.dns_port is not None:
            return int(self.dns_port)
        return DEFAULT_DNS_PORT_SAFE if self.safe_mode else DEFAULT_DNS_PORT_REAL

    def _default_has_interactive_user(self) -> bool:
        """
        Kiểm tra máy hiện có phiên người dùng tương tác đang mở khóa hay không:
        - Session 0: dùng WTS API (`has_unlocked_interactive_user`).
        - Session >= 1: dùng `not is_workstation_locked()`.
        """
        try:
            if self._session_zero_fn():
                return bool(has_unlocked_interactive_user())
            return not bool(is_workstation_locked())
        except Exception:
            return False

    def _wire_session_zero_ipc_bridges(self) -> None:
        """
        Khi tiến trình chạy trong **Session 0** và đã có `IpcPipeServer` + `ScreenTimeEnforcer`:
        1. Nối cơ chế đo Idle lai 2 tầng (`Tray IPC -> WTS LastInputTime -> Unlocked Fallback`).
        2. Nối kênh ủy quyền âm thanh IPC (`audio_mute` / `audio_restore`) vào `ScreenTimeEnforcer`
           (khi không ở `safe_mode` / `dry_run`).
        """
        if self.screentime is None or self.ipc_server is None:
            return
        try:
            in_s0 = bool(self._session_zero_fn())
        except Exception:
            in_s0 = False
        if not in_s0:
            return

        if getattr(self.screentime, "idle_sec_fn", None) is get_idle_duration_sec:
            self.screentime.idle_sec_fn = create_hybrid_idle_provider(
                ipc_server=self.ipc_server,
                session_zero_fn=self._session_zero_fn,
            )

        if (
            not self.safe_mode
            and not getattr(self.screentime, "dry_run", False)
            and not isinstance(
                getattr(self.screentime, "audio_controller", None),
                IpcDelegatedAudioController,
            )
        ):
            prev_ctrl = getattr(self.screentime, "audio_controller", None)
            prev_muted = bool(getattr(prev_ctrl, "was_muted_before_lock", False))
            delegated = IpcDelegatedAudioController(
                ipc_server=self.ipc_server,
                enabled=True,
                session_zero_fn=self._session_zero_fn,
            )
            delegated.was_muted_before_lock = prev_muted
            self.screentime.audio_controller = delegated

        logger.info(
            "[INIT 3/5] [SESSION 0] Đã kích hoạt Hybrid Idle (Tray IPC -> WTS) và Ủy quyền Âm thanh IPC."
        )

    def _sync_device_identity_to_storage(self) -> None:
        """
        Đồng bộ thông tin định danh thiết bị từ `AuthManager` sang bảng `device_config`
        của `LocalStorage` nếu chưa có, giúp sự kiện DNS/App/ScreenTime ghi đúng `device_id`/`child_id`.
        Tuyệt đối không log bất kỳ token hay bí mật nào.
        """
        if self.storage is None or self.auth_manager is None:
            return
        try:
            dev_id = self.auth_manager.device_id
            child_id = self.auth_manager.child_id
            pol_secret = self.auth_manager.policy_secret
            ref_tok = getattr(self.auth_manager, "_refresh_token", None)
            if dev_id and child_id and int(child_id) > 0 and ref_tok and pol_secret:
                self.storage.save_device_config(
                    device_id=str(dev_id),
                    child_id=int(child_id),
                    refresh_token=str(ref_tok),
                    policy_secret=str(pol_secret),
                )
        except Exception as exc:
            logger.debug(
                "Bỏ qua đồng bộ device_config vào SQLite (không ảnh hưởng vận hành): %s",
                exc,
            )

    def _on_policy_updated(self, sync_result: dict[str, Any]) -> None:
        """
        Callback được gọi ngay sau khi `SyncClient` xác thực HMAC-SHA256 và nạp nóng Policy mới:
        đẩy sự kiện `policy_updated` sang Tray UI qua Named Pipe IPC.
        """
        if self.ipc_server is None or not self.ipc_server.is_running:
            return
        policy_version = int(sync_result.get("policy_version") or 0)
        policy_id = int(sync_result.get("policy_id") or 0)
        try:
            delivered = self.ipc_server.push_policy_updated(
                policy_version=policy_version,
                policy_id=policy_id,
            )
            logger.info(
                "[IPC] Đã đẩy sự kiện policy_updated (version=%d) tới %d phiên Tray UI.",
                policy_version,
                delivered,
            )
        except Exception as exc:
            logger.warning("Không thể đẩy sự kiện policy_updated qua IPC: %s", exc)

    def _trigger_async_event_flush(self, reason: str = "realtime") -> None:
        """Kích hoạt đẩy lô sự kiện bất đồng bộ ở luồng nền (không chặn vòng lặp Enforcer/IPC)."""
        if self.sync_client is None or self._stop_event.is_set():
            return
        with self._async_flush_lock:
            if self._async_flush_inflight:
                self._async_flush_pending = True
                return
            self._async_flush_inflight = True
            self._async_flush_pending = False

        def _worker() -> None:
            try:
                while not self._stop_event.is_set():
                    if self.sync_client is not None:
                        self.sync_client.flush_events(max_batches=10)
                    with self._async_flush_lock:
                        if self._async_flush_pending and not self._stop_event.is_set():
                            self._async_flush_pending = False
                            continue
                        self._async_flush_inflight = False
                        return
            except Exception as exc:
                logger.warning("Lỗi đẩy nhanh sự kiện (%s) lên Server: %s", reason, exc)
            finally:
                with self._async_flush_lock:
                    self._async_flush_inflight = False
                    self._async_flush_pending = False

        threading.Thread(
            target=_worker,
            name=f"FamilioFastFlush-{reason}",
            daemon=True,
        ).start()

    def _on_app_start_detected(self, event: dict[str, Any]) -> None:
        """Đẩy ngay sự kiện `app_start` lên Server để phụ huynh nhận thông báo mở app tức thì."""
        self._trigger_async_event_flush("app_start")

    def _run_telemetry_sync_once(self, reason: str = "refresh") -> None:
        """Gửi ngay 1 nhịp trạng thái + đẩy hàng đợi sự kiện hiện có lên Server."""
        if self.sync_client is None or self._stop_event.is_set():
            return
        try:
            self.sync_client.send_heartbeat()
        except Exception as exc:
            logger.warning("Lỗi gửi nhanh trạng thái (%s) lên Server: %s", reason, exc)
        try:
            self.sync_client.flush_events(max_batches=10)
        except Exception as exc:
            logger.warning("Lỗi đẩy nhanh sự kiện (%s) lên Server: %s", reason, exc)

    def _trigger_async_telemetry_sync(self, reason: str = "add_time") -> None:
        """Đẩy ngay trạng thái + sự kiện ở luồng nền (không chặn IPC/WS; chạy thêm lượt nếu đang gửi)."""
        if self.sync_client is None or self._stop_event.is_set():
            return
        with self._async_hb_lock:
            if self._async_hb_inflight:
                self._async_hb_pending = True
                return
            self._async_hb_inflight = True
            self._async_hb_pending = False

        def _worker() -> None:
            try:
                while not self._stop_event.is_set():
                    self._run_telemetry_sync_once(reason=reason)
                    with self._async_hb_lock:
                        if self._async_hb_pending and not self._stop_event.is_set():
                            self._async_hb_pending = False
                            continue
                        self._async_hb_inflight = False
                        return
            finally:
                with self._async_hb_lock:
                    self._async_hb_inflight = False
                    self._async_hb_pending = False

        threading.Thread(
            target=_worker,
            name=f"FamilioTelemetrySync-{reason}",
            daemon=True,
        ).start()

    def _purge_old_events_safe(self) -> int:
        """Dọn dẹp các sự kiện đã đồng bộ cũ hơn 90 ngày trong SQLite cục bộ."""
        if self.storage is None or not hasattr(self.storage, "purge_old_events"):
            return 0
        try:
            deleted = int(
                self.storage.purge_old_events(
                    retention_days=DEFAULT_EVENT_RETENTION_DAYS
                )
            )
            if deleted > 0:
                logger.info(
                    "[RETENTION] Đã dọn %d sự kiện cục bộ đã đồng bộ cũ hơn %d ngày.",
                    deleted,
                    DEFAULT_EVENT_RETENTION_DAYS,
                )
            return deleted
        except Exception as exc:
            logger.warning("[RETENTION] Không thể dọn sự kiện cục bộ cũ: %s", exc)
            return 0

    # -------------------------------------------------------------------------
    # Trình tự khởi động Offline-First (Startup Sequence)
    # -------------------------------------------------------------------------

    def start(self) -> FamilioAgentDaemon:
        """
        Khởi động trọn bộ 5 phân hệ theo đúng trình tự Offline-First:
        1. `LocalStorage` (SQLite WAL) và nạp Policy đang lưu cục bộ.
        2. 3 Enforcer (`ScreenTimeEnforcer`, `AppController`/`EnforcerCoordinator`, `LocalDnsProxy`)
           và `WindowsDnsManager` (chỉ áp dụng DNS hệ thống khi `safe_mode=False`).
        3. `IpcPipeServer` (`\\\\.\\pipe\\FamilioAgent` hoặc `--pipe-name`) đấu dây vào Storage & Enforcers.
        4. Vòng lặp giám sát định kỳ của Enforcer (`tick_interval`).
        5. Luồng mạng bền bỉ (`--enroll`, Heartbeat/Events định kỳ, `WsClient` lệnh khẩn).
        """
        with self._lifecycle_lock:
            if self._running:
                return self

            self._stop_event.clear()
            self._dns_applied = False
            self._dns_restored = False
            self._network_active = False
            self.stop_reason = None
            self._tray_missing_since_mono = None
            self._internal_stop_triggered = False
            self.stop_order.clear()

            try:
                # 1. Khởi tạo LocalStorage & đọc Policy cục bộ (Offline-First)
                if self._injected_storage is not None:
                    self.storage = self._injected_storage
                else:
                    self.storage = LocalStorage(db_path=self.db_path)

                self._purge_old_events_safe()
                self._last_purge_mono = float(self._monotonic_fn())

                cached_policy = self.storage.get_policy()
                if cached_policy is not None:
                    logger.info(
                        "[INIT 1/5] LocalStorage sẵn sàng (%s) — đã nạp Policy cục bộ "
                        "(policy_id=%s, version=%s).",
                        self.storage.db_path,
                        cached_policy.get("policy_id"),
                        cached_policy.get("policy_version"),
                    )
                else:
                    logger.info(
                        "[INIT 1/5] LocalStorage sẵn sàng (%s) — chưa có Policy cục bộ, dùng cấu hình mặc định.",
                        self.storage.db_path,
                    )

                # 2. Khởi tạo 3 Enforcer thật & áp dụng DNS Windows (khi safe_mode=False)
                if self._injected_coordinator is not None:
                    self.coordinator = self._injected_coordinator
                    self.screentime = (
                        self._injected_screentime
                        if self._injected_screentime is not None
                        else self.coordinator.screentime
                    )
                    self.app_controller = (
                        self._injected_app_controller
                        if self._injected_app_controller is not None
                        else self.coordinator.app_controller
                    )
                else:
                    if self._injected_screentime is not None:
                        self.screentime = self._injected_screentime
                    else:
                        self.screentime = ScreenTimeEnforcer(
                            storage=self.storage,
                            tick_interval=self.tick_interval_sec,
                            dry_run=self.safe_mode,
                        )

                    if self._injected_app_controller is not None:
                        self.app_controller = self._injected_app_controller
                    else:
                        self.app_controller = AppController(
                            storage=self.storage,
                            dry_run=self.safe_mode,
                            process_iter_fn=self._process_iter_fn,
                        )

                    self.coordinator = EnforcerCoordinator(
                        storage=self.storage,
                        screentime=self.screentime,
                        app_controller=self.app_controller,
                        tick_interval=self.tick_interval_sec,
                        dry_run_lock=self.safe_mode,
                        dry_run_apps=self.safe_mode,
                    )

                if self.app_controller is not None:
                    prev_app_start = getattr(self.app_controller, "on_app_start", None)
                    if prev_app_start is not self._on_app_start_detected:
                        def _chained_app_start(ev: dict[str, Any], _prev=prev_app_start) -> None:
                            if callable(_prev):
                                _prev(ev)
                            self._on_app_start_detected(ev)

                        self.app_controller.on_app_start = _chained_app_start

                effective_dns_port = self._effective_dns_port()
                if self._injected_dns_proxy is not None:
                    self.dns_proxy = self._injected_dns_proxy
                else:
                    self.dns_proxy = LocalDnsProxy(
                        storage=self.storage,
                        host=self.dns_host,
                        port=effective_dns_port,
                        upstream_resolver=self._upstream_dns_resolver,
                    )

                self.dns_bound_host, self.dns_bound_port = self.dns_proxy.start()
                ipv6_bound = bool(getattr(self.dns_proxy, "ipv6_bound", False))
                logger.info(
                    "[INIT 2/5] Đã khởi động 3 Enforcer (ScreenTime, AppController, "
                    "LocalDnsProxy UDP %s:%d | ipv6_bound=%s | safe_mode=%s).",
                    self.dns_bound_host,
                    self.dns_bound_port,
                    ipv6_bound,
                    self.safe_mode,
                )

                if not self.safe_mode:
                    if self._injected_dns_manager is not None:
                        self.dns_manager = self._injected_dns_manager
                    else:
                        if not ipv6_bound:
                            logger.warning(
                                "[INIT 2/5] LocalDnsProxy chưa bind được IPv6 [::1]:%d — "
                                "tự động tắt đặt DNS IPv6 ::1 trên Windows để tránh lỗ đen DNS.",
                                self.dns_bound_port,
                            )
                        self.dns_manager = WindowsDnsManager(
                            backup_path=self.dns_backup_path,
                            local_dns_ipv4=self.dns_host,
                            manage_ipv6=ipv6_bound,
                        )
                        if self.dns_backup_path.exists():
                            logger.warning(
                                "[INIT 2/5] Phát hiện tệp sao lưu DNS cũ (%s) còn sót từ phiên trước -> "
                                "đang tự động khôi phục DNS Windows trước khi áp dụng mới.",
                                self.dns_backup_path,
                            )
                            try:
                                self.dns_manager.restore_dns()
                            except Exception as exc:
                                logger.warning(
                                    "[INIT 2/5] Không thể khôi phục DNS từ tệp sao lưu cũ: %s",
                                    exc,
                                )
                    self._dns_applied = True
                    _call_apply_local_dns(self.dns_manager)
                    if self.enable_dns_watchdog and hasattr(
                        self.dns_manager, "start_watchdog"
                    ):
                        self.dns_manager.start_watchdog(
                            interval_sec=self.dns_watchdog_interval_sec
                        )
                    logger.info(
                        "[INIT 2/5] Đã áp dụng DNS cục bộ Windows -> %s (ipv6=%s, watchdog=%s, interval=%.0fs).",
                        self.dns_host,
                        ipv6_bound,
                        self.enable_dns_watchdog,
                        self.dns_watchdog_interval_sec,
                    )
                else:
                    logger.info(
                        "[INIT 2/5] [SAFE_MODE] Giữ nguyên DNS Windows và tắt LockWorkStation."
                    )

                # 3. Khởi tạo & bật IpcPipeServer nối vào LocalStorage và 3 Enforcer
                if self._injected_ipc_server is not None:
                    self.ipc_server = self._injected_ipc_server
                    if getattr(self.ipc_server, "on_enroll", None) is None:
                        self.ipc_server.on_enroll = self.enroll_online
                    if getattr(self.ipc_server, "on_verify_parent", None) is None:
                        self.ipc_server.on_verify_parent = self.verify_parent_password_online
                    if getattr(self.ipc_server, "on_get_audit_logs", None) is None:
                        self.ipc_server.on_get_audit_logs = self.fetch_audit_logs_online
                else:
                    tcp_addr = (
                        ("127.0.0.1", self.ipc_port)
                        if self.ipc_mode == "tcp"
                        else None
                    )
                    self.ipc_server = IpcPipeServer(
                        pipe_name=self.pipe_name,
                        storage=self.storage,
                        screentime=self.screentime,
                        app_controller=self.app_controller,
                        dns_proxy=self.dns_proxy,
                        sync_client=self.sync_client,
                        coordinator=self.coordinator,
                        on_enroll=self.enroll_online,
                        on_verify_parent=self.verify_parent_password_online,
                        on_get_audit_logs=self.fetch_audit_logs_online,
                        tcp_address=tcp_addr,
                    )

                self.ipc_server.start()
                if self.ipc_server.tcp_bound_port is not None:
                    logger.info(
                        "[INIT 3/5] Đã bật IpcPipeServer tại %s (+ TCP loopback 127.0.0.1:%d).",
                        self.ipc_server.pipe_name,
                        self.ipc_server.tcp_bound_port,
                    )
                else:
                    logger.info(
                        "[INIT 3/5] Đã bật IpcPipeServer tại %s.",
                        self.ipc_server.pipe_name,
                    )

                # Đấu dây cơ chế Hybrid Idle + Ủy quyền Âm thanh IPC khi chạy trong Session 0
                self._wire_session_zero_ipc_bridges()

                # 4. Bật vòng lặp giám sát định kỳ của Enforcer
                self._enforcer_thread = threading.Thread(
                    target=self._enforcer_loop,
                    name="FamilioDaemonEnforcer",
                    daemon=True,
                )
                self._enforcer_thread.start()
                logger.info(
                    "[INIT 4/5] Đã bật vòng lặp Enforcer (tick_interval=%.2fs).",
                    self.tick_interval_sec,
                )

                # 5. Khởi tạo luồng mạng bền bỉ (Resilient Network Stack)
                self._start_network_stack()

                self._running = True
                return self
            except Exception:
                # Bất kỳ lỗi nào trong quá trình khởi động đều phải dừng sạch & khôi phục DNS
                self.stop()
                raise

    def enroll_online(self, server_url: str, enroll_code: str) -> dict[str, Any]:
        """
        Ghép đôi thiết bị trực tiếp trong tiến trình Agent (được gọi qua lệnh IPC `enroll`
        từ Tray UI). Agent tự gọi `AuthManager.enroll(...)`, ghi tệp DPAPI đúng quyền của
        Agent (`dpapi_path` / `dpapi_scope`), đồng bộ `device_config`, và khởi động nóng
        tầng mạng REST + WebSocket mà KHÔNG để lộ token/policy_secret sang Tray UI.
        """
        target_url = str(server_url or "").strip().rstrip("/")
        code_clean = str(enroll_code or "").strip()
        if not target_url or not code_clean:
            raise ValueError("Thiếu server_url hoặc enroll_code khi ghép đôi thiết bị.")

        with self._lifecycle_lock:
            if self._injected_auth_manager is not None:
                candidate_auth = self._injected_auth_manager
                owns_candidate = False
            else:
                candidate_auth = AuthManager(
                    server_url=target_url,
                    dpapi_path=self.dpapi_path,
                    dpapi_scope=self.dpapi_scope,
                    cert_path=self.cert_path,
                    pin_path=self.pin_path,
                )
                owns_candidate = True

            try:
                enroll_res = candidate_auth.enroll(
                    server_url=target_url,
                    enroll_code=code_clean,
                )
            except Exception:
                if owns_candidate:
                    try:
                        candidate_auth.close()
                    except Exception:
                        pass
                raise

            # Dừng tầng mạng cũ (nếu đang chạy) rồi nạp nóng phiên vừa ghép đôi
            if self._network_active or self._sync_thread is not None or self._ws_thread is not None:
                self._stop_network_stack(time.monotonic() + 2.0)

            self.server_url = target_url
            self.offline = False
            self.enroll_code = None
            self._revoked_notified = False
            self.auth_manager = candidate_auth
            self._owns_auth_manager = owns_candidate
            self._sync_device_identity_to_storage()
            if self.storage is not None:
                enrolled_child_name = str(enroll_res.get("child_name") or "").strip()
                enrolled_disp_name = str(enroll_res.get("display_name") or "").strip()
                if enrolled_child_name or enrolled_disp_name:
                    self.storage.update_sync_state(
                        child_name=enrolled_child_name if enrolled_child_name else None,
                        device_display_name=enrolled_disp_name if enrolled_disp_name else None,
                    )

            logger.info(
                "[IPC ENROLL] Ghép đôi thiết bị thành công (device_id=%s, child_id=%s; token đã ẩn bảo mật).",
                enroll_res.get("device_id"),
                enroll_res.get("child_id"),
            )

            if not self._stop_event.is_set():
                self._start_network_stack(reuse_auth_manager=True)

            return {
                "enrolled": True,
                "device_id": str(enroll_res.get("device_id") or ""),
                "child_id": int(enroll_res.get("child_id") or 0),
                "child_name": str(enroll_res.get("child_name") or ""),
                "display_name": str(enroll_res.get("display_name") or ""),
                "server_url": target_url,
            }

    def fetch_audit_logs_online(self, limit: int = 50) -> list[dict[str, Any]]:
        """Lấy nhật ký thay đổi thật của trẻ từ Server qua GET /api/v1/device/audit-logs."""
        if self.auth_manager is None or not self.auth_manager.is_enrolled:
            return []
        resp = self.auth_manager.request("GET", f"/api/v1/device/audit-logs?limit={int(limit)}")
        if resp.status_code != 200:
            return []
        data = resp.json()
        return list(data.get("audit_logs", [])) if isinstance(data, dict) else []

    def verify_parent_password_online(
        self,
        password: str,
        purpose: str = "manage",
        confirm_uninstall: bool = False,
    ) -> dict[str, Any]:
        """Xác thực mật khẩu phụ huynh thật qua Server (POST /api/v1/device/verify-parent)."""
        if self.auth_manager is None or not self.auth_manager.is_enrolled:
            return {
                "ok": False,
                "error_code": "SERVER_UNREACHABLE",
                "message": "Thiết bị chưa ghép đôi với máy chủ để xác thực mật khẩu phụ huynh.",
            }
        import json as _json

        body_bytes = _json.dumps(
            {
                "password": password,
                "purpose": purpose,
                "confirm_uninstall": bool(confirm_uninstall),
            },
            ensure_ascii=False,
        ).encode("utf-8")
        try:
            resp = self.auth_manager.request(
                "POST",
                "/api/v1/device/verify-parent",
                content=body_bytes,
            )
        except Exception as exc:
            err_name = type(exc).__name__
            if err_name == "RateLimitedError":
                retry = int(getattr(exc, "retry_after_sec", 900) or 900)
                return {
                    "ok": False,
                    "error_code": "ACCOUNT_LOCKED",
                    "message": f"Quá 5 lần sai mật khẩu. Vui lòng thử lại sau {retry} giây.",
                    "retry_after": retry,
                }
            raise

        if resp.status_code == 200:
            data = resp.json()
            if purpose == "uninstall" and confirm_uninstall:
                logger.warning(
                    "[UNINSTALL] Phụ huynh đã xác thực gỡ cài đặt -> khôi phục DNS nếu cần."
                )
                if self.dns_manager is not None and self._dns_applied and not self._dns_restored:
                    try:
                        restored = self.dns_manager.restore_dns()
                        if restored:
                            self._dns_restored = True
                            self._dns_applied = False
                        else:
                            logger.error(
                                "[UNINSTALL] Khôi phục DNS Windows trả về False trong lúc gỡ cài đặt."
                            )
                    except Exception as dns_exc:
                        logger.error(
                            "[UNINSTALL] Lỗi khi khôi phục DNS Windows trong lúc gỡ cài đặt: %s",
                            dns_exc,
                        )
                if not self.safe_mode and self.is_running:
                    logger.warning(
                        "[UNINSTALL] Parent verified uninstall — initiating clean shutdown."
                    )
                    self.stop_reason = "parent_verified_uninstall"

                    def _delayed_uninstall_stop() -> None:
                        try:
                            self.stop()
                        except Exception as stop_exc:
                            logger.error(
                                "[UNINSTALL] Lỗi khi dừng sạch Daemon sau xác thực gỡ cài đặt: %s",
                                stop_exc,
                            )
                        if callable(self._on_internal_stop):
                            try:
                                self._on_internal_stop("parent_verified_uninstall")
                            except Exception as cb_exc:
                                logger.warning(
                                    "[UNINSTALL] Lỗi trong callback on_internal_stop: %s",
                                    cb_exc,
                                )

                    stop_timer = threading.Timer(0.5, _delayed_uninstall_stop)
                    stop_timer.daemon = True
                    stop_timer.start()
                elif self.safe_mode:
                    logger.info(
                        "[SAFE_MODE] [UNINSTALL] Đã xác thực gỡ cài đặt (giữ Daemon chạy trong safe_mode)."
                    )
            return {"ok": True, **data}

        try:
            err_data = resp.json()
        except Exception:
            err_data = {}
        out: dict[str, Any] = {
            "ok": False,
            "error_code": str(err_data.get("error_code") or "INVALID_CREDENTIALS"),
            "message": str(err_data.get("message") or "Mật khẩu phụ huynh chưa đúng."),
        }
        if "attempts_left" in err_data:
            out["attempts_left"] = int(err_data["attempts_left"])
        if resp.status_code == 429:
            out["error_code"] = "ACCOUNT_LOCKED"
            retry_hdr = resp.headers.get("retry-after")
            try:
                out["retry_after"] = int(float(retry_hdr)) if retry_hdr else 900
            except ValueError:
                out["retry_after"] = 900
        return out

    def _on_ws_server_event(self, payload: dict[str, Any]) -> None:
        """Chuyển tiếp các gói EVENT từ Server WebSocket (ví dụ kết quả từ chối xin thêm giờ) sang Tray UI."""
        if self.ipc_server is None or not self.ipc_server.is_running:
            return
        ev_type = str(payload.get("type") or "").strip()
        ev_data = payload.get("payload")
        if ev_type == "extra_time_result" and isinstance(ev_data, dict):
            try:
                self.ipc_server.push_extra_time_result(
                    request_id=str(ev_data.get("request_id") or ""),
                    approved=bool(ev_data.get("approved", False)),
                    granted_minutes=int(ev_data.get("granted_minutes") or 0),
                    message=ev_data.get("message"),
                )
            except Exception as exc:
                logger.warning("Không thể chuyển tiếp extra_time_result sang Tray UI: %s", exc)

    def _notify_device_revoked(self, detail: str = "") -> None:
        """Thông báo một lần tới Tray UI khi thiết bị bị thu hồi (4003 / 403 DEVICE_REVOKED)."""
        with self._lifecycle_lock:
            if self._revoked_notified:
                return
            self._revoked_notified = True
            self._network_active = False

        if self.ipc_server is not None and self.ipc_server.is_running:
            try:
                delivered = self.ipc_server.push_device_revoked(
                    reason="device_revoked",
                    message=(
                        "Thiết bị đã bị phụ huynh thu hồi khỏi tài khoản. "
                        "Vui lòng nhập mã ghép đôi mới để kích hoạt lại."
                    ),
                )
                logger.info(
                    "[IPC] Đã đẩy sự kiện device_revoked tới %d phiên Tray UI (%s).",
                    delivered,
                    detail or "revoked",
                )
            except Exception as exc:
                logger.warning("Không thể đẩy sự kiện device_revoked qua IPC: %s", exc)

    def _start_network_stack(self, *, reuse_auth_manager: bool = False) -> None:
        """
        Khởi động tầng mạng REST + WebSocket theo triết lý bền bỉ (Resilient):
        - Nếu `--offline`: ghi log rõ và giữ chế độ ngoại tuyến.
        - Nếu có `--enroll <CODE>`: thực hiện ghép đôi qua `AuthManager`.
        - Nếu chưa có credential DPAPI hợp lệ hoặc chưa có `--server`: chạy ngoại tuyến, KHÔNG crash.
        - Nếu đầy đủ cấu hình: đấu dây `CommandDispatcher` + `SyncClient` + `WsClient` vào 3 Enforcer & IPC,
          bật luồng Heartbeat/Events định kỳ và luồng WebSocket lệnh khẩn.
        """
        if self.offline:
            self._network_active = False
            logger.info(
                "[INIT 5/5] [OFFLINE] Đang chạy chế độ ngoại tuyến (--offline). "
                "3 Enforcer và Named Pipe IPC hoạt động hoàn toàn độc lập."
            )
            return

        # 5.1. Khởi tạo AuthManager (đọc DPAPI cục bộ nếu đã có)
        if reuse_auth_manager and self.auth_manager is not None:
            pass
        elif self._injected_auth_manager is not None:
            self.auth_manager = self._injected_auth_manager
            self._owns_auth_manager = False
        else:
            try:
                self.auth_manager = AuthManager(
                    server_url=self.server_url,
                    dpapi_path=self.dpapi_path,
                    dpapi_scope=self.dpapi_scope,
                    cert_path=self.cert_path,
                    pin_path=self.pin_path,
                )
                self._owns_auth_manager = True
            except CredentialStorageError as exc:
                logger.warning(
                    "[INIT 5/5] [OFFLINE] Không thể đọc tệp DPAPI (%s): %s -> "
                    "Tiếp tục vận hành ngoại tuyến với 3 Enforcer và IPC Pipe.",
                    self.dpapi_path,
                    exc,
                )
                self._network_active = False
                return

        # 5.2. Ghép đôi thiết bị nếu người dùng truyền --enroll <CODE>
        if self.enroll_code:
            target_url = self.server_url or getattr(self.auth_manager, "_server_url", None)
            if not target_url:
                raise ValueError("Phải cung cấp --server <URL> khi sử dụng --enroll <CODE>.")
            enroll_res = self.auth_manager.enroll(
                server_url=target_url,
                enroll_code=self.enroll_code,
            )
            logger.info(
                "[INIT 5/5] Ghép đôi thiết bị thành công (device_id=%s, child_id=%s; token đã ẩn bảo mật).",
                enroll_res.get("device_id"),
                enroll_res.get("child_id"),
            )
            self._sync_device_identity_to_storage()
            if self.storage is not None:
                enrolled_child_name = str(enroll_res.get("child_name") or "").strip()
                enrolled_disp_name = str(enroll_res.get("display_name") or "").strip()
                if enrolled_child_name or enrolled_disp_name:
                    self.storage.update_sync_state(
                        child_name=enrolled_child_name if enrolled_child_name else None,
                        device_display_name=enrolled_disp_name if enrolled_disp_name else None,
                    )

        # 5.3. Kiểm tra điều kiện bật luồng mạng (server_url + credential hợp lệ)
        effective_server_url = self.server_url or getattr(
            self.auth_manager, "_server_url", None
        )
        has_valid_creds = bool(
            self.auth_manager.is_enrolled
            or (
                self._injected_sync_client is not None
                and self._injected_ws_client is not None
            )
        )
        if not effective_server_url or not has_valid_creds:
            self._network_active = False
            logger.info(
                "[INIT 5/5] [OFFLINE] Chưa có --server hoặc chưa có credential DPAPI hợp lệ "
                "(enrolled=%s) -> Tiếp tục chạy ngoại tuyến bền bỉ, duy trì 3 Enforcer và IPC Pipe.",
                self.auth_manager.is_enrolled,
            )
            return

        # Đảm bảo LocalStorage cũng có device_id/child_id khớp với DPAPI
        self._sync_device_identity_to_storage()

        # 5.4. Đấu dây CommandDispatcher, SyncClient và WsClient vào 3 Enforcer + IPC
        if self._injected_command_dispatcher is not None:
            self.command_dispatcher = self._injected_command_dispatcher
            if (
                self.ipc_server is not None
                and getattr(self.command_dispatcher, "pipe_server", None) is None
                and hasattr(self.command_dispatcher, "set_pipe_server")
            ):
                self.command_dispatcher.set_pipe_server(self.ipc_server)
        else:
            self.command_dispatcher = CommandDispatcher(
                storage=self.storage,  # type: ignore[arg-type]
                dns_proxy=self.dns_proxy,
                app_controller=self.app_controller,
                screentime=self.screentime,
                auth_manager=self.auth_manager,
                safe_mode=self.safe_mode,
                pipe_server=self.ipc_server,
            )

        if self._injected_sync_client is not None:
            self.sync_client = self._injected_sync_client
            orig_cb = getattr(self.sync_client, "on_policy_updated", None)

            def _chained_policy_cb(res: dict[str, Any]) -> None:
                if callable(orig_cb):
                    orig_cb(res)
                self._on_policy_updated(res)

            self.sync_client.on_policy_updated = _chained_policy_cb
        else:
            self.sync_client = SyncClient(
                auth_manager=self.auth_manager,
                storage=self.storage,  # type: ignore[arg-type]
                command_dispatcher=self.command_dispatcher,
                dns_proxy=self.dns_proxy,
                app_controller=self.app_controller,
                screentime=self.screentime,
                safe_mode=self.safe_mode,
                on_policy_updated=self._on_policy_updated,
            )

        self.command_dispatcher.set_sync_policy_callback(
            self.sync_client.sync_policy_if_needed
        )
        self.command_dispatcher.on_refresh_apps = self.sync_client.report_observed_apps
        self.command_dispatcher.on_refresh_status = lambda: self._trigger_async_telemetry_sync("refresh_status")
        prev_on_add_time = getattr(self.command_dispatcher, "on_add_time", None)

        def _chained_on_add_time(ev: dict[str, Any]) -> None:
            if callable(prev_on_add_time):
                prev_on_add_time(ev)
            self._trigger_async_telemetry_sync("add_time")

        self.command_dispatcher.on_add_time = _chained_on_add_time

        # Đấu dây đồng hồ tin cậy chống chỉnh giờ (M6) từ SyncClient vào ScreenTimeEnforcer
        if (
            self.screentime is not None
            and self.sync_client is not None
            and self._injected_screentime is None
        ):
            self.screentime.wall_time_fn = self.sync_client.get_trusted_time

        # Nối SyncClient vào IpcPipeServer (cho force_sync và request_extra_time)
        if self.ipc_server is not None:
            self.ipc_server.sync_client = self.sync_client

        if self._injected_ws_client is not None:
            self.ws_client = self._injected_ws_client
        else:
            self.ws_client = WsClient(
                auth_manager=self.auth_manager,
                command_dispatcher=self.command_dispatcher,
                ws_url=self.ws_url,
                cert_path=self.cert_path,
                pin_path=self.pin_path,
                backoff_base_sec=self.ws_backoff_base_sec,
                backoff_max_sec=self.ws_backoff_max_sec,
                on_server_event=self._on_ws_server_event,
            )

        # 5.5. Bật song song luồng Heartbeat/Events định kỳ và luồng WebSocket lệnh khẩn
        self._sync_thread = threading.Thread(
            target=self._network_sync_loop,
            name="FamilioDaemonSync",
            daemon=True,
        )
        self._ws_thread = threading.Thread(
            target=self._ws_thread_entry,
            name="FamilioDaemonWs",
            daemon=True,
        )
        self._sync_thread.start()
        self._ws_thread.start()
        self._network_active = True

        logger.info(
            "[INIT 5/5] Đã bật tầng mạng bền bỉ (server=%s, interval=%.1fs, ws=%s).",
            effective_server_url,
            self.interval_sec,
            self.ws_client.resolve_ws_url(),
        )

    # -------------------------------------------------------------------------
    # Các vòng lặp nền (Enforcer Loop, REST Sync Loop, WebSocket Loop)
    # -------------------------------------------------------------------------

    def _check_anti_hidden_watchdog(self) -> bool:
        """
        Kiểm tra cơ chế Chống chạy ẩn F5 (Tray Watchdog):
        - Chỉ hoạt động khi `require_tray=True` và `ipc_server` đang có mặt.
        - Nếu có >= 1 Tray UI đang kết nối (`active_client_count > 0`) HOẶC máy đang ở màn hình
          khóa / chưa có người dùng đăng nhập (`interactive_user_check_fn() == False`):
          đặt lại bộ đếm vắng mặt về `None` (tuyệt đối không tự tắt ở màn hình Login Windows).
        - Khi có người dùng mở khóa nhưng vắng Tray liên tục vượt quá `tray_grace_sec`:
          trả về `True` để kích hoạt dừng sạch nội bộ (`anti_hidden_missing_tray`).
        """
        if not self.require_tray or self.ipc_server is None:
            return False

        try:
            has_user = bool(self._interactive_user_check_fn())
        except Exception:
            has_user = False

        tray_connected = self.ipc_server.active_client_count > 0
        if tray_connected or not has_user:
            if self._tray_missing_since_mono is not None:
                logger.info(
                    "[F5 ANTI-HIDDEN] Đặt lại bộ đếm vắng Tray UI (tray_connected=%s, interactive_user=%s).",
                    tray_connected,
                    has_user,
                )
            self._tray_missing_since_mono = None
            return False

        now_mono = float(self._monotonic_fn())
        if self._tray_missing_since_mono is None:
            self._tray_missing_since_mono = now_mono
            logger.warning(
                "[F5 ANTI-HIDDEN] Không phát hiện Tray UI kết nối khi có người dùng tương tác "
                "-> bắt đầu đếm ngược ân hạn %.1fs.",
                self.tray_grace_sec,
            )
            return False

        missing_elapsed = max(0.0, now_mono - self._tray_missing_since_mono)
        return missing_elapsed >= self.tray_grace_sec

    def _trigger_anti_hidden_stop(self) -> None:
        """Dừng sạch Daemon (khôi phục DNS, lưu SQLite WAL) và báo lên lớp Service khi thiếu Tray quá hạn."""
        if self._internal_stop_triggered:
            return
        self._internal_stop_triggered = True
        self.stop_reason = STOP_REASON_ANTI_HIDDEN
        elapsed_missing = (
            max(0.0, float(self._monotonic_fn()) - self._tray_missing_since_mono)
            if self._tray_missing_since_mono is not None
            else self.tray_grace_sec
        )
        msg = (
            f"[F5 ANTI-HIDDEN] Vắng mặt Tray UI liên tục {elapsed_missing:.1f}s "
            f"(vượt ngưỡng ân hạn {self.tray_grace_sec:.1f}s, reason={STOP_REASON_ANTI_HIDDEN}) "
            "-> tự dừng sạch Familio Agent và khôi phục DNS Windows."
        )
        logger.warning(msg)
        try:
            from agent.service.logging_setup import log_event_warning

            log_event_warning(msg)
        except Exception:
            pass

        self._stop_event.set()
        try:
            self.stop()
        except Exception as exc:
            logger.warning("[F5 ANTI-HIDDEN] Lỗi trong lúc tự dừng Daemon: %s", exc)

        if callable(self._on_internal_stop):
            try:
                self._on_internal_stop(STOP_REASON_ANTI_HIDDEN)
            except Exception as exc:
                logger.warning("Lỗi trong callback on_internal_stop: %s", exc)

    def _enforcer_loop(self) -> None:
        """
        Vòng lặp giám sát định kỳ của EnforcerCoordinator:
        - Đếm giờ ScreenTime, quét tiến trình/nhóm ứng dụng (AppController).
        - Phát hiện chuyển pha vào đếm ngược ân hạn -> đẩy `lock_countdown` sang Tray UI qua IPC.
        - Thực thi Watchdog Chống chạy ẩn F5 khi `require_tray=True`.
        - Các cảnh báo `quota_warning`, `group_warning`, `app_blocked` được nối tự động qua
          `IpcPipeServer.attach_enforcer_callbacks()`.
        """
        prev_in_grace = False
        while not self._stop_event.is_set():
            sleep_sec = self.tick_interval_sec
            try:
                now_purge_mono = float(self._monotonic_fn())
                if (now_purge_mono - self._last_purge_mono) >= DEFAULT_PURGE_INTERVAL_SEC:
                    self._last_purge_mono = now_purge_mono
                    self._purge_old_events_safe()

                if self._check_anti_hidden_watchdog():
                    self._trigger_anti_hidden_stop()
                    break

                if self.coordinator is not None:
                    snap = self.coordinator.tick()
                    self._enforcer_ticks += 1

                    in_grace = bool(snap.get("in_grace_period", False))
                    if (
                        in_grace
                        and not prev_in_grace
                        and self.ipc_server is not None
                        and self.ipc_server.is_running
                    ):
                        try:
                            grace_rem = int(
                                round(float(snap.get("grace_remaining_sec") or 0.0))
                            )
                            reason = str(
                                snap.get("lock_reason")
                                or getattr(self.screentime, "_grace_reason", None)
                                or "quota_exceeded"
                            )
                            self.ipc_server.push_lock_countdown(
                                grace_sec=grace_rem,
                                reason=reason,
                            )
                        except Exception as exc:
                            logger.warning("Không thể đẩy lock_countdown qua IPC: %s", exc)
                    prev_in_grace = in_grace

                    if snap.get("lock_active", False) and self.screentime is not None:
                        sleep_sec = float(
                            getattr(
                                self.screentime,
                                "relock_check_interval_sec",
                                self.tick_interval_sec,
                            )
                        )
            except Exception as exc:
                logger.warning("Lỗi trong nhịp giám sát Enforcer (tiếp tục chạy): %s", exc)

            if self._stop_event.wait(timeout=max(0.05, float(sleep_sec))):
                break

    def _network_sync_loop(self) -> None:
        """
        Vòng lặp đồng bộ REST định kỳ (`Heartbeat -> Policy HMAC -> Events Batch`).
        Tự chịu lỗi khi Server tạm tắt, không bao giờ làm sập tiến trình Daemon.
        """
        while not self._stop_event.is_set():
            if self.sync_client is None:
                break
            wait_timeout = self.interval_sec
            try:
                if self.ipc_server is not None:
                    self.sync_client.tray_ui_alive = (
                        self.ipc_server.active_client_count > 0
                    )
                result = self.sync_client.sync_once()
                self._sync_cycles += 1
                hb = result.get("heartbeat", {})
                if result.get("rate_limited") and result.get("retry_after_sec") is not None:
                    wait_timeout = max(0.1, float(result["retry_after_sec"]))
                    logger.warning(
                        "[NETWORK] Máy chủ giới hạn tần suất (HTTP 429) -> tạm hoãn %.1fs theo Retry-After.",
                        wait_timeout,
                    )
                elif hb.get("offline"):
                    logger.info(
                        "[NETWORK] Server tạm không phản hồi -> duy trì hoạt động ngoại tuyến "
                        "(fail_open=%s).",
                        hb.get("fail_open_active"),
                    )
            except (DeviceRevokedError, ReEnrollmentRequiredError) as exc:
                logger.error(
                    "[NETWORK] Phiên thiết bị không còn hiệu lực (%s) -> dừng đồng bộ mạng, "
                    "vẫn duy trì hoạt động cục bộ.",
                    exc,
                )
                self._notify_device_revoked(str(exc))
                break
            except CertificatePinningError as exc:
                logger.error(
                    "[NETWORK] Lỗi bảo mật TLS/Certificate Pinning (%s) -> tạm dừng đồng bộ mạng.",
                    exc,
                )
                with self._lifecycle_lock:
                    self._network_active = False
                break
            except Exception as exc:
                logger.warning(
                    "[NETWORK] Lỗi tạm thời trong vòng đồng bộ REST (sẽ thử lại sau %.1fs): %s",
                    self.interval_sec,
                    exc,
                )

            if self._stop_event.wait(timeout=wait_timeout):
                break

    def _ws_thread_entry(self) -> None:
        """Điểm vào của luồng chạy event loop asyncio riêng cho `WsClient`."""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._ws_loop_lock:
            self._ws_loop = loop
        try:
            loop.run_until_complete(self._ws_async_runner())
        except Exception as exc:
            logger.warning("Luồng WebSocket kết thúc với ngoại lệ: %s", exc)
        finally:
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(
                        asyncio.gather(*pending, return_exceptions=True)
                    )
            except Exception:
                pass
            with self._ws_loop_lock:
                self._ws_loop = None
                self._ws_task = None
            try:
                loop.close()
            except Exception:
                pass

    async def _ws_async_runner(self) -> None:
        """
        Quản lý chạy `WsClient.run_forever()` bền bỉ:
        bọc lỗi tạm thời khi Server tắt lúc lấy token ban đầu (`ensure_access_token`)
        để thử lại theo Exponential Backoff + Jitter mà không làm crash Daemon.
        """
        current_backoff = self.ws_backoff_base_sec

        while not self._stop_event.is_set() and self.ws_client is not None:
            task = asyncio.create_task(
                self.ws_client.run_forever(),
                name="FamilioDaemonWsRunForever",
            )
            with self._ws_loop_lock:
                self._ws_task = task

            try:
                await task
                # run_forever() kết thúc bình thường (ví dụ đã nhận stop)
                break
            except asyncio.CancelledError:
                break
            except (DeviceRevokedError, ReEnrollmentRequiredError) as exc:
                logger.error(
                    "[WS] Thiết bị bị thu hồi hoặc cần ghép đôi lại (%s) -> dừng luồng WebSocket.",
                    exc,
                )
                self._notify_device_revoked(str(exc))
                break
            except CertificatePinningError as exc:
                logger.error(
                    "[WS] Lỗi bảo mật TLS/Certificate Pinning (%s) -> dừng luồng WebSocket.",
                    exc,
                )
                with self._lifecycle_lock:
                    self._network_active = False
                break
            except (httpx.HTTPError, AuthError, OSError, Exception) as exc:
                if self._stop_event.is_set():
                    break
                delay = compute_backoff_delay(
                    current_backoff,
                    max_delay=self.ws_backoff_max_sec,
                )
                logger.warning(
                    "[WS] Không thể kết nối máy chủ (%s) -> thử lại sau %.2fs (chế độ bền bỉ).",
                    exc,
                    delay,
                )
                current_backoff = min(self.ws_backoff_max_sec, current_backoff * 2.0)
                try:
                    await asyncio.sleep(delay)
                except asyncio.CancelledError:
                    break
            finally:
                with self._ws_loop_lock:
                    self._ws_task = None

    # -------------------------------------------------------------------------
    # Trình tự dừng an toàn tuyệt đối (Graceful Shutdown < 3s & Idempotent)
    # -------------------------------------------------------------------------

    def _stop_network_stack(self, deadline: float) -> None:
        """Bước dừng 1: Dừng `WsClient` và vòng lặp `SyncClient` trong giới hạn thời gian."""
        if self.ws_client is not None:
            try:
                self.ws_client.request_stop()
            except Exception:
                pass

        with self._ws_loop_lock:
            ws_loop = self._ws_loop
            ws_task = self._ws_task

        if ws_loop is not None and not ws_loop.is_closed():
            def _cancel_ws() -> None:
                if self.ws_client is not None:
                    try:
                        asyncio.ensure_future(self.ws_client.stop(), loop=ws_loop)
                    except Exception:
                        pass
                if ws_task is not None and not ws_task.done():
                    ws_task.cancel()

            try:
                ws_loop.call_soon_threadsafe(_cancel_ws)
            except RuntimeError:
                pass

        ws_thread = self._ws_thread
        if ws_thread is not None and ws_thread is not threading.current_thread():
            ws_thread.join(timeout=min(0.8, max(0.1, deadline - time.monotonic())))

        sync_thread = self._sync_thread
        if sync_thread is not None and sync_thread is not threading.current_thread():
            sync_thread.join(timeout=min(0.6, max(0.1, deadline - time.monotonic())))
            if sync_thread.is_alive() and self._owns_auth_manager and self.auth_manager is not None:
                try:
                    self.auth_manager.close()
                except Exception:
                    pass
                sync_thread.join(timeout=min(0.4, max(0.05, deadline - time.monotonic())))

        if self._owns_auth_manager and self.auth_manager is not None:
            try:
                self.auth_manager.close()
            except Exception:
                pass

        self._ws_thread = None
        self._sync_thread = None
        self._network_active = False

    def stop(self, timeout: float = DEFAULT_SHUTDOWN_TIMEOUT_SEC) -> None:
        """
        Dừng toàn bộ tiến trình Daemon theo đúng thứ tự ngược, đảm bảo thoát sạch `< 3 giây`
        và cho phép gọi lặp lại nhiều lần (idempotent):
        1. Dừng `WsClient` và vòng lặp `SyncClient`.
        2. Dừng `IpcPipeServer` (`timeout=2.0s`).
        3. Dừng vòng lặp Enforcer và ghi nhận trạng thái hiện tại vào SQLite.
        4. Dừng `LocalDnsProxy` và **BẮT BUỘC khôi phục DNS Windows (`restore_dns()`)**
           nếu trước đó đã thay đổi.
        5. Đóng kết nối `LocalStorage` gọn gàng.
        """
        with self._lifecycle_lock:
            deadline = time.monotonic() + max(0.5, float(timeout))
            self._stop_event.set()

            already_clean = (
                not self._running
                and not self._dns_applied
                and self._enforcer_thread is None
                and self._sync_thread is None
                and self._ws_thread is None
                and (self.ipc_server is None or not self.ipc_server.is_running)
                and (
                    self.dns_proxy is None
                    or getattr(self.dns_proxy, "_udp_server", None) is None
                )
            )
            if already_clean:
                return

            try:
                # 1. Dừng WsClient và vòng lặp SyncClient
                try:
                    self._stop_network_stack(deadline)
                except Exception as exc:
                    logger.warning("Lỗi khi dừng tầng mạng: %s", exc)
                finally:
                    self.stop_order.append("network")

                # 2. Dừng IpcPipeServer (timeout <= 2.0s)
                if self.ipc_server is not None:
                    try:
                        ipc_timeout = min(2.0, max(0.2, deadline - time.monotonic()))
                        self.ipc_server.stop(timeout=ipc_timeout)
                    except Exception as exc:
                        logger.warning("Lỗi khi dừng IpcPipeServer: %s", exc)
                self.stop_order.append("ipc")

                # 3. Dừng vòng lặp Enforcer và ghi nhận trạng thái hiện tại vào SQLite
                enforcer_thread = self._enforcer_thread
                if (
                    enforcer_thread is not None
                    and enforcer_thread is not threading.current_thread()
                ):
                    enforcer_thread.join(
                        timeout=min(0.8, max(0.1, deadline - time.monotonic()))
                    )
                self._enforcer_thread = None

                if self.coordinator is not None:
                    try:
                        self.coordinator.stop()
                    except Exception as exc:
                        logger.warning("Lỗi khi dừng EnforcerCoordinator: %s", exc)
                else:
                    if self.screentime is not None:
                        try:
                            self.screentime.stop()
                        except Exception as exc:
                            logger.warning("Lỗi khi dừng ScreenTimeEnforcer: %s", exc)
                    if self.app_controller is not None:
                        try:
                            self.app_controller.stop()
                        except Exception as exc:
                            logger.warning("Lỗi khi dừng AppController: %s", exc)
                self.stop_order.append("enforcers")

                # 4. Dừng LocalDnsProxy và BẮT BUỘC khôi phục DNS Windows nếu đã thay đổi
                try:
                    if self.dns_proxy is not None:
                        try:
                            self.dns_proxy.stop()
                        except Exception as exc:
                            logger.warning("Lỗi khi dừng LocalDnsProxy: %s", exc)
                    self.stop_order.append("dns_proxy")
                finally:
                    if (
                        self.dns_manager is not None
                        and self._dns_applied
                        and not self._dns_restored
                    ):
                        self._dns_restored = True
                        try:
                            self.dns_manager.restore_dns()
                        except Exception as exc:
                            logger.error(
                                "Lỗi khi khôi phục DNS Windows (restore_dns): %s", exc
                            )
                        finally:
                            self._dns_applied = False
                            self.stop_order.append("dns_restore")

                # 5. Đóng kết nối LocalStorage gọn gàng
                if self.storage is not None and hasattr(self.storage, "close"):
                    try:
                        self.storage.close()
                    except Exception as exc:
                        logger.warning("Lỗi khi đóng LocalStorage: %s", exc)
                self.stop_order.append("storage")
            finally:
                self._running = False
                self._network_active = False

    # -------------------------------------------------------------------------
    # Vòng chạy chính (Signal Handling + try...finally) & Context Manager
    # -------------------------------------------------------------------------

    def _install_signal_handlers(self) -> dict[int, Any]:
        """Đăng ký bắt tín hiệu SIGINT / SIGTERM (/ SIGBREAK) trên main thread."""
        prev_handlers: dict[int, Any] = {}
        if threading.current_thread() is not threading.main_thread():
            return prev_handlers

        signals_to_hook: list[int] = [signal.SIGINT, signal.SIGTERM]
        sigbreak = getattr(signal, "SIGBREAK", None)
        if sigbreak is not None:
            signals_to_hook.append(sigbreak)

        def _handle_signal(signum: int, _frame: Any) -> None:
            logger.info(
                "Nhận tín hiệu hệ điều hành (%s) -> Yêu cầu dừng sạch FamilioAgentDaemon...",
                signum,
            )
            self._stop_event.set()

        for sig in signals_to_hook:
            try:
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError, RuntimeError):
                pass
        return prev_handlers

    @staticmethod
    def _restore_signal_handlers(prev_handlers: dict[int, Any]) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        for sig, handler in prev_handlers.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError, RuntimeError):
                pass

    def run_forever(
        self,
        *,
        on_ready: Callable[[FamilioAgentDaemon], None] | None = None,
    ) -> None:
        """
        Khởi động Daemon, đăng ký bắt `SIGINT`/`SIGTERM` và giữ tiến trình hoạt động
        cho tới khi nhận tín hiệu dừng hoặc `Ctrl+C`, luôn dọn dẹp sạch trong `try...finally`.
        """
        prev_handlers = self._install_signal_handlers()
        try:
            self.start()
            if callable(on_ready):
                on_ready(self)
            while not self._stop_event.is_set():
                self._stop_event.wait(timeout=0.2)
        except KeyboardInterrupt:
            logger.info("Nhận Ctrl+C (KeyboardInterrupt) -> Đang dừng gọn FamilioAgentDaemon...")
        finally:
            self.stop()
            self._restore_signal_handlers(prev_handlers)

    def __enter__(self) -> FamilioAgentDaemon:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


# =============================================================================
# Giao diện dòng lệnh CLI (`python -m agent.main` và `python -m agent`)
# =============================================================================


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m agent.main",
        description=(
            "Tiến trình tổng Familio Agent Daemon — kết nối trọn bộ 5 phân hệ "
            "(LocalStorage, 3 Enforcer, Named Pipe IPC, REST Sync và WebSocket lệnh khẩn)."
        ),
    )
    parser.add_argument(
        "--server",
        metavar="URL",
        type=str,
        default=None,
        help="Địa chỉ máy chủ OGK-Server (ví dụ: https://172.16.0.33:8443).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Chạy chế độ ngoại tuyến: không mở kết nối Server, duy trì 3 Enforcer và IPC Pipe.",
    )
    parser.add_argument(
        "--safe-mode",
        action="store_true",
        help=(
            "Chế độ an toàn: chạy LocalDnsProxy trên cổng ngẫu nhiên (hoặc --dns-port), "
            "KHÔNG sửa DNS Windows, KHÔNG gọi LockWorkStation và bật dry_run cho Enforcers."
        ),
    )
    parser.add_argument(
        "--enroll",
        metavar="CODE",
        type=str,
        default=None,
        help="Ghép đôi thiết bị bằng mã CODE 8 ký tự qua AuthManager trước khi vào vòng lặp chính.",
    )
    parser.add_argument(
        "--interval",
        metavar="SEC",
        type=float,
        default=DEFAULT_SYNC_INTERVAL_SEC,
        help=f"Chu kỳ gửi Heartbeat & đồng bộ sự kiện định kỳ (giây, mặc định: {DEFAULT_SYNC_INTERVAL_SEC:.0f}).",
    )
    parser.add_argument(
        "--tick-interval",
        metavar="SEC",
        type=float,
        default=DEFAULT_TICK_INTERVAL_SEC,
        help=f"Chu kỳ vòng lặp giám sát Enforcer (giây, mặc định: {DEFAULT_TICK_INTERVAL_SEC:.1f}).",
    )
    parser.add_argument(
        "--pipe-name",
        metavar="NAME",
        type=str,
        default=DEFAULT_PIPE_NAME,
        help=f"Tên Windows Named Pipe IPC (mặc định: {DEFAULT_PIPE_NAME}).",
    )
    default_ipc_mode = os.getenv("FAMILIO_IPC_MODE", "pipe").strip().lower()
    if default_ipc_mode not in ("pipe", "tcp"):
        default_ipc_mode = "pipe"
    try:
        default_ipc_port = int(os.getenv("FAMILIO_IPC_PORT", "47890"))
    except ValueError:
        default_ipc_port = 47890
    parser.add_argument(
        "--ipc-mode",
        choices=("pipe", "tcp"),
        default=default_ipc_mode,
        help=(
            "Chế độ kênh IPC với Tray UI: 'pipe' (Windows Named Pipe chính thức, mặc định) "
            "hoặc 'tcp' (bật thêm loopback 127.0.0.1 cho chạy thử không cần quyền Admin)."
        ),
    )
    parser.add_argument(
        "--ipc-port",
        metavar="PORT",
        type=int,
        default=default_ipc_port,
        help=f"Cổng TCP loopback (127.0.0.1) khi dùng --ipc-mode tcp (mặc định: {default_ipc_port}).",
    )
    parser.add_argument(
        "--db-path",
        metavar="PATH",
        type=str,
        default=str(DB_PATH),
        help=f"Đường dẫn tệp SQLite LocalStorage (mặc định: {DB_PATH}).",
    )
    parser.add_argument(
        "--dpapi-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_DPAPI_CREDENTIALS_PATH),
        help=f"Đường dẫn tệp lưu trữ DPAPI (mặc định: {DEFAULT_DPAPI_CREDENTIALS_PATH}).",
    )
    parser.add_argument(
        "--dpapi-scope",
        choices=(DPAPI_SCOPE_CURRENT_USER, DPAPI_SCOPE_LOCAL_MACHINE),
        default=DPAPI_SCOPE_CURRENT_USER,
        help=(
            "Phạm vi mã hóa Windows DPAPI: 'current_user' (mặc định) hoặc "
            "'local_machine' (dùng chung cho Windows Service LocalSystem)."
        ),
    )
    parser.add_argument(
        "--cert-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_ROOT_CA_CERT_PATH),
        help=f"Đường dẫn chứng chỉ Root CA (mặc định: {DEFAULT_ROOT_CA_CERT_PATH}).",
    )
    parser.add_argument(
        "--pin-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_ROOT_CA_PIN_PATH),
        help=f"Đường dẫn tệp mã băm SHA-256 của Root CA (mặc định: {DEFAULT_ROOT_CA_PIN_PATH}).",
    )
    parser.add_argument(
        "--dns-port",
        metavar="PORT",
        type=int,
        default=None,
        help=(
            "Cổng UDP cho LocalDnsProxy "
            "(mặc định: 0 — cổng ngẫu nhiên khi --safe-mode; 53 khi chạy thật)."
        ),
    )
    parser.add_argument(
        "--dns-backup-path",
        metavar="PATH",
        type=str,
        default=str(DEFAULT_DNS_BACKUP_PATH),
        help=f"Đường dẫn lưu bản sao lưu DNS Windows gốc (mặc định: {DEFAULT_DNS_BACKUP_PATH}).",
    )
    tray_mode_group = parser.add_mutually_exclusive_group()
    tray_mode_group.add_argument(
        "--require-tray",
        action="store_true",
        default=False,
        help=(
            "Bật cơ chế chống chạy ẩn F5: tự dừng sạch nếu có người dùng đăng nhập "
            "nhưng vắng Tray UI liên tục quá --tray-grace-sec."
        ),
    )
    tray_mode_group.add_argument(
        "--allow-headless",
        action="store_true",
        default=False,
        help="Cho phép chạy không cần Tray UI (mặc định của CLI console).",
    )
    parser.add_argument(
        "--tray-grace-sec",
        metavar="SEC",
        type=float,
        default=DEFAULT_TRAY_GRACE_SEC,
        help=(
            f"Thời gian ân hạn chờ Tray UI kết nối trước khi tự dừng sạch (>= 1.0 giây, "
            f"mặc định: {DEFAULT_TRAY_GRACE_SEC:.0f})."
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Bật nhật ký chi tiết mức DEBUG.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Điểm khởi chạy CLI chính (`python -m agent.main` và `python -m agent`)."""
    _configure_utf8_streams()

    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    _configure_console_logging(verbose=bool(args.verbose))

    effective_require_tray = bool(args.require_tray) and not bool(args.allow_headless)
    try:
        daemon = FamilioAgentDaemon(
            server_url=args.server,
            offline=bool(args.offline),
            safe_mode=bool(args.safe_mode),
            enroll_code=args.enroll,
            interval_sec=float(args.interval),
            tick_interval_sec=float(args.tick_interval),
            pipe_name=str(args.pipe_name),
            ipc_mode=str(args.ipc_mode),
            ipc_port=int(args.ipc_port),
            db_path=Path(args.db_path),
            dpapi_path=Path(args.dpapi_path),
            dpapi_scope=str(args.dpapi_scope),
            cert_path=Path(args.cert_path),
            pin_path=Path(args.pin_path),
            dns_port=args.dns_port,
            dns_backup_path=Path(args.dns_backup_path),
            require_tray=effective_require_tray,
            tray_grace_sec=float(args.tray_grace_sec),
        )
    except ValueError as exc:
        print(f"[LỖI THAM SỐ] {exc}", file=sys.stderr)
        return 2

    def _print_banner(d: FamilioAgentDaemon) -> None:
        print("=" * 78)
        print("FAMILIO AGENT DAEMON — TIẾN TRÌNH TỔNG (5 PHÂN HỆ)")
        print(f"- Chế độ     : {'SAFE_MODE' if d.safe_mode else 'REAL_MODE'} | "
              f"{'ONLINE' if d.is_network_active else 'OFFLINE'}")
        print(f"- SQLite DB  : {d.storage.db_path if d.storage else d.db_path}")
        print(f"- DNS Proxy  : UDP {d.dns_bound_host}:{d.dns_bound_port}")
        print(f"- Named Pipe : {d.ipc_server.pipe_name if d.ipc_server else d.pipe_name}")
        print(f"- Server URL : {d.server_url or '(không cấu hình / ngoại tuyến)'}")
        print(f"- Chu kỳ     : tick={d.tick_interval_sec:.1f}s | sync={d.interval_sec:.1f}s")
        print("- Nhấn Ctrl+C để dừng sạch và khôi phục nguyên trạng DNS Windows.")
        print("=" * 78)

    try:
        daemon.run_forever(on_ready=_print_banner)
        print("[HOÀN TẤT] Familio Agent Daemon đã dừng sạch.")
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
    except ValueError as exc:
        print(f"[LỖI THAM SỐ] {exc}", file=sys.stderr)
        return 2
    except PermissionError as exc:
        print(f"[THIẾU QUYỀN QUẢN TRỊ] {exc}", file=sys.stderr)
        return 8


if __name__ == "__main__":
    raise SystemExit(main())
