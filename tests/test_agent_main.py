"""
Bộ kiểm thử liên hoàn End-to-End cho Bước 6 — Tiến trình tổng Familio Agent Daemon
(`agent/main.py` & `agent/__main__.py`).

Tất cả các bài test dùng `tmp_path` và tên Named Pipe ngẫu nhiên
`\\\\.\\pipe\\FamilioAgent_MainTest_<uuid>`, chạy 100% an toàn (`safe_mode=True`;
riêng bài test khôi phục DNS dùng đối tượng Spy cho `WindowsDnsManager` để tuyệt đối
không đụng vào cấu hình DNS thật hay màn hình khóa của máy).

Bao phủ đủ 4 kịch bản bắt buộc:
1. Liên thông toàn hệ thống (Mock HTTPS+WSS Server <-> FamilioAgentDaemon <-> 3 Enforcer <-> Named Pipe).
2. Chạy bền bỉ ở chế độ ngoại tuyến (`--offline`) với Policy đã lưu trong SQLite.
3. Dừng sạch `< 3 giây`, không còn luồng sống sót, idempotent `stop()` và bắt buộc gọi
   `restore_dns()` trong `finally` khi gặp lỗi đột ngột / `Ctrl+C`.
4. CLI chuẩn chỉnh: `python -W error::RuntimeWarning -m agent.main --help` và
   `python -W error::RuntimeWarning -m agent --help` thoát `returncode == 0` không lỗi `cp1252`.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any
import uuid

from dnslib import RCODE
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent as agent_pkg
from agent.enforcer.screentime import ScreenTimeEnforcer
from agent.ipc.mock_tray_cli import NamedPipeTrayClient
from agent.main import FamilioAgentDaemon
from agent.storage.crypto import compute_policy_hmac
from agent.storage.db import LocalStorage
from tests.test_sync_and_ws import (
    MockOgkServerController,
    _build_sample_policy,
    _fake_upstream_dns_resolver,
    _generate_test_pki,
    _query_dns_over_udp,
)


def _make_main_test_pipe_name() -> str:
    return rf"\\.\pipe\FamilioAgent_MainTest_{uuid.uuid4().hex[:12]}"


def _wait_for_ws_ack(
    server: MockOgkServerController,
    command_id: int,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Chờ Mock WSS Server nhận đúng gói ACK cho `command_id`."""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        with server.lock:
            for ack in server.ws_acks_received:
                if int(ack.get("command_id", -1)) == int(command_id):
                    return dict(ack)
        time.sleep(0.05)
    raise AssertionError(
        f"Hết thời gian chờ WS ACK cho command_id={command_id}. "
        f"Đã nhận: {server.ws_acks_received}"
    )


class _SpyWindowsDnsManager:
    """Đối tượng theo dõi (Spy) thay cho `WindowsDnsManager` để kiểm chứng thứ tự khôi phục DNS."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.apply_calls: int = 0
        self.watchdog_start_calls: int = 0
        self.restore_calls: int = 0
        self.fail_on_apply: bool = False

    def apply_local_dns(self, register_hooks: bool = True) -> dict[str, Any]:
        self.apply_calls += 1
        self.calls.append("apply_local_dns")
        if self.fail_on_apply:
            raise RuntimeError("Giả lập lỗi khi áp dụng DNS cục bộ")
        return {"adapters": [{"alias": "SpyEthernet", "ipv4_mode": "dhcp"}]}

    def start_watchdog(self, interval_sec: float = 5.0) -> None:
        self.watchdog_start_calls += 1
        self.calls.append("start_watchdog")

    def restore_dns(self, force: bool = False) -> bool:
        self.restore_calls += 1
        self.calls.append("restore_dns")
        return True


# =============================================================================
# 1. LIÊN THÔNG TOÀN HỆ THỐNG (SERVER <-> DAEMON <-> ENFORCERS <-> NAMED PIPE)
# =============================================================================


def test_01_full_e2e_server_daemon_enforcers_and_named_pipe(tmp_path: Path) -> None:
    """
    Khởi chạy Mock HTTPS + WSS Server trên `127.0.0.1` và bật `FamilioAgentDaemon` nối vào Server:
    - Kết nối `NamedPipeTrayClient` -> xác nhận `ping` và `get_status` thành công, không rò rỉ token.
    - Mock WSS Server bắn `SYNC_POLICY` chặn thêm `main-e2e-blocked.test` -> xác nhận
      `LocalDnsProxy` lập tức trả `NXDOMAIN` qua UDP thật và Tray Client nhận trạng thái/policy mới.
    - Mock WSS Server bắn `ADD_TIME` (+20 phút) -> xác nhận `ScreenTimeEnforcer` cập nhật
      và Tray Client thấy thời gian còn lại tăng tương ứng.
    """
    pki = _generate_test_pki(tmp_path / "pki")
    server = MockOgkServerController(
        server_cert_path=Path(pki["server_cert_path"]),
        server_key_path=Path(pki["server_key_path"]),
    )

    # Chính sách khởi đầu v1: chưa chặn `main-e2e-blocked.test`, hạn mức 90 phút
    policy_v1 = _build_sample_policy(
        policy_version=1,
        daily_quota_weekday=90,
        daily_quota_weekend=90,
        blocked_domains=["initial-blocked.test"],
    )
    server.set_policy(policy_v1)
    server.start()

    pipe_name = _make_main_test_pipe_name()
    daemon = FamilioAgentDaemon(
        server_url=server.base_url,
        ws_url=server.ws_url,
        offline=False,
        safe_mode=True,
        enroll_code=server.expected_enroll_code,
        interval_sec=60.0,
        tick_interval_sec=0.5,
        pipe_name=pipe_name,
        db_path=tmp_path / "daemon_e2e.db",
        dpapi_path=tmp_path / "daemon_e2e.dpapi",
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
        dns_port=0,
        upstream_dns_resolver=_fake_upstream_dns_resolver,
        process_iter_fn=lambda: [],
        ws_backoff_base_sec=0.1,
        ws_backoff_max_sec=0.5,
    )

    received_ipc_events: list[dict[str, Any]] = []

    try:
        daemon.start()
        assert daemon.is_running is True
        assert daemon.is_network_active is True
        assert daemon.dns_bound_host == "127.0.0.1"
        assert daemon.dns_bound_port is not None and daemon.dns_bound_port > 0

        # Chờ luồng WebSocket kết nối thành công tới Mock WSS Server và đồng bộ vòng đầu
        assert server.ws_client_connected_event.wait(timeout=5.0), (
            "Daemon WebSocket không kết nối được tới Mock WSS Server."
        )
        deadline_sync = time.monotonic() + 5.0
        while daemon.sync_cycles < 1 and time.monotonic() < deadline_sync:
            time.sleep(0.05)
        assert daemon.sync_cycles >= 1

        with NamedPipeTrayClient(pipe_name=pipe_name) as tray:
            # 1) ping & get_status ban đầu qua Named Pipe
            ping_resp, _ = tray.send_request(
                "ping", {}, req_id="e2e-ping", on_event=received_ipc_events.append
            )
            assert ping_resp["ok"] is True
            assert ping_resp["payload"] == {"status": "alive"}

            st_v1, _ = tray.send_request(
                "get_status",
                {},
                req_id="e2e-status-v1",
                on_event=received_ipc_events.append,
            )
            assert st_v1["ok"] is True
            assert st_v1["payload"]["daily_quota_sec"] == 90 * 60

            # Kiểm tra tuyệt đối không rò rỉ token/secret qua Named Pipe
            raw_status_dump = str(st_v1)
            assert server.current_access_token not in raw_status_dump
            assert server.current_refresh_token not in raw_status_dump
            assert server.policy_secret not in raw_status_dump

            # Trước khi cập nhật policy v2: `main-e2e-blocked.test` vẫn phân giải bình thường
            dns_before = _query_dns_over_udp(
                daemon.dns_bound_host,
                daemon.dns_bound_port,
                "main-e2e-blocked.test",
            )
            assert dns_before.header.rcode == RCODE.NOERROR

            # 2) Mock WSS Server cập nhật Policy v2 (chặn `main-e2e-blocked.test`, hạn mức 100 phút)
            #    và bắn lệnh khẩn `SYNC_POLICY`
            policy_v2 = _build_sample_policy(
                policy_version=2,
                daily_quota_weekday=100,
                daily_quota_weekend=100,
                blocked_domains=["initial-blocked.test", "main-e2e-blocked.test"],
            )
            server.set_policy(policy_v2)
            server.send_ws_command({
                "msg_type": "COMMAND",
                "command_id": 6001,
                "type": "SYNC_POLICY",
                "payload": {"latest_policy_version": 2},
            })

            ack_sync = _wait_for_ws_ack(server, command_id=6001, timeout_sec=5.0)
            assert ack_sync["status"] == "EXECUTED"

            # Xác nhận LocalDnsProxy lập tức chặn `main-e2e-blocked.test` bằng NXDOMAIN qua UDP thật
            dns_after = _query_dns_over_udp(
                daemon.dns_bound_host,
                daemon.dns_bound_port,
                "main-e2e-blocked.test",
            )
            assert dns_after.header.rcode == RCODE.NXDOMAIN

            # Xác nhận Tray Client thấy chính sách/trạng thái mới (và nhận sự kiện policy_updated)
            st_v2, _ = tray.send_request(
                "get_status",
                {},
                req_id="e2e-status-v2",
                on_event=received_ipc_events.append,
            )
            assert st_v2["ok"] is True
            assert st_v2["payload"]["daily_quota_sec"] == 100 * 60
            assert any(
                ev.get("type") == "policy_updated"
                and ev.get("payload", {}).get("policy_version") == 2
                for ev in received_ipc_events
            )

            # 3) Mock WSS Server bắn lệnh khẩn `ADD_TIME` (+20 phút = +1200 giây)
            before_daily_sec = int(st_v2["payload"]["daily_quota_sec"])
            before_remaining_sec = float(st_v2["payload"]["quota_remaining_sec"])

            server.send_ws_command({
                "msg_type": "COMMAND",
                "command_id": 6002,
                "type": "ADD_TIME",
                "payload": {"minutes": 20},
            })

            ack_add = _wait_for_ws_ack(server, command_id=6002, timeout_sec=5.0)
            assert ack_add["status"] == "EXECUTED"
            assert daemon.screentime is not None
            assert daemon.screentime.bonus_quota_sec == 20 * 60

            st_after_add, _ = tray.send_request(
                "get_status",
                {},
                req_id="e2e-status-add-time",
                on_event=received_ipc_events.append,
            )
            assert st_after_add["ok"] is True
            assert st_after_add["payload"]["daily_quota_sec"] == before_daily_sec + 1200
            # Cho phép sai số nhỏ vài giây do vòng lặp Enforcer có thể cộng thêm 0-2 giây trong lúc chạy
            assert st_after_add["payload"]["quota_remaining_sec"] >= (
                before_remaining_sec + 1190.0
            )
    finally:
        daemon.stop(timeout=3.0)
        server.stop()


# =============================================================================
# 2. CHẠY BỀN BỈ Ở CHẾ ĐỘ NGOẠI TUYẾN (--offline)
# =============================================================================


def test_02_resilient_offline_mode_with_cached_policy(tmp_path: Path) -> None:
    """
    Khởi động `FamilioAgentDaemon` ở chế độ `offline=True` với Policy lưu sẵn trong SQLite
    (chặn `offline-blocked.test`):
    - Không văng lỗi mạng, không kích hoạt tầng mạng.
    - `LocalDnsProxy` vẫn chặn `offline-blocked.test` bằng `NXDOMAIN` và cho phép tên miền học tập.
    - `NamedPipeTrayClient` vẫn giao tiếp `ping`, `get_status`, `force_sync` bình thường.
    """
    db_path = tmp_path / "offline_daemon.db"
    policy_secret = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    storage = LocalStorage(db_path=db_path)
    storage.save_device_config(
        device_id="99-11111111-2222-3333-4444-555555555555",
        child_id=9,
        refresh_token="offline-dummy-refresh-token",
        policy_secret=policy_secret,
    )
    offline_policy = _build_sample_policy(
        policy_id=303,
        child_id=9,
        policy_version=7,
        daily_quota_weekday=75,
        daily_quota_weekend=75,
        blocked_domains=["offline-blocked.test"],
    )
    sig = compute_policy_hmac(offline_policy, policy_secret)
    storage.save_policy(offline_policy, sig, policy_secret_hex=policy_secret)
    storage.close()

    pipe_name = _make_main_test_pipe_name()
    daemon = FamilioAgentDaemon(
        offline=True,
        safe_mode=True,
        pipe_name=pipe_name,
        db_path=db_path,
        dpapi_path=tmp_path / "nonexistent.dpapi",
        dns_port=0,
        tick_interval_sec=0.25,
        upstream_dns_resolver=_fake_upstream_dns_resolver,
        process_iter_fn=lambda: [],
    )

    with daemon:
        assert daemon.is_running is True
        assert daemon.is_network_active is False
        assert daemon.sync_client is None
        assert daemon.ws_client is None
        assert daemon.dns_bound_host == "127.0.0.1"
        assert daemon.dns_bound_port is not None and daemon.dns_bound_port > 0

        # Kiểm tra LocalDnsProxy chặn đúng `offline-blocked.test` (NXDOMAIN) và cho phép `khanacademy.org`
        resp_blocked = _query_dns_over_udp(
            daemon.dns_bound_host,
            daemon.dns_bound_port,
            "offline-blocked.test",
        )
        assert resp_blocked.header.rcode == RCODE.NXDOMAIN

        resp_allowed = _query_dns_over_udp(
            daemon.dns_bound_host,
            daemon.dns_bound_port,
            "khanacademy.org",
        )
        assert resp_allowed.header.rcode == RCODE.NOERROR

        # Kiểm tra NamedPipeTrayClient vẫn giao tiếp trơn tru ở chế độ ngoại tuyến
        with NamedPipeTrayClient(pipe_name=pipe_name) as tray:
            ping_resp, _ = tray.send_request("ping", {}, req_id="off-ping")
            assert ping_resp["ok"] is True
            assert ping_resp["payload"] == {"status": "alive"}

            st_resp, _ = tray.send_request("get_status", {}, req_id="off-status")
            assert st_resp["ok"] is True
            assert st_resp["payload"]["daily_quota_sec"] == 75 * 60

            sync_resp, _ = tray.send_request("force_sync", {}, req_id="off-sync")
            assert sync_resp["ok"] is True
            assert sync_resp["payload"]["synced"] is False
            assert sync_resp["payload"]["policy_version"] == 7


# =============================================================================
# 3. DỪNG SẠCH < 3 GIÂY & BẮT BUỘC KHÔI PHỤC DNS WINDOWS KHI SỰ CỐ / CTRL+C
# =============================================================================


def test_03_graceful_shutdown_under_3s_and_mandatory_dns_restore(tmp_path: Path) -> None:
    """
    Xác minh:
    - `daemon.stop()` với đủ 5 phân hệ đang chạy (kể cả có Tray Client đang kết nối) thoát sạch
      trong `< 3 giây`, không còn luồng nào sống sót, và hỗ trợ gọi nhiều lần (idempotent).
    - Với `safe_mode=False` và đối tượng Spy thay cho `WindowsDnsManager`: khi gặp lỗi đột ngột
      (`RuntimeError`) hoặc `Ctrl+C` (`KeyboardInterrupt`), `restore_dns()` LUÔN được gọi đúng
      thứ tự trong khối `finally` sau khi dừng `LocalDnsProxy`.
    """
    # Phần A: Dừng sạch < 3 giây với cả 5 phân hệ đang hoạt động + idempotent stop()
    pki = _generate_test_pki(tmp_path / "pki_stop")
    server = MockOgkServerController(
        server_cert_path=Path(pki["server_cert_path"]),
        server_key_path=Path(pki["server_key_path"]),
    )
    server.start()

    pipe_fast = _make_main_test_pipe_name()
    daemon_online = FamilioAgentDaemon(
        server_url=server.base_url,
        ws_url=server.ws_url,
        offline=False,
        safe_mode=True,
        enroll_code=server.expected_enroll_code,
        interval_sec=30.0,
        tick_interval_sec=0.5,
        pipe_name=pipe_fast,
        db_path=tmp_path / "stop_fast.db",
        dpapi_path=tmp_path / "stop_fast.dpapi",
        cert_path=Path(pki["ca_cert_path"]),
        pin_path=Path(pki["ca_pin_path"]),
        dns_port=0,
        upstream_dns_resolver=_fake_upstream_dns_resolver,
        process_iter_fn=lambda: [],
    )
    try:
        daemon_online.start()
        assert server.ws_client_connected_event.wait(timeout=5.0)

        tray = NamedPipeTrayClient(pipe_name=pipe_fast)
        tray.connect()
        try:
            resp, _ = tray.send_request("ping", {}, req_id="pre-shutdown")
            assert resp["ok"] is True

            t0 = time.monotonic()
            daemon_online.stop(timeout=3.0)
            elapsed = time.monotonic() - t0

            assert elapsed < 3.0, f"daemon.stop() mất {elapsed:.2f}s (vượt giới hạn 3.0s)"
            assert daemon_online.is_running is False
            assert daemon_online.get_alive_threads() == []
            assert daemon_online.stop_order[:4] == [
                "network",
                "ipc",
                "enforcers",
                "dns_proxy",
            ]
            assert daemon_online.stop_order[-1] == "storage"

            # Gọi stop() lặp lại nhiều lần (idempotent) không lỗi
            daemon_online.stop(timeout=3.0)
            daemon_online.stop(timeout=3.0)
        finally:
            tray.close()
    finally:
        server.stop()

    # Phần B1: Tiêm Spy WindowsDnsManager trong safe_mode=False + kích hoạt lỗi đột ngột
    spy_crash = _SpyWindowsDnsManager()
    storage_crash = LocalStorage(db_path=tmp_path / "dns_restore_crash.db")
    safe_screentime_1 = ScreenTimeEnforcer(
        storage=storage_crash,
        dry_run=True,
        lock_workstation_fn=lambda: True,
    )
    daemon_crash = FamilioAgentDaemon(
        offline=True,
        safe_mode=False,
        dns_port=0,
        pipe_name=_make_main_test_pipe_name(),
        db_path=tmp_path / "dns_restore_crash.db",
        storage=storage_crash,
        screentime=safe_screentime_1,
        dns_manager=spy_crash,
        upstream_dns_resolver=_fake_upstream_dns_resolver,
        process_iter_fn=lambda: [],
        tick_interval_sec=0.5,
    )

    def _boom(_d: FamilioAgentDaemon) -> None:
        raise RuntimeError("Giả lập sự cố đột ngột trong quá trình chạy Daemon")

    with pytest.raises(RuntimeError, match="sự cố đột ngột"):
        daemon_crash.run_forever(on_ready=_boom)

    assert spy_crash.apply_calls == 1
    assert spy_crash.restore_calls == 1
    assert spy_crash.calls[0] == "apply_local_dns"
    assert spy_crash.calls[-1] == "restore_dns"
    assert daemon_crash.is_running is False
    assert daemon_crash.get_alive_threads() == []
    assert daemon_crash.stop_order.index("dns_proxy") < daemon_crash.stop_order.index(
        "dns_restore"
    )
    assert daemon_crash.stop_order.index("dns_restore") < daemon_crash.stop_order.index(
        "storage"
    )

    # Phần B2: Tiêm Spy WindowsDnsManager trong safe_mode=False + giả lập Ctrl+C (KeyboardInterrupt)
    spy_ctrl_c = _SpyWindowsDnsManager()
    storage_ctrl_c = LocalStorage(db_path=tmp_path / "dns_restore_ctrlc.db")
    safe_screentime_2 = ScreenTimeEnforcer(
        storage=storage_ctrl_c,
        dry_run=True,
        lock_workstation_fn=lambda: True,
    )
    daemon_ctrl_c = FamilioAgentDaemon(
        offline=True,
        safe_mode=False,
        dns_port=0,
        pipe_name=_make_main_test_pipe_name(),
        db_path=tmp_path / "dns_restore_ctrlc.db",
        storage=storage_ctrl_c,
        screentime=safe_screentime_2,
        dns_manager=spy_ctrl_c,
        upstream_dns_resolver=_fake_upstream_dns_resolver,
        process_iter_fn=lambda: [],
        tick_interval_sec=0.5,
    )

    def _raise_ctrl_c(_d: FamilioAgentDaemon) -> None:
        raise KeyboardInterrupt()

    t_ctrl = time.monotonic()
    daemon_ctrl_c.run_forever(on_ready=_raise_ctrl_c)
    assert (time.monotonic() - t_ctrl) < 3.0
    assert spy_ctrl_c.apply_calls == 1
    assert spy_ctrl_c.restore_calls == 1
    assert daemon_ctrl_c.is_running is False
    assert daemon_ctrl_c.get_alive_threads() == []


# =============================================================================
# 4. CLI CHUẨN CHỈNH (KHÔNG RuntimeWarning, KHÔNG LỖI cp1252)
# =============================================================================


def test_04_cli_help_no_runtime_warning_and_cp1252_safe() -> None:
    """
    Chạy `python -W error::RuntimeWarning -m agent.main --help` và
    `python -W error::RuntimeWarning -m agent --help` (kể cả dưới `PYTHONIOENCODING=cp1252`):
    - Cả hai thoát sạch với `returncode == 0`, 0 `RuntimeWarning`.
    - Đủ toàn bộ các cờ CLI yêu cầu.
    - Kiểm tra PEP 562 lazy import trên package `agent`.
    """
    required_flags = (
        "--server",
        "--offline",
        "--safe-mode",
        "--enroll",
        "--interval",
        "--tick-interval",
        "--pipe-name",
        "--db-path",
        "--dpapi-path",
        "--cert-path",
        "--pin-path",
        "--dns-port",
        "--verbose",
    )

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"

    for module_name in ("agent.main", "agent"):
        proc = subprocess.run(
            [sys.executable, "-W", "error::RuntimeWarning", "-m", module_name, "--help"],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, (
            f"CLI `python -m {module_name} --help` thất bại (rc={proc.returncode}):\n"
            f"STDERR: {proc.stderr}"
        )
        assert "RuntimeWarning" not in proc.stderr
        for flag in required_flags:
            assert flag in proc.stdout, (
                f"Thiếu cờ {flag} trong trợ giúp của `python -m {module_name} --help`"
            )

    # Kiểm tra PEP 562 lazy import trên package gốc `agent`
    assert agent_pkg.FamilioAgentDaemon is FamilioAgentDaemon
    assert "FamilioAgentDaemon" in dir(agent_pkg)
    with pytest.raises(AttributeError):
        _ = getattr(agent_pkg, "non_existent_agent_symbol")
