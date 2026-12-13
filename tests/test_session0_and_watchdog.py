"""
Bộ kiểm thử tự động cho Bước 8 — Vá lỗi Session 0 Isolation (WTS API + Hybrid Idle +
Ủy quyền Âm thanh IPC) và Cơ chế Chống chạy ẩn F5 (Tray Watchdog tự dừng sạch
không kích hoạt SCM Recovery).

Chạy 100% an toàn trong `pytest` trên `tmp_path` (mock WTS API / `is_running_in_session_zero`
/ SCM, KHÔNG khóa màn hình thật, KHÔNG sửa DNS thật và KHÔNG sửa Windows Service thật).

Bao phủ đủ 7 kịch bản bắt buộc:
1. Session 0 Detection & WTS Lock/Unlock + fallback `LogonUI.exe` + `WTSDisconnectSession`.
2. Đo Idle lai 2 tầng trong Session 0 (Tray IPC -> WTS LastInputTime -> Unlocked Fallback).
3. Ủy quyền Âm thanh IPC từ Session 0 (`audio_mute` / `audio_restore`, an toàn khi không có Tray).
4. IPC `report_activity` / `tray_heartbeat` & Validation trên Named Pipe thật.
5. Anti-Hidden Watchdog (F5) — Tạm dừng ở màn hình Login/Lock (`interactive_user == False`).
6. Anti-Hidden Watchdog (F5) — Giữ sống khi có Tray, tự dừng sạch `< 3s` & khôi phục DNS khi thiếu Tray.
7. Cầu nối `FamilioWindowsService.SvcDoRun` tự thoát sạch với `win32ExitCode == 0, svcExitCode == 0`
   (KHÔNG kích hoạt SCM Recovery), đối chiếu khác biệt với nhánh crash thoát mã lỗi khác 0.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
import sys
import threading
import time
from typing import Any
from unittest.mock import MagicMock, patch
import uuid

import pytest
import win32event
import win32service
import winerror

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent.enforcer.screentime as screentime_mod
import agent.enforcer.session_wts as wts_mod
from agent.enforcer.app_controller import AppController
from agent.enforcer.screentime import (
    IpcDelegatedAudioController,
    ScreenTimeEnforcer,
    create_hybrid_idle_provider,
    is_workstation_locked,
    lock_workstation,
)
from agent.enforcer.session_wts import (
    FILETIME_TICKS_PER_SEC,
    WTS_ACTIVE,
    WTS_DISCONNECTED,
    WTS_SESSIONSTATE_LOCK,
    WTS_SESSIONSTATE_UNKNOWN,
    WTS_SESSIONSTATE_UNLOCK,
    get_wts_idle_duration_sec,
    has_unlocked_interactive_user,
    is_console_session_locked,
)
from agent.ipc.mock_tray_cli import NamedPipeTrayClient
from agent.ipc.pipe_server import ERR_INVALID_JSON, IpcPipeServer
from agent.main import STOP_REASON_ANTI_HIDDEN, FamilioAgentDaemon
from agent.service.config import ServiceConfig, save_service_config
from agent.service.win_service import FamilioWindowsService
from agent.storage.db import TZ_UTC7, LocalStorage


def _make_step8_pipe_name() -> str:
    return rf"\\.\pipe\FamilioAgent_Step8Test_{uuid.uuid4().hex[:12]}"


class _SpyDnsManager:
    """Spy cho WindowsDnsManager để kiểm chứng khôi phục DNS mà không đụng card mạng thật."""

    def __init__(self) -> None:
        self.apply_calls = 0
        self.restore_calls = 0

    def apply_local_dns(self, register_hooks: bool = True) -> dict[str, Any]:
        self.apply_calls += 1
        return {"adapters": [{"alias": "SpyNic"}]}

    def start_watchdog(self, interval_sec: float = 5.0) -> None:
        return None

    def restore_dns(self, force: bool = False) -> bool:
        self.restore_calls += 1
        return True


# =============================================================================
# 1. SESSION 0 DETECTION & WTS LOCK/UNLOCK + FALLBACK LogonUI.exe
# =============================================================================


def test_01_session0_detection_wts_lock_unlock_and_disconnect() -> None:
    """
    Giả lập `is_running_in_session_zero=True` với đầy đủ các nhánh trạng thái WTS:
    - `active_sid=None` -> locked=True, unlocked_user=False
    - `WTSDisconnected` -> locked=True, unlocked_user=False
    - `WTSActive` + `SessionFlags=0` (LOCK) -> locked=True, unlocked_user=False
    - `WTSActive` + `SessionFlags=1` (UNLOCK) -> locked=False, unlocked_user=True
    - `WTSActive` + `SessionFlags=UNKNOWN` -> đối chiếu dự phòng `LogonUI.exe`
    - `lock_workstation()` trong Session 0 gọi `WTSDisconnectSession`, KHÔNG gọi `LockWorkStation`.
    """
    with patch.object(screentime_mod, "is_running_in_session_zero", return_value=True):
        # 1a. Không có active console session (0xFFFFFFFF -> None)
        with patch.object(wts_mod, "get_active_console_session_id", return_value=None):
            assert is_console_session_locked() is True
            assert is_workstation_locked() is True
            assert has_unlocked_interactive_user() is False

        # 1b. WTSConnectState == WTSDisconnected (4)
        with (
            patch.object(wts_mod, "get_active_console_session_id", return_value=1),
            patch.object(wts_mod, "query_session_connect_state", return_value=WTS_DISCONNECTED),
        ):
            assert is_console_session_locked() is True
            assert is_workstation_locked() is True
            assert has_unlocked_interactive_user() is False

        # 1c. WTSActive + SessionFlags == 0 (WTS_SESSIONSTATE_LOCK)
        with (
            patch.object(wts_mod, "get_active_console_session_id", return_value=1),
            patch.object(wts_mod, "query_session_connect_state", return_value=WTS_ACTIVE),
            patch.object(
                wts_mod,
                "query_session_info_ex",
                return_value={
                    "level": 1,
                    "session_id": 1,
                    "session_state": WTS_ACTIVE,
                    "session_flags": WTS_SESSIONSTATE_LOCK,
                    "last_input_time": 0,
                    "current_time": 0,
                },
            ),
        ):
            assert is_console_session_locked() is True
            assert is_workstation_locked() is True
            assert has_unlocked_interactive_user() is False

        # 1d. WTSActive + SessionFlags == 1 (WTS_SESSIONSTATE_UNLOCK)
        with (
            patch.object(wts_mod, "get_active_console_session_id", return_value=1),
            patch.object(wts_mod, "query_session_connect_state", return_value=WTS_ACTIVE),
            patch.object(
                wts_mod,
                "query_session_info_ex",
                return_value={
                    "level": 1,
                    "session_id": 1,
                    "session_state": WTS_ACTIVE,
                    "session_flags": WTS_SESSIONSTATE_UNLOCK,
                    "last_input_time": 0,
                    "current_time": 0,
                },
            ),
        ):
            assert is_console_session_locked() is False
            assert is_workstation_locked() is False
            assert has_unlocked_interactive_user() is True

        # 1e. Fallback LogonUI.exe khi SessionFlags == WTS_SESSIONSTATE_UNKNOWN
        with (
            patch.object(wts_mod, "get_active_console_session_id", return_value=2),
            patch.object(wts_mod, "query_session_connect_state", return_value=WTS_ACTIVE),
            patch.object(
                wts_mod,
                "query_session_info_ex",
                return_value={
                    "level": 1,
                    "session_id": 2,
                    "session_state": WTS_ACTIVE,
                    "session_flags": WTS_SESSIONSTATE_UNKNOWN,
                    "last_input_time": 0,
                    "current_time": 0,
                },
            ),
            patch.object(wts_mod, "is_logonui_running_in_session", return_value=True) as mock_logon_true,
        ):
            assert is_workstation_locked() is True
            assert has_unlocked_interactive_user() is False
            mock_logon_true.assert_called_with(2)

        with (
            patch.object(wts_mod, "get_active_console_session_id", return_value=2),
            patch.object(wts_mod, "query_session_connect_state", return_value=WTS_ACTIVE),
            patch.object(wts_mod, "query_session_info_ex", return_value=None),
            patch.object(wts_mod, "is_logonui_running_in_session", return_value=False) as mock_logon_false,
        ):
            assert is_workstation_locked() is False
            assert has_unlocked_interactive_user() is True
            mock_logon_false.assert_called_with(2)

        # 1f. lock_workstation() trong Session 0 gọi WTSDisconnectSession thay vì user32.LockWorkStation
        with (
            patch.object(wts_mod, "get_active_console_session_id", return_value=3),
            patch.object(wts_mod._wtsapi32, "WTSDisconnectSession", return_value=1) as mock_disconnect,
            patch.object(screentime_mod._user32, "LockWorkStation", return_value=1) as mock_lock_ws,
        ):
            assert lock_workstation() is True
            mock_disconnect.assert_called_once_with(None, 3, False)
            mock_lock_ws.assert_not_called()


# =============================================================================
# 2. ĐO IDLE LAI 2 TẦNG TRONG SESSION 0 (Tray IPC -> WTS -> Unlocked Fallback)
# =============================================================================


def test_02_session0_hybrid_idle_three_tier_priority(tmp_path: Path) -> None:
    """
    Xác minh đủ 3 tầng ưu tiên của `create_hybrid_idle_provider` trong Session 0:
    (a) Ưu tiên báo cáo `report_activity` từ Tray IPC khi còn tươi (<= 15s) + độ trôi monotonic.
    (b) Khi báo cáo Tray hết hạn (> 15s) -> rơi về WTS `LastInputTime`.
    (c) Khi WTS trả `None` và phiên đang mở khóa -> trả `0.0` để `ScreenTimeEnforcer` vẫn đếm giờ;
        khi phiên đang khóa -> trả `None`.
    """
    fake_clock = {"mono": 100.0}
    ipc = IpcPipeServer(
        pipe_name=_make_step8_pipe_name(),
        monotonic_fn=lambda: fake_clock["mono"],
        auto_wire_enforcer_callbacks=False,
    )

    # Giả lập Tray gửi report_activity idle_sec=20.0 tại t=100.0
    resp = ipc.handle_message_dict({
        "kind": "request",
        "id": "req-idle-1",
        "action": "report_activity",
        "payload": {"idle_sec": 20.0},
    })
    assert resp is not None and resp["ok"] is True

    wts_state: dict[str, Any] = {"last_input": 0, "curr_time": 0}
    unlocked_state = {"unlocked": True}

    def _mock_wts_idle() -> float | None:
        with (
            patch.object(wts_mod, "get_active_console_session_id", return_value=1),
            patch.object(
                wts_mod,
                "query_session_info_ex",
                return_value={
                    "level": 1,
                    "session_id": 1,
                    "session_state": WTS_ACTIVE,
                    "session_flags": WTS_SESSIONSTATE_UNLOCK,
                    "last_input_time": wts_state["last_input"],
                    "current_time": wts_state["curr_time"],
                },
            ),
        ):
            return get_wts_idle_duration_sec()

    hybrid_idle = create_hybrid_idle_provider(
        ipc_server=ipc,
        max_tray_age_sec=15.0,
        session_zero_fn=lambda: True,
        wts_idle_fn=_mock_wts_idle,
        has_unlocked_user_fn=lambda: unlocked_state["unlocked"],
    )

    # (a) Tầng 1: Báo cáo từ Tray còn tươi (t=105.0, age=5.0s <= 15s) -> 20.0 + 5.0 = 25.0s
    fake_clock["mono"] = 105.0
    assert hybrid_idle() == pytest.approx(25.0, abs=1e-6)

    # (b) Tầng 2: Báo cáo Tray hết hạn (t=120.0, age=20.0s > 15s) -> dùng WTS LastInputTime (42.5s)
    fake_clock["mono"] = 120.0
    wts_state["last_input"] = 1000 * int(FILETIME_TICKS_PER_SEC)
    wts_state["curr_time"] = int((1000.0 + 42.5) * FILETIME_TICKS_PER_SEC)
    assert hybrid_idle() == pytest.approx(42.5, abs=1e-6)

    # (c) Tầng 3: WTS trả 0 (None) + đang mở khóa -> trả 0.0 và ScreenTimeEnforcer đếm giờ bình thường
    wts_state["last_input"] = 0
    wts_state["curr_time"] = 0
    unlocked_state["unlocked"] = True
    assert hybrid_idle() == 0.0

    storage = LocalStorage(db_path=tmp_path / "hybrid_st.db")
    wall_now = datetime(2026, 12, 13, 14, 0, 0, tzinfo=TZ_UTC7)
    enforcer = ScreenTimeEnforcer(
        storage=storage,
        policy_dict={"daily_quota_min": 60, "idle_timeout_sec": 300},
        dry_run=True,
        monotonic_fn=lambda: fake_clock["mono"],
        wall_time_fn=lambda: wall_now,
        idle_sec_fn=hybrid_idle,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: True,
    )
    fake_clock["mono"] += 5.0
    snap = enforcer.tick()
    assert snap["is_counting"] is True
    assert snap["is_idle"] is False
    assert enforcer.quota_used_sec == 5

    # Khi đang khóa & WTS trả None -> trả None (và ScreenTimeEnforcer không crash)
    unlocked_state["unlocked"] = False
    assert hybrid_idle() is None
    storage.close()


# =============================================================================
# 3. ỦY QUYỀN ÂM THANH IPC TỪ SESSION 0 (audio_mute / audio_restore)
# =============================================================================


def test_03_session0_ipc_audio_delegation_and_no_tray_safety(tmp_path: Path) -> None:
    """
    Kiểm chứng:
    - Khi `ScreenTimeEnforcer` chạy ở Session 0 với `IpcDelegatedAudioController`:
      khóa máy gửi `audio_mute`, lưu `was_muted_before_lock` từ phản hồi Tray,
      mở khóa gửi `audio_restore` với đúng `was_muted`.
    - Khi không có client Tray nào kết nối vào `IpcPipeServer` thật: gọi khóa/mở khóa
      hoàn toàn an toàn, KHÔNG ném ngoại lệ và KHÔNG làm sập `tick()`.
    """
    fake_ipc = MagicMock()
    fake_ipc.send_command.side_effect = [
        {"kind": "response", "id": "cmd-1", "ok": True, "payload": {"was_muted": True}},
        {"kind": "response", "id": "cmd-2", "ok": True, "payload": {"restored": True}},
    ]

    audio_ctrl = IpcDelegatedAudioController(
        ipc_server=fake_ipc,
        enabled=True,
        command_timeout_sec=1.0,
        session_zero_fn=lambda: True,
    )

    storage = LocalStorage(db_path=tmp_path / "audio_s0.db")
    lock_calls: list[bool] = []
    enforcer = ScreenTimeEnforcer(
        storage=storage,
        policy_dict={"daily_quota_min": 60, "grace_period_sec": 0},
        dry_run=False,
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: lock_calls.append(True) or True,
        audio_controller=audio_ctrl,
    )

    enforcer.lock_now(reason="quota_exceeded", safe_mode=False)
    assert len(lock_calls) == 1
    assert enforcer.was_muted_before_lock is True

    enforcer.unlock_now(reason="parent_unlock", safe_mode=False)
    assert fake_ipc.send_command.call_count == 2
    assert fake_ipc.send_command.call_args_list[0].args[0] == "audio_mute"
    assert fake_ipc.send_command.call_args_list[1].args[0] == "audio_restore"
    assert fake_ipc.send_command.call_args_list[1].args[1] == {"was_muted": True}

    # Trường hợp 2: IpcPipeServer thật nhưng chưa có Tray kết nối -> không crash
    real_ipc_empty = IpcPipeServer(
        pipe_name=_make_step8_pipe_name(),
        storage=storage,
        auto_wire_enforcer_callbacks=False,
    )
    empty_audio_ctrl = IpcDelegatedAudioController(
        ipc_server=real_ipc_empty,
        enabled=True,
        command_timeout_sec=0.5,
        session_zero_fn=lambda: True,
    )
    enforcer_no_tray = ScreenTimeEnforcer(
        storage=storage,
        policy_dict={"daily_quota_min": 60},
        dry_run=False,
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: True,
        audio_controller=empty_audio_ctrl,
    )
    # Không được ném ngoại lệ kể cả khi active_client_count == 0
    enforcer_no_tray.lock_now(reason="test_no_tray", safe_mode=False)
    enforcer_no_tray.unlock_now(reason="test_no_tray_unlock", safe_mode=False)
    storage.close()


# =============================================================================
# 4. IPC report_activity & VALIDATION TRÊN NAMED PIPE THẬT
# =============================================================================


def test_04_ipc_report_activity_over_named_pipe_and_validation(tmp_path: Path) -> None:
    """
    Kiểm thử qua Windows Named Pipe thật:
    - Gửi `report_activity` và bí danh `tray_heartbeat` cập nhật đúng `last_tray_seen_mono`
      và `get_fresh_tray_idle_sec()`.
    - Từ chối payload âm, sai kiểu (`str`, `bool`), thiếu trường bằng mã lỗi `INVALID_JSON`.
    """
    pipe_name = _make_step8_pipe_name()
    storage = LocalStorage(db_path=tmp_path / "ipc_activity.db")
    server = IpcPipeServer(
        pipe_name=pipe_name,
        storage=storage,
        auto_wire_enforcer_callbacks=False,
    )
    server.start()
    try:
        assert server.last_tray_seen_mono is None
        assert server.get_fresh_tray_idle_sec() is None

        with NamedPipeTrayClient(pipe_name=pipe_name) as client:
            resp_ok, _ms = client.send_request("report_activity", {"idle_sec": 12.5})
            assert resp_ok["ok"] is True
            assert resp_ok["payload"]["accepted"] is True
            assert resp_ok["payload"]["idle_sec"] == 12.5
            assert server.last_tray_seen_mono is not None
            fresh = server.get_fresh_tray_idle_sec(max_age_sec=15.0)
            assert fresh is not None and fresh >= 12.5

            # Kiểm tra bí danh tray_heartbeat
            resp_hb, _ms = client.send_request("tray_heartbeat", {"idle_sec": 0})
            assert resp_hb["ok"] is True
            assert resp_hb["payload"]["idle_sec"] == 0.0

            # Kiểm tra từ chối payload không hợp lệ
            for bad_payload in (
                {"idle_sec": -5.0},
                {"idle_sec": "not_a_number"},
                {"idle_sec": True},
                {},
            ):
                bad_resp, _ms = client.send_request("report_activity", bad_payload)
                assert bad_resp["ok"] is False
                assert bad_resp["error"]["code"] == ERR_INVALID_JSON

        # Chờ phiên ngắt kết nối gọn gàng -> active_client_count về 0 nhưng vẫn giữ last_tray_seen_mono
        deadline = time.monotonic() + 2.0
        while server.active_client_count > 0 and time.monotonic() < deadline:
            time.sleep(0.03)
        assert server.active_client_count == 0
        assert server.last_tray_seen_mono is not None
    finally:
        server.stop()
        storage.close()


# =============================================================================
# 5. ANTI-HIDDEN WATCHDOG (F5) — TẠM DỪNG Ở MÀN HÌNH LOGIN / LOCK
# =============================================================================


def test_05_anti_hidden_watchdog_pauses_when_screen_locked_or_login(
    tmp_path: Path,
) -> None:
    """
    Bật `require_tray=True, tray_grace_sec=1.5` khi `interactive_user_check_fn() == False`
    (màn hình khóa / Login Windows): sau 2.5s không có Tray nào kết nối, Daemon VẪN chạy bình thường.
    """
    internal_stops: list[str] = []
    daemon = FamilioAgentDaemon(
        offline=True,
        safe_mode=True,
        tick_interval_sec=0.1,
        pipe_name=_make_step8_pipe_name(),
        db_path=tmp_path / "f5_locked.db",
        dpapi_path=tmp_path / "f5_locked.dpapi",
        dns_port=0,
        require_tray=True,
        tray_grace_sec=1.5,
        interactive_user_check_fn=lambda: False,
        on_internal_stop=internal_stops.append,
        process_iter_fn=lambda: [],
    )
    try:
        daemon.start()
        assert daemon.is_running is True
        time.sleep(2.3)
        assert daemon.is_running is True
        assert daemon.stop_reason is None
        assert internal_stops == []
    finally:
        daemon.stop()


# =============================================================================
# 6. ANTI-HIDDEN WATCHDOG (F5) — GIỮ SỐNG KHI CÓ TRAY & TỰ DỪNG SẠCH KHI THIẾU TRAY
# =============================================================================


def test_06_anti_hidden_watchdog_resets_with_tray_and_stops_cleanly_when_missing(
    tmp_path: Path,
) -> None:
    """
    Kiểm chứng với Named Pipe thật và Spy DNS Manager:
    - Khi có người dùng mở khóa (`interactive_user_check_fn() == True`) và có Tray kết nối
      quá `tray_grace_sec` -> Daemon vẫn chạy ổn định.
    - Ngay khi Tray ngắt kết nối quá `tray_grace_sec` (1.2s) -> Daemon tự dừng sạch `< 3s`,
      khôi phục DNS Windows (`restore_dns()`), không còn luồng sống sót và gọi
      `on_internal_stop("anti_hidden_missing_tray")`.
    """
    pipe_name = _make_step8_pipe_name()
    storage = LocalStorage(db_path=tmp_path / "f5_live.db")
    spy_dns = _SpyDnsManager()
    stop_reasons: list[str] = []
    stop_notified = threading.Event()

    def _on_internal_stop(reason: str) -> None:
        stop_reasons.append(reason)
        stop_notified.set()

    # Dùng safe_mode=False kèm SpyDnsManager + Enforcer dry_run=True để kiểm chứng restore_dns thật
    # mà tuyệt đối không sửa DNS Windows hay khóa máy thật.
    screentime_safe = ScreenTimeEnforcer(
        storage=storage,
        tick_interval=0.1,
        dry_run=True,
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: True,
    )
    app_ctrl_safe = AppController(
        storage=storage,
        dry_run=True,
        process_iter_fn=lambda: [],
    )

    daemon = FamilioAgentDaemon(
        offline=True,
        safe_mode=False,
        tick_interval_sec=0.1,
        pipe_name=pipe_name,
        db_path=tmp_path / "f5_live.db",
        dpapi_path=tmp_path / "f5_live.dpapi",
        dns_port=0,
        enable_dns_watchdog=False,
        require_tray=True,
        tray_grace_sec=1.2,
        interactive_user_check_fn=lambda: True,
        on_internal_stop=_on_internal_stop,
        storage=storage,
        screentime=screentime_safe,
        app_controller=app_ctrl_safe,
        dns_manager=spy_dns,
    )

    try:
        daemon.start()
        assert daemon.is_running is True
        assert spy_dns.apply_calls == 1

        # Pha A: Kết nối Tray thật và giữ quá tray_grace_sec (1.7s > 1.2s) -> Daemon vẫn sống
        client = NamedPipeTrayClient(pipe_name=pipe_name)
        client.connect()
        try:
            ping_resp, _ms = client.send_request("ping", {})
            assert ping_resp["ok"] is True
            time.sleep(1.7)
            assert daemon.is_running is True
            assert stop_reasons == []
        finally:
            t_disconnect = time.monotonic()
            client.close()

        # Pha B: Sau khi Tray ngắt kết nối -> tự dừng sạch sau ~1.2s (tổng < 3.0s)
        assert stop_notified.wait(timeout=3.0), (
            "Watchdog F5 không tự dừng Daemon sau khi Tray ngắt kết nối quá tray_grace_sec."
        )
        elapsed_after_disconnect = time.monotonic() - t_disconnect
        assert elapsed_after_disconnect < 3.0

        # Chờ luồng enforcer thoát hoàn toàn sau khi callback trả về
        deadline = time.monotonic() + 1.0
        while daemon.get_alive_threads() and time.monotonic() < deadline:
            time.sleep(0.03)

        assert daemon.is_running is False
        assert daemon.stop_reason == STOP_REASON_ANTI_HIDDEN
        assert stop_reasons == [STOP_REASON_ANTI_HIDDEN]
        assert spy_dns.restore_calls == 1
        assert "dns_restore" in daemon.stop_order
        assert daemon.get_alive_threads() == []
    finally:
        daemon.stop()


# =============================================================================
# 7. CẦU NỐI FamilioWindowsService.SvcDoRun THOÁT MÃ 0 (KHÔNG BẬT SCM RECOVERY)
# =============================================================================


class _TestableF5Service(FamilioWindowsService):
    """Subclass giữ nguyên 100% vòng đời SvcDoRun của FamilioWindowsService để kiểm thử không cần SCM thật."""

    def __init__(
        self,
        config_path: Path,
        *,
        interactive_user_check_fn: Any = None,
        daemon_cls: type[FamilioAgentDaemon] = FamilioAgentDaemon,
    ) -> None:
        self.ssh = None
        self.checkPoint = 0
        self.hWaitStop = win32event.CreateEvent(None, True, False, None)
        self._stop_reason = "stop"
        self._daemon = None
        self._service_logger = None
        self._log_handler = None
        self._config_path = config_path
        self._daemon_cls = daemon_cls
        self._interactive_user_check_fn = interactive_user_check_fn
        self._last_error = None

        self.reported_statuses: list[dict[str, Any]] = []
        self.running_event = threading.Event()

    def ReportServiceStatus(
        self,
        serviceStatus: int,
        waitHint: int = 5000,
        win32ExitCode: int = 0,
        svcExitCode: int = 0,
    ) -> None:
        self.reported_statuses.append({
            "status": int(serviceStatus),
            "wait_hint": int(waitHint),
            "win32_exit_code": int(win32ExitCode),
            "svc_exit_code": int(svcExitCode),
        })
        if serviceStatus == win32service.SERVICE_RUNNING:
            self.running_event.set()


def test_07_windows_service_anti_hidden_exits_zero_without_scm_recovery(
    tmp_path: Path,
) -> None:
    """
    Chạy vòng đời `FamilioWindowsService.SvcDoRun` với `allow_headless=False, tray_grace_sec=1.0`,
    `interactive_user_check_fn=lambda: True` và không có Tray kết nối:
    - Service tự thoát sạch về `SERVICE_STOPPED` với `win32ExitCode == 0` và `svcExitCode == 0`
      (KHÔNG kích hoạt SCM Recovery).
    - Đối chiếu nhánh crash vẫn thoát `ERROR_SERVICE_SPECIFIC_ERROR` (`svcExitCode == 1`).
    """
    cfg_path = tmp_path / "f5_svc_config.json"
    log_dir = tmp_path / "f5_svc_logs"
    save_service_config(
        ServiceConfig(
            offline=True,
            safe_mode=True,
            tick_interval=0.1,
            pipe_name=_make_step8_pipe_name(),
            db_path=str(tmp_path / "f5_svc.db"),
            dpapi_path=str(tmp_path / "f5_svc.dpapi"),
            dns_port=0,
            log_dir=str(log_dir),
            allow_headless=False,
            tray_grace_sec=1.0,
        ),
        path=cfg_path,
        harden_acl=False,
    )

    svc = _TestableF5Service(
        config_path=cfg_path,
        interactive_user_check_fn=lambda: True,
    )
    thread_exc: list[BaseException] = []

    def _run_svc() -> None:
        try:
            svc.SvcRun()
        except BaseException as exc:
            thread_exc.append(exc)

    svc_thread = threading.Thread(target=_run_svc, name="TestF5SvcRun")
    svc_thread.start()

    try:
        assert svc.running_event.wait(timeout=4.0), "Service không đạt SERVICE_RUNNING."
        svc_thread.join(timeout=4.0)
        assert not svc_thread.is_alive(), "Service không tự dừng sạch sau tray_grace_sec=1.0s."
        assert not thread_exc, f"SvcDoRun phát sinh ngoại lệ không mong muốn: {thread_exc}"
    finally:
        if svc_thread.is_alive():
            svc.SvcStop()
            svc_thread.join(timeout=3.0)

    statuses = [s["status"] for s in svc.reported_statuses]
    assert statuses == [
        win32service.SERVICE_START_PENDING,
        win32service.SERVICE_RUNNING,
        win32service.SERVICE_STOP_PENDING,
        win32service.SERVICE_STOPPED,
    ]
    # Bắt buộc thoát mã 0 để SCM KHÔNG khởi động lại dịch vụ
    assert svc.reported_statuses[-1]["win32_exit_code"] == 0
    assert svc.reported_statuses[-1]["svc_exit_code"] == 0
    assert svc._stop_reason == STOP_REASON_ANTI_HIDDEN

    log_text = (log_dir / "agent_service.log").read_text(encoding="utf-8")
    assert STOP_REASON_ANTI_HIDDEN in log_text

    # Đối chiếu nhánh crash: phải thoát khác 0 để kích hoạt SCM Recovery
    class _CrashDaemon(FamilioAgentDaemon):
        def start(self) -> _CrashDaemon:
            raise RuntimeError("Unhandled service crash")

    crash_svc = _TestableF5Service(
        config_path=cfg_path,
        daemon_cls=_CrashDaemon,
    )
    with pytest.raises(RuntimeError, match="Unhandled service crash"):
        crash_svc.SvcDoRun()
    assert crash_svc.reported_statuses[-1]["win32_exit_code"] == winerror.ERROR_SERVICE_SPECIFIC_ERROR
    assert crash_svc.reported_statuses[-1]["svc_exit_code"] == 1
