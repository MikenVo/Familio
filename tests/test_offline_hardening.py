"""
Kiểm thử hồi quy cho các tối ưu an toàn & bảo vệ chế độ Offline (M4 / M6):
1. `LocalStorage.get_device_identity()` đọc nhanh `(device_id, child_id)` không gọi giải mã DPAPI.
2. Bảo vệ chống chỉnh lùi ngày đồng hồ Windows ngoại tuyến (M6) trong `ScreenTimeEnforcer` & `AppController`.
3. Dọn dẹp bộ đệm chống trùng sự kiện `LocalDnsProxy._event_dedup` tránh phình RAM khi chạy dài ngày.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from agent.enforcer.app_controller import AppController
from agent.enforcer.dns_proxy import LocalDnsProxy
from agent.enforcer.screentime import ScreenTimeEnforcer, build_default_schedule_7x48
from agent.storage.db import TZ_UTC7, LocalStorage


def test_01_get_device_identity_skips_dpapi_decryption(tmp_path: Path, monkeypatch) -> None:
    """Đọc `(device_id, child_id)` từ `LocalStorage.get_device_identity()` không gọi DPAPI decrypt."""
    storage = LocalStorage(db_path=tmp_path / "identity_fast.db")
    try:
        assert storage.get_device_identity() is None
        storage.save_device_config(
            device_id="dev-fast-01",
            child_id=7,
            refresh_token="secret-refresh-token",
            policy_secret="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )

        def _forbid_decrypt(_ciphertext: str) -> str:
            raise AssertionError("get_device_identity() không được phép gọi decrypt_secret()")

        monkeypatch.setattr("agent.storage.db.decrypt_secret", _forbid_decrypt)
        assert storage.get_device_identity() == ("dev-fast-01", 7)
    finally:
        storage.close()


def test_02_offline_clock_rollback_does_not_reset_quota_or_group_usage(tmp_path: Path) -> None:
    """Chỉnh lùi ngày đồng hồ Windows ngoại tuyến (M6) không thể reset hạn mức ngày hay nhóm ứng dụng."""
    storage = LocalStorage(db_path=tmp_path / "clock_rollback.db")
    try:
        clock = {"mono": 1000.0, "wall": datetime(2026, 12, 14, 15, 0, 0, tzinfo=TZ_UTC7)}
        policy = {
            "policy_id": 10,
            "daily_quota_min": 10,
            "grace_period_sec": 60,
            "idle_timeout_sec": 300,
            "schedule_7x48": build_default_schedule_7x48(1),
            "group_budgets": {
                "games": {
                    "daily_limit_sec": 300,
                    "grace_period_sec": 30,
                    "apps": [{"app_name": "game.exe", "exe_names": ["game.exe"]}],
                }
            },
        }
        st = ScreenTimeEnforcer(
            storage=storage,
            policy_dict=policy,
            dry_run=True,
            monotonic_fn=lambda: clock["mono"],
            wall_time_fn=lambda: clock["wall"],
            idle_sec_fn=lambda: 0.0,
            is_locked_fn=lambda: False,
            lock_workstation_fn=lambda: True,
        )
        ac = AppController(
            storage=storage,
            policy_dict=policy,
            dry_run=True,
            monotonic_fn=lambda: clock["mono"],
            wall_time_fn=lambda: clock["wall"],
            process_iter_fn=lambda: [{"pid": 9999, "name": "game.exe", "exe": None}],
        )

        # Dùng máy 10 giây ở ngày 2026-12-14
        clock["mono"] += 10.0
        snap = st.tick()
        ac.tick(
            now_mono=clock["mono"],
            delta=snap["delta"],
            is_counting=True,
            fail_open=False,
            today_str=snap["today_str"],
        )
        assert st.quota_used_sec == 10
        assert ac.get_group_used_sec("games") == 10
        st.persist_state()
        ac.persist_state()

        # Trẻ chỉnh lùi ngày Windows về hôm qua (2026-12-13) khi đang chạy
        clock["wall"] = datetime(2026, 12, 13, 15, 0, 0, tzinfo=TZ_UTC7)
        clock["mono"] += 5.0
        snap2 = st.tick()
        ac.tick(
            now_mono=clock["mono"],
            delta=snap2["delta"],
            is_counting=True,
            fail_open=False,
            today_str=snap2["today_str"],
        )
        assert st.quota_date == "2026-12-14"
        assert st.quota_used_sec == 15
        assert ac.quota_date == "2026-12-14"
        assert ac.get_group_used_sec("games") == 15

        # Giả lập khởi động lại máy khi đồng hồ Windows vẫn đang bị chỉnh lùi về 2026-12-13
        st.stop()
        ac.stop()
        st_reboot = ScreenTimeEnforcer(
            storage=storage,
            policy_dict=policy,
            dry_run=True,
            monotonic_fn=lambda: 50.0,
            wall_time_fn=lambda: clock["wall"],
            idle_sec_fn=lambda: 0.0,
            is_locked_fn=lambda: False,
            lock_workstation_fn=lambda: True,
        )
        ac_reboot = AppController(
            storage=storage,
            policy_dict=policy,
            dry_run=True,
            monotonic_fn=lambda: 50.0,
            wall_time_fn=lambda: clock["wall"],
            process_iter_fn=lambda: [],
        )
        assert st_reboot.quota_date == "2026-12-14"
        assert st_reboot.quota_used_sec == 15
        assert ac_reboot.quota_date == "2026-12-14"
        assert ac_reboot.get_group_used_sec("games") == 15
    finally:
        storage.close()


def test_03_dns_event_dedup_prunes_expired_entries_for_bounded_ram(tmp_path: Path) -> None:
    """Bộ đệm chống trùng sự kiện DNS tự dọn mục hết hạn để không phình RAM vô hạn."""
    storage = LocalStorage(db_path=tmp_path / "dns_dedup.db")
    try:
        mono = [100.0]
        proxy = LocalDnsProxy(
            storage=storage,
            host="127.0.0.1",
            port=0,
            dedup_window_sec=5.0,
            monotonic_fn=lambda: mono[0],
            wall_time_fn=lambda: 1790000000,
        )
        # Bơm 520 tên miền độc nhất ở thời điểm t=100s
        for i in range(520):
            proxy._event_dedup[("domain_query", f"site{i}.example")] = 100.0

        # Nhảy tới t=200s (> 60s) và ghi thêm 1 sự kiện mới -> kích hoạt dọn toàn bộ mục cũ
        mono[0] = 200.0
        proxy._record_event("domain_query", "fresh-domain.org")
        assert len(proxy._event_dedup) <= 2
        assert ("domain_query", "fresh-domain.org") in proxy._event_dedup
    finally:
        storage.close()
