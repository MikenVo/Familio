r"""
Bộ kiểm thử tự động cho module đếm thời gian sử dụng và khóa màn hình (agent.enforcer.screentime).
Tất cả kịch bản chạy hoàn toàn trên cơ sở dữ liệu SQLite tạm (TemporaryDirectory) kết hợp
Dependency Injection cho đồng hồ và trạng thái hệ thống, không dùng time.sleep() và tuyệt đối
không ghi dữ liệu test vào C:\ProgramData\Familio\ogk_agent.db.
"""

from datetime import datetime, timedelta
from pathlib import Path
import sqlite3
import tempfile
import unittest
from typing import Any

from agent.enforcer import (
    DEFAULT_TMP_TEST_DIR,
    FAIL_OPEN_THRESHOLD_SEC,
    ScreenTimeEnforcer,
    SystemAudioController,
    build_default_schedule_7x48,
    get_idle_duration_sec,
    get_schedule_slot,
    is_workstation_locked,
    validate_test_lock_min,
)
from agent.enforcer.screentime import _run_cli as run_screentime_cli
from agent.storage import LocalStorage, compute_policy_hmac
from agent.storage.db import TZ_UTC7


class FakeEnvironment:
    """Bộ giả lập đồng hồ Monotonic, Wall Clock (UTC+7), Idle, Lock để kiểm thử tức thì."""

    def __init__(
        self,
        start_mono: float = 1000.0,
        start_wall: datetime | None = None,
    ) -> None:
        self.mono: float = float(start_mono)
        self.wall: datetime = start_wall or datetime(
            2026, 11, 26, 14, 0, 0, tzinfo=TZ_UTC7
        )
        self.idle_sec: float = 0.0
        self.is_locked: bool = False
        self.lock_call_count: int = 0
        self.warnings_received: list[tuple[int, int]] = []
        self.locks_received: list[str] = []

    def advance(self, seconds: float, advance_wall: bool = True) -> None:
        """Tăng đồng hồ monotonic (và tùy chọn tăng đồng hồ hệ thống) thêm `seconds` giây."""
        self.mono += float(seconds)
        if advance_wall:
            self.wall += timedelta(seconds=float(seconds))

    def step_ticks(
        self,
        enforcer: ScreenTimeEnforcer,
        total_seconds: int,
        step_sec: int = 10,
    ) -> dict[str, Any]:
        """Mô phỏng chạy liên tiếp các nhịp kiểm tra với bước nhảy <= max_delta_sec."""
        remaining = int(total_seconds)
        last_snap: dict[str, Any] = {}
        while remaining > 0:
            chunk = min(step_sec, remaining)
            self.advance(chunk)
            last_snap = enforcer.tick()
            remaining -= chunk
        return last_snap

    def lock_workstation(self) -> bool:
        """Hàm giả lập LockWorkStation() ghi nhận số lần gọi khóa màn hình."""
        self.lock_call_count += 1
        return True

    def on_warning(self, threshold_sec: int, remaining_sec: int) -> None:
        self.warnings_received.append((threshold_sec, remaining_sec))

    def on_lock(self, reason: str) -> None:
        self.locks_received.append(reason)


class TestScreenTimeEnforcer(unittest.TestCase):
    """Kiểm thử toàn diện 6 kịch bản cốt lõi và các hàm tiện ích của ScreenTimeEnforcer."""

    def setUp(self) -> None:
        DEFAULT_TMP_TEST_DIR.mkdir(parents=True, exist_ok=True)
        self.temp_dir = tempfile.TemporaryDirectory(dir=str(DEFAULT_TMP_TEST_DIR))
        self.db_path = Path(self.temp_dir.name) / "test_screentime.db"
        self.storage = LocalStorage(db_path=self.db_path)
        self.policy_secret = (
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        )
        self.default_policy: dict[str, Any] = {
            "policy_id": 201,
            "child_id": 5,
            "policy_version": 1,
            "daily_quota_min": 20,  # 1200 giây
            "grace_period_sec": 60,
            "idle_timeout_sec": 300,
            "schedule_7x48": build_default_schedule_7x48(1),
        }

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _create_enforcer(
        self,
        env: FakeEnvironment,
        policy: dict[str, Any] | None = None,
        storage: LocalStorage | None = None,
        dry_run: bool = False,
        persist_interval_sec: float = 30.0,
    ) -> ScreenTimeEnforcer:
        return ScreenTimeEnforcer(
            storage=storage or self.storage,
            policy_dict=policy if policy is not None else self.default_policy,
            tick_interval=1.0,
            max_delta_sec=15.0,
            persist_interval_sec=persist_interval_sec,
            dry_run=dry_run,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            idle_sec_fn=lambda: env.idle_sec,
            is_locked_fn=lambda: env.is_locked,
            lock_workstation_fn=env.lock_workstation,
            on_warning=env.on_warning,
            on_lock=env.on_lock,
        )

    def test_1_clock_rollback_does_not_affect_quota(self) -> None:
        """
        Kịch bản 1 — Chỉnh lùi đồng hồ hệ thống:
        wall_time bị chỉnh lùi 2 tiếng trong cùng ngày nhưng monotonic vẫn tiến bình thường ->
        quota_used_sec vẫn tăng chính xác theo delta, trẻ không thể ăn gian giờ.
        """
        env = FakeEnvironment(
            start_mono=500.0,
            start_wall=datetime(2026, 11, 26, 16, 0, 0, tzinfo=TZ_UTC7),
        )
        enforcer = self._create_enforcer(env)

        # Dùng máy bình thường trong 30 giây (3 nhịp x 10s)
        env.step_ticks(enforcer, total_seconds=30, step_sec=10)
        self.assertEqual(enforcer.quota_used_sec, 30)

        # Trẻ chỉnh lùi đồng hồ Windows xuống 2 tiếng (từ 16:00:30 về 14:00:30),
        # nhưng đồng hồ monotonic vẫn tiến thêm 10 giây
        env.wall -= timedelta(hours=2)
        env.advance(10.0, advance_wall=False)
        snap = enforcer.tick()

        self.assertEqual(snap["delta"], 10.0)
        self.assertEqual(snap["effective_delta"], 10.0)
        self.assertEqual(enforcer.quota_used_sec, 40)

        # Tiếp tục dùng thêm 20 giây nữa sau khi chỉnh lùi giờ
        env.step_ticks(enforcer, total_seconds=20, step_sec=10)
        self.assertEqual(enforcer.quota_used_sec, 60)

    def test_2_sleep_hibernate_jump_is_ignored(self) -> None:
        """
        Kịch bản 2 — Ngủ đông (Sleep/Hibernate):
        monotonic nhảy vọt +3600s trong 1 nhịp (> max_delta_sec = 15s) ->
        hệ thống nhận diện máy vừa thức dậy từ Sleep/Hibernate và bỏ qua không cộng oan vào quota_used_sec.
        """
        env = FakeEnvironment(start_mono=1000.0)
        enforcer = self._create_enforcer(env)

        # Sử dụng máy 25 giây trước khi gập máy đi ngủ
        env.step_ticks(enforcer, total_seconds=25, step_sec=5)
        self.assertEqual(enforcer.quota_used_sec, 25)

        # Máy ngủ đông 1 tiếng (+3600 giây) trong 1 nhịp kiểm tra
        env.advance(3600.0)
        snap_wake = enforcer.tick()

        self.assertTrue(snap_wake["is_sleep_jump"])
        self.assertEqual(snap_wake["delta"], 3600.0)
        self.assertEqual(snap_wake["effective_delta"], 0.0)
        self.assertEqual(snap_wake["status"], "SLEEP_SKIPPED")
        self.assertEqual(enforcer.quota_used_sec, 25)

        # Sau khi thức dậy, nhịp tiếp theo (+5 giây) phải được cộng lại bình thường
        env.advance(5.0)
        snap_after = enforcer.tick()
        self.assertFalse(snap_after["is_sleep_jump"])
        self.assertEqual(snap_after["effective_delta"], 5.0)
        self.assertEqual(enforcer.quota_used_sec, 30)

    def test_3_idle_and_workstation_locked_pause_accumulation(self) -> None:
        """
        Kịch bản 3 — Idle >= 5 phút (300s) & Khóa màn hình:
        Khi idle_sec >= 300 hoặc is_locked == True, delta không được cộng vào quota_used_sec
        (nhưng prev_mono vẫn được cập nhật); khi thao tác trở lại thì cộng tiếp bình thường.
        """
        env = FakeEnvironment(start_mono=2000.0)
        enforcer = self._create_enforcer(env)

        # Đang thao tác bình thường (idle < 300s): cộng 20s
        env.idle_sec = 120.0
        env.step_ticks(enforcer, total_seconds=20, step_sec=10)
        self.assertEqual(enforcer.quota_used_sec, 20)

        # Trẻ rời máy không thao tác phím/chuột đạt ngưỡng 300 giây
        env.idle_sec = 300.0
        snap_idle_1 = env.step_ticks(enforcer, total_seconds=30, step_sec=10)
        self.assertEqual(snap_idle_1["status"], "IDLE")
        self.assertEqual(snap_idle_1["effective_delta"], 0.0)
        self.assertEqual(enforcer.quota_used_sec, 20)

        # Idle tăng lên 450 giây: vẫn không cộng delta
        env.idle_sec = 450.0
        env.step_ticks(enforcer, total_seconds=20, step_sec=10)
        self.assertEqual(enforcer.quota_used_sec, 20)

        # Trẻ quay lại di chuột (idle_sec về 0), nhưng khóa màn hình Windows (Win+L)
        env.idle_sec = 0.0
        env.is_locked = True
        snap_locked = env.step_ticks(enforcer, total_seconds=40, step_sec=10)
        self.assertEqual(snap_locked["status"], "LOCKED")
        self.assertEqual(snap_locked["effective_delta"], 0.0)
        self.assertEqual(enforcer.quota_used_sec, 20)

        # Mở khóa màn hình và thao tác trở lại -> cộng tiếp chính xác 15s (không bị cộng bù thời gian khóa)
        env.is_locked = False
        env.idle_sec = 1.5
        snap_active = env.step_ticks(enforcer, total_seconds=15, step_sec=5)
        self.assertEqual(snap_active["status"], "ACTIVE")
        self.assertEqual(enforcer.quota_used_sec, 35)

    def test_4_reboot_persistence_same_day_and_new_day_reset(self) -> None:
        """
        Kịch bản 4 — Reboot máy và lưu trữ bền vững trong SQLite sync_state:
        - Khởi tạo instance ScreenTimeEnforcer mới trên cùng file SQLite trong cùng ngày ->
          nạp lại đúng quota_used_sec đã lưu trước đó.
        - Khi bước sang ngày mới (YYYY-MM-DD theo UTC+7) -> tự động reset quota_used_sec về 0.
        """
        env = FakeEnvironment(
            start_mono=3000.0,
            start_wall=datetime(2026, 11, 26, 18, 0, 0, tzinfo=TZ_UTC7),
        )
        enforcer_before_reboot = self._create_enforcer(env, persist_interval_sec=30.0)

        # Dùng máy 30 giây (đúng mốc persist_interval_sec = 30s nên tự động lưu định kỳ vào SQLite)
        env.step_ticks(enforcer_before_reboot, total_seconds=30, step_sec=15)
        self.assertEqual(enforcer_before_reboot.quota_used_sec, 30)
        self.assertEqual(self.storage.get_sync_state()["quota_used_sec"], 30)

        # Dùng thêm 25 giây nữa rồi dừng service để reboot (lưu ngay 55s vào SQLite)
        env.step_ticks(enforcer_before_reboot, total_seconds=25, step_sec=10)
        enforcer_before_reboot.stop()
        self.assertEqual(self.storage.get_sync_state()["quota_used_sec"], 55)

        # Giả lập máy khởi động lại (monotonic reset về 10.0) trong CÙNG NGÀY 2026-11-26
        env.mono = 10.0
        env.wall = datetime(2026, 11, 26, 18, 5, 0, tzinfo=TZ_UTC7)
        enforcer_after_reboot = self._create_enforcer(env)

        self.assertEqual(enforcer_after_reboot.quota_date, "2026-11-26")
        self.assertEqual(enforcer_after_reboot.quota_used_sec, 55)

        # Dùng tiếp 25 giây sau khi reboot -> tổng cộng phải là 80 giây
        env.step_ticks(enforcer_after_reboot, total_seconds=25, step_sec=5)
        self.assertEqual(enforcer_after_reboot.quota_used_sec, 80)
        enforcer_after_reboot.stop()

        # Giả lập mở máy vào NGÀY HÔM SAU (2026-11-27 theo UTC+7) -> tự động reset về 0
        env.mono = 50.0
        env.wall = datetime(2026, 11, 27, 7, 30, 0, tzinfo=TZ_UTC7)
        enforcer_next_day = self._create_enforcer(env)

        self.assertEqual(enforcer_next_day.quota_date, "2026-11-27")
        self.assertEqual(enforcer_next_day.quota_used_sec, 0)
        self.assertEqual(self.storage.get_sync_state()["quota_date"], "2026-11-27")
        self.assertEqual(self.storage.get_sync_state()["quota_used_sec"], 0)

    def test_5_quota_warnings_grace_period_and_workstation_lock(self) -> None:
        """
        Kịch bản 5 — Cảnh báo 10/5/1 phút, 60s ân hạn & Khóa máy:
        - Ghi đủ 3 sự kiện quota_warning ở mốc còn 600s, 300s, 60s (không ghi trùng lặp).
        - Khi chạm hạn mức ngày, đếm ngược đủ 60 giây ân hạn bằng monotonic clock rồi mới
          gọi khóa màn hình, lưu sync_state và ghi sự kiện locked vào event_queue.
        """
        env = FakeEnvironment(start_mono=5000.0)
        # Hạn mức 20 phút = 1200 giây; các mốc cảnh báo sẽ rơi vào quota_used_sec = 600s, 900s, 1140s
        enforcer = self._create_enforcer(env, policy=self.default_policy)

        # 1. Chạy tới 590s (còn 610s) -> chưa có cảnh báo nào
        env.step_ticks(enforcer, total_seconds=590, step_sec=10)
        self.assertEqual(len(env.warnings_received), 0)

        # 2. Chạy thêm 10s -> quota_used = 600s (còn đúng 600s = 10 phút) -> phát cảnh báo 600s
        env.step_ticks(enforcer, total_seconds=10, step_sec=10)
        self.assertEqual(enforcer.remaining_sec, 600)
        self.assertEqual(env.warnings_received, [(600, 600)])

        # Chạy tiếp 290s (tới 890s, còn 310s) -> không phát trùng cảnh báo 600s
        env.step_ticks(enforcer, total_seconds=290, step_sec=10)
        self.assertEqual(len(env.warnings_received), 1)

        # 3. Chạy thêm 10s -> quota_used = 900s (còn đúng 300s = 5 phút) -> phát cảnh báo 300s
        env.step_ticks(enforcer, total_seconds=10, step_sec=10)
        self.assertEqual(enforcer.remaining_sec, 300)
        self.assertEqual(env.warnings_received, [(600, 600), (300, 300)])

        # 4. Chạy thêm 240s -> quota_used = 1140s (còn đúng 60s = 1 phút) -> phát cảnh báo 60s
        env.step_ticks(enforcer, total_seconds=240, step_sec=10)
        self.assertEqual(enforcer.remaining_sec, 60)
        self.assertEqual(
            env.warnings_received,
            [(600, 600), (300, 300), (60, 60)],
        )

        # 5. Chạy thêm 60s -> quota_used = 1200s (hết sạch quota) -> bắt đầu 60s ân hạn, CHƯA khóa ngay
        snap_quota_hit = env.step_ticks(enforcer, total_seconds=60, step_sec=10)
        self.assertEqual(enforcer.quota_used_sec, 1200)
        self.assertEqual(snap_quota_hit["status"], "GRACE_PERIOD")
        self.assertTrue(enforcer.in_grace_period)
        self.assertEqual(snap_quota_hit["grace_remaining_sec"], 60.0)
        self.assertEqual(env.lock_call_count, 0)

        # 6. Đếm ngược 59 giây ân hạn -> vẫn ở GRACE_PERIOD, chưa khóa máy
        snap_grace_59 = env.step_ticks(enforcer, total_seconds=59, step_sec=10)
        self.assertEqual(snap_grace_59["status"], "GRACE_PERIOD")
        self.assertAlmostEqual(snap_grace_59["grace_remaining_sec"], 1.0)
        self.assertEqual(env.lock_call_count, 0)

        # 7. Giây thứ 60 của thời gian ân hạn -> Khóa màn hình, lưu sync_state và ghi sự kiện locked
        snap_locked = env.step_ticks(enforcer, total_seconds=1, step_sec=1)
        self.assertEqual(snap_locked["status"], "LOCKED")
        self.assertTrue(snap_locked["locked_triggered"])
        self.assertEqual(env.lock_call_count, 1)
        self.assertEqual(env.locks_received, ["quota_exceeded"])

        # Kiểm tra hàng đợi sự kiện trong SQLite: đúng 3 sự kiện quota_warning + 1 sự kiện locked
        batch = self.storage.get_unsynced_batch()
        self.assertIsNotNone(batch)
        assert batch is not None
        _batch_key, events = batch
        self.assertEqual(len(events), 4)
        self.assertEqual(
            [ev["type"] for ev in events],
            ["quota_warning", "quota_warning", "quota_warning", "locked"],
        )
        self.assertEqual(
            [ev["subject"] for ev in events],
            [
                "quota_remaining_600s",
                "quota_remaining_300s",
                "quota_remaining_60s",
                "workstation",
            ],
        )

    def test_6_schedule_7x48_and_fail_open_4_days_recovery(self) -> None:
        """
        Kịch bản 6 — Lịch tuần 7x48 & Cơ chế Fail-open 4 ngày:
        - Rơi vào khung giờ 0 trong schedule_7x48 -> đếm 60s ân hạn rồi khóa máy.
        - Khi last_server_contact_ts quá 4 ngày (> 345,600s) -> bật fail_open_active = True
          và tạm ngưng cưỡng chế khóa máy dù ngoài lịch hay hết quota.
        - Khi có kết nối lại (fail_open_active về False) và quota đã vượt hạn mức ->
          KHÔNG khóa ngay lập tức mà cấp lại đủ 60s ân hạn mới trước khi khóa.
        """
        # Tạo ma trận lịch tuần mở toàn bộ, chỉ cấm khung giờ 14:00-14:29 ngày Thứ Năm (weekday=3, slot=28)
        schedule = build_default_schedule_7x48(1)
        schedule[3][28] = 0

        policy = {
            **self.default_policy,
            "daily_quota_min": 60,  # 3600s
            "grace_period_sec": 60,
            "schedule_7x48": schedule,
        }

        # Thời điểm bắt đầu: Thứ Năm 2026-11-26 14:00:00 UTC+7 (weekday=3, slot=28 -> khung giờ cấm)
        start_wall = datetime(2026, 11, 26, 14, 0, 0, tzinfo=TZ_UTC7)
        env = FakeEnvironment(start_mono=10000.0, start_wall=start_wall)

        # Đặt last_server_contact_ts vừa mới liên lạc (chưa quá 4 ngày)
        now_ts = int(start_wall.timestamp())
        self.storage.update_sync_state(last_server_contact_ts=now_ts - 60)

        enforcer = self._create_enforcer(env, policy=policy)

        # Nhịp đầu tiên trong khung giờ cấm (slot=28 == 0) -> kích hoạt 60s ân hạn
        env.advance(1.0)
        snap1 = enforcer.tick()
        self.assertEqual((snap1["weekday"], snap1["slot"]), (3, 28))
        self.assertEqual(snap1["status"], "GRACE_PERIOD")
        self.assertEqual(env.lock_call_count, 0)

        # Sau 60s ân hạn trong khung giờ cấm -> khóa máy
        snap_sched_lock = env.step_ticks(enforcer, total_seconds=60, step_sec=10)
        self.assertEqual(snap_sched_lock["status"], "LOCKED")
        self.assertEqual(env.lock_call_count, 1)
        self.assertEqual(env.locks_received[-1], "schedule_restricted")

        # Giả lập mất kết nối Server quá 4 ngày (> 345,600 giây) VÀ trẻ đã dùng vượt hạn mức ngày (3700s > 3600s)
        enforcer.quota_used_sec = 3700
        current_ts = int(env.wall.timestamp())
        self.storage.update_sync_state(
            last_server_contact_ts=current_ts - FAIL_OPEN_THRESHOLD_SEC - 100
        )

        # Dù đang ở khung giờ cấm VÀ vượt quota, Fail-Open vẫn tạm ngưng khóa máy
        snap_fail_open = env.step_ticks(enforcer, total_seconds=120, step_sec=10)
        self.assertTrue(enforcer.fail_open_active)
        self.assertEqual(snap_fail_open["status"], "FAIL_OPEN")
        self.assertTrue(self.storage.get_sync_state()["fail_open_active"])
        self.assertEqual(env.lock_call_count, 1)  # Không tăng số lần khóa

        # Chuyển sang khung giờ cho phép (14:35 -> slot=29 == 1) và có kết nối Server trở lại
        env.wall = datetime(2026, 11, 26, 14, 35, 0, tzinfo=TZ_UTC7)
        reconnected_ts = int(env.wall.timestamp())
        self.storage.update_sync_state(last_server_contact_ts=reconnected_ts)

        # Nhịp đầu tiên ngay khi có mạng lại: fail_open_active về False;
        # Vì quota_used_sec (3820s) >= daily_quota_sec (3600s), hệ thống KHÔNG khóa ngay mà bật 60s ân hạn
        env.advance(1.0)
        snap_recovered = enforcer.tick()
        self.assertFalse(enforcer.fail_open_active)
        self.assertFalse(self.storage.get_sync_state()["fail_open_active"])
        self.assertEqual(snap_recovered["status"], "GRACE_PERIOD")
        self.assertEqual(snap_recovered["grace_remaining_sec"], 60.0)
        self.assertEqual(env.lock_call_count, 1)

        # Sau 30s ân hạn vẫn chưa khóa
        snap_half_grace = env.step_ticks(enforcer, total_seconds=30, step_sec=10)
        self.assertEqual(snap_half_grace["status"], "GRACE_PERIOD")
        self.assertAlmostEqual(snap_half_grace["grace_remaining_sec"], 30.0)
        self.assertEqual(env.lock_call_count, 1)

        # Đủ 60s ân hạn sau khi có mạng lại -> thực hiện khóa màn hình
        snap_final_lock = env.step_ticks(enforcer, total_seconds=30, step_sec=10)
        self.assertEqual(snap_final_lock["status"], "LOCKED")
        self.assertTrue(snap_final_lock["locked_triggered"])
        self.assertEqual(env.lock_call_count, 2)

    def test_7_policy_cache_loading_and_windows_api_helpers(self) -> None:
        """
        Kiểm tra:
        - ScreenTimeEnforcer ưu tiên nạp cấu hình từ bảng policy_cache của LocalStorage.
        - Chế độ dry_run=True không gọi hàm LockWorkStation() thật.
        - Các hàm get_idle_duration_sec(), is_workstation_locked(), get_schedule_slot() hoạt động ổn định.
        """
        db_policy = {
            "policy_id": 999,
            "child_id": 7,
            "policy_version": 3,
            "updated_at": 1795538000,
            "daily_quota_min": {"weekday": 45, "weekend": 90},
            "grace_period_sec": 30,
            "idle_timeout_sec": 180,
            "weekly_schedule": build_default_schedule_7x48(1),
        }
        sig = compute_policy_hmac(db_policy, self.policy_secret)
        self.storage.save_policy(db_policy, sig, self.policy_secret)

        env = FakeEnvironment(
            start_mono=100.0,
            start_wall=datetime(2026, 11, 26, 9, 15, 0, tzinfo=TZ_UTC7),  # Thứ Năm (weekday)
        )
        enforcer = self._create_enforcer(env, policy=None, dry_run=True)

        self.assertEqual(enforcer.policy_id, 999)
        self.assertEqual(enforcer.daily_quota_min, 45)
        self.assertEqual(enforcer.grace_period_sec, 30)
        self.assertEqual(enforcer.idle_timeout_sec, 180)

        # Khi sang Chủ Nhật (weekend), daily_quota_min tự động chuyển sang 90 phút
        env.wall = datetime(2026, 11, 29, 9, 15, 0, tzinfo=TZ_UTC7)
        self.assertEqual(enforcer.daily_quota_min, 90)
        env.advance(1.0)
        enforcer.tick()  # Thực hiện bước chuyển sang ngày mới (2026-11-29)

        # Kiểm tra dry_run=True: dù hết quota và hết 30s ân hạn vẫn không gọi lock_workstation_fn
        enforcer.quota_used_sec = 90 * 60
        env.advance(1.0)
        enforcer.tick()  # Bắt đầu 30s ân hạn
        snap = env.step_ticks(enforcer, total_seconds=30, step_sec=10)
        self.assertEqual(snap["status"], "LOCKED")
        self.assertTrue(snap["locked_triggered"])
        self.assertEqual(env.lock_call_count, 0)

        # Kiểm tra hàm hệ thống Windows API và get_schedule_slot
        idle_val = get_idle_duration_sec()
        self.assertIsInstance(idle_val, float)
        self.assertGreaterEqual(idle_val, 0.0)

        locked_val = is_workstation_locked()
        self.assertIsInstance(locked_val, bool)

        weekday, slot = get_schedule_slot(
            datetime(2026, 11, 26, 23, 45, 0, tzinfo=TZ_UTC7)
        )
        self.assertEqual((weekday, slot), (3, 47))

    def test_8_relock_and_debounce_blocks_unlock_attempts(self) -> None:
        """
        Kịch bản 8 — Re-lock chống đăng nhập lại & Debounce 1.5s:
        - Khi máy đã vào trạng thái khóa (lock_active == True), giả lập người dùng mở khóa
          màn hình (is_locked_fn chuyển sang False) -> gọi on_lock & lock_workstation_fn ngay lập tức
          và ghi sự kiện 'unlock_attempt_blocked' vào event_queue.
        - Trong vòng 1.5s tiếp theo (ví dụ ở +0.5s, +1.0s), debounce ngăn spam gọi lại.
        - Đúng mốc >= 1.5s, nếu màn hình vẫn mở (is_locked == False) -> gọi Re-lock lần tiếp theo.
        """
        env = FakeEnvironment(start_mono=1000.0)
        policy = {
            **self.default_policy,
            "daily_quota_min": 0.5,  # 30 giây
            "grace_period_sec": 10,
        }
        enforcer = ScreenTimeEnforcer(
            storage=self.storage,
            policy_dict=policy,
            tick_interval=1.0,
            lock_duration_sec=60.0,
            relock_check_interval_sec=0.5,
            relock_cooldown_sec=1.5,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            idle_sec_fn=lambda: env.idle_sec,
            is_locked_fn=lambda: env.is_locked,
            lock_workstation_fn=env.lock_workstation,
            on_warning=env.on_warning,
            on_lock=env.on_lock,
        )

        # Dùng hết 30s quota -> qua 10s ân hạn -> vào trạng thái khóa lần đầu
        env.step_ticks(enforcer, total_seconds=30, step_sec=10)
        snap_locked = env.step_ticks(enforcer, total_seconds=10, step_sec=5)
        self.assertTrue(snap_locked["lock_active"])
        self.assertEqual(snap_locked["lock_remaining_sec"], 60.0)
        self.assertEqual(env.lock_call_count, 1)
        self.assertEqual(len(env.locks_received), 1)
        env.is_locked = True  # Windows đã chuyển sang màn hình khóa

        # Trẻ vừa nhập mã PIN mở khóa màn hình ở nhịp +0.5s (is_locked chuyển sang False)
        env.is_locked = False
        env.advance(0.5)
        snap_relock_1 = enforcer.tick()
        self.assertTrue(snap_relock_1["relock_triggered"])
        self.assertEqual(snap_relock_1["relock_count"], 1)
        self.assertEqual(env.lock_call_count, 2)
        self.assertEqual(len(env.locks_received), 2)

        # Trong vòng 1.5s tiếp theo (+0.5s và +1.0s), dù is_locked vẫn False nhưng debounce chặn spam
        env.advance(0.5)
        snap_debounce_1 = enforcer.tick()
        self.assertFalse(snap_debounce_1["relock_triggered"])
        self.assertEqual(env.lock_call_count, 2)

        env.advance(0.5)
        snap_debounce_2 = enforcer.tick()
        self.assertFalse(snap_debounce_2["relock_triggered"])
        self.assertEqual(env.lock_call_count, 2)

        # Đủ 1.5s kể từ lần Re-lock đầu tiên (+0.5s nữa -> tổng 1.5s) và is_locked vẫn False -> Re-lock lần 2!
        env.advance(0.5)
        snap_relock_2 = enforcer.tick()
        self.assertTrue(snap_relock_2["relock_triggered"])
        self.assertEqual(snap_relock_2["relock_count"], 2)
        self.assertEqual(env.lock_call_count, 3)
        self.assertEqual(len(env.locks_received), 3)

        # Kiểm tra sự kiện unlock_attempt_blocked trong event_queue
        batch = self.storage.get_unsynced_batch()
        assert batch is not None
        _key, events = batch
        relock_events = [
            e for e in events if e["type"] == "unlock_attempt_blocked"
        ]
        self.assertEqual(len(relock_events), 2)
        self.assertIn("reason=quota_exceeded", relock_events[0]["subject"])

    def test_9_standard_contract_mode_persists_across_reboot_and_unlocks_on_new_day_or_fail_open(
        self,
    ) -> None:
        """
        Kịch bản 9 — Chế độ Chuẩn Đồ án (Hợp đồng 1, lock_duration_sec=None):
        - Khi hết quota ngày, máy duy trì Re-lock qua các nhịp lặp và qua cả Reboot trong cùng ngày.
        - Chỉ tự động mở khóa và reset khi wall_time bước sang ngày mới (YYYY-MM-DD)
          hoặc khi kích hoạt Fail-Open (> 4 ngày mất mạng).
        """
        env = FakeEnvironment(
            start_mono=2000.0,
            start_wall=datetime(2026, 11, 27, 20, 0, 0, tzinfo=TZ_UTC7),
        )
        policy = {
            **self.default_policy,
            "daily_quota_min": 1,  # 60s
            "grace_period_sec": 10,
        }
        enforcer = self._create_enforcer(env, policy=policy)

        # Dùng hết 60s + 10s ân hạn -> khóa màn hình ở chế độ Chuẩn Đồ án
        env.step_ticks(enforcer, total_seconds=60, step_sec=10)
        snap_locked = env.step_ticks(enforcer, total_seconds=10, step_sec=5)
        self.assertTrue(snap_locked["lock_active"])
        self.assertEqual(env.lock_call_count, 1)
        enforcer.stop()

        # Giả lập trẻ Reboot máy trong CÙNG NGÀY (2026-11-27 20:15:00) và mở màn hình (is_locked=False)
        env.mono = 50.0
        env.wall = datetime(2026, 11, 27, 20, 15, 0, tzinfo=TZ_UTC7)
        env.is_locked = False
        enforcer_rebooted = self._create_enforcer(env, policy=policy)

        # Phải khôi phục ngay trạng thái lock_active=True mà KHÔNG cấp lại ân hạn
        self.assertTrue(enforcer_rebooted.lock_active)
        self.assertFalse(enforcer_rebooted.in_grace_period)

        # Nhịp đầu tiên sau Reboot phát hiện màn hình mở -> gọi Re-lock ngay lập tức
        env.advance(0.5)
        snap_after_reboot = enforcer_rebooted.tick()
        self.assertEqual(snap_after_reboot["status"], "LOCKED")
        self.assertTrue(snap_after_reboot["relock_triggered"])
        self.assertEqual(env.lock_call_count, 2)

        # Bước sang ngày mới (2026-11-28 07:00:00 UTC+7) -> tự động mở khóa và reset quota_used_sec = 0
        env.wall = datetime(2026, 11, 28, 7, 0, 0, tzinfo=TZ_UTC7)
        env.advance(1.0, advance_wall=False)
        snap_new_day = enforcer_rebooted.tick()
        self.assertFalse(snap_new_day["lock_active"])
        self.assertTrue(snap_new_day["unlocked_triggered"])
        self.assertTrue(snap_new_day["cycle_reset_required"])
        self.assertEqual(enforcer_rebooted.quota_used_sec, 0)

    def test_10_legacy_sqlite_migration_and_cli_safety_valve(self) -> None:
        """
        Kịch bản 10 — Migration DB cũ & Van an toàn CLI (--lock-min):
        - Tạo một tệp SQLite theo schema cũ (bảng sync_state chỉ có 6 cột, chưa có lock_active,
          lock_remaining_sec, lock_reason) -> khởi tạo LocalStorage tự động ALTER TABLE thành công,
          giữ nguyên dữ liệu cũ và đọc/ghi từng phần chính xác.
        - Kiểm tra van an toàn: --lock-min > 5.0 hoặc <= 0 bị từ chối ngay với mã lỗi 2.
        """
        legacy_db_path = Path(self.temp_dir.name) / "legacy_schema.db"
        conn = sqlite3.connect(str(legacy_db_path))
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE sync_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        last_server_contact_ts INTEGER NOT NULL DEFAULT 0,
                        quota_date TEXT NOT NULL,
                        quota_used_sec INTEGER NOT NULL DEFAULT 0,
                        group_used_json TEXT NOT NULL DEFAULT '{}',
                        fail_open_active INTEGER NOT NULL DEFAULT 0
                    );
                    """
                )
                conn.execute(
                    """
                    INSERT INTO sync_state (
                        id, last_server_contact_ts, quota_date,
                        quota_used_sec, group_used_json, fail_open_active
                    ) VALUES (1, 1795000000, '2026-11-27', 450, '{"games":120}', 0);
                    """
                )
        finally:
            conn.close()

        # Mở DB cũ bằng LocalStorage mới -> tự động migration thêm 3 cột mà không mất dữ liệu cũ
        migrated_storage = LocalStorage(db_path=legacy_db_path)
        state = migrated_storage.get_sync_state()
        self.assertEqual(state["quota_used_sec"], 450)
        self.assertEqual(state["group_used_sec"], {"games": 120})
        self.assertFalse(state["lock_active"])
        self.assertEqual(state["lock_remaining_sec"], 0.0)
        self.assertEqual(state["lock_reason"], "")

        # Cập nhật riêng trạng thái khóa -> không làm mất quota_used_sec hay group_used_json
        migrated_storage.update_sync_state(
            lock_active=True,
            lock_remaining_sec=25.5,
            lock_reason="quota_exceeded",
        )
        updated = migrated_storage.get_sync_state()
        self.assertEqual(updated["quota_used_sec"], 450)
        self.assertEqual(updated["group_used_sec"], {"games": 120})
        self.assertTrue(updated["lock_active"])
        self.assertAlmostEqual(updated["lock_remaining_sec"], 25.5)
        self.assertEqual(updated["lock_reason"], "quota_exceeded")

        # Kiểm tra van an toàn validate_test_lock_min và CLI exit code = 2 khi truyền --lock-min 6
        self.assertEqual(validate_test_lock_min(0.5), 0.5)
        self.assertEqual(validate_test_lock_min(5.0), 5.0)
        with self.assertRaises(ValueError):
            validate_test_lock_min(6.0)
        with self.assertRaises(ValueError):
            validate_test_lock_min(0.0)
        with self.assertRaises(ValueError):
            validate_test_lock_min(-1.0)

        exit_code = run_screentime_cli(["--lock-min", "6"])
        self.assertEqual(exit_code, 2)

    def test_11_audio_mute_restore_and_reboot_preservation(self) -> None:
        """
        Kịch bản 11 — Mute & Khôi phục nguyên trạng âm thanh (SystemAudioController + SQLite):
        - Trường hợp A: Trước khi khóa loa đang mở (was_muted = False) -> vào khóa gửi VK_MEDIA_STOP
          và gọi set_mute(True) -> hết khóa gọi set_mute(False) bật lại loa.
        - Trường hợp B: Trước khi khóa loa vốn đã tắt (was_muted = True) -> vào khóa giữ set_mute(True)
          -> hết khóa giữ nguyên set_mute(True) (không tự bật loa lên).
        - Trường hợp C: Reboot giữa lúc đang khóa -> đọc was_muted_before_lock từ SQLite ->
          khi hết giờ khóa vẫn khôi phục đúng trạng thái loa gốc.
        """
        hw_muted = False
        media_stops: list[int] = []
        mute_calls: list[bool] = []

        def fake_send_stop() -> bool:
            media_stops.append(1)
            return True

        def fake_get_mute() -> bool:
            return hw_muted

        def fake_set_mute(val: bool) -> bool:
            nonlocal hw_muted
            hw_muted = bool(val)
            mute_calls.append(hw_muted)
            return True

        audio_ctrl = SystemAudioController(
            enabled=True,
            send_media_stop_fn=fake_send_stop,
            get_mute_fn=fake_get_mute,
            set_mute_fn=fake_set_mute,
        )

        env = FakeEnvironment(start_mono=1000.0)
        policy = {
            **self.default_policy,
            "daily_quota_min": 0.5,  # 30s
            "grace_period_sec": 5,
        }
        enforcer = ScreenTimeEnforcer(
            storage=self.storage,
            policy_dict=policy,
            tick_interval=1.0,
            lock_duration_sec=20.0,
            audio_controller=audio_ctrl,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            idle_sec_fn=lambda: env.idle_sec,
            is_locked_fn=lambda: env.is_locked,
            lock_workstation_fn=env.lock_workstation,
        )

        # --- Trường hợp A: Trước khi khóa loa đang mở (hw_muted = False) ---
        hw_muted = False
        env.step_ticks(enforcer, total_seconds=30, step_sec=10)
        snap_lock_a = env.step_ticks(enforcer, total_seconds=5, step_sec=5)
        self.assertTrue(snap_lock_a["lock_active"])
        self.assertFalse(snap_lock_a["was_muted_before_lock"])
        self.assertEqual(len(media_stops), 1)
        self.assertTrue(hw_muted)
        self.assertEqual(mute_calls[-1], True)
        self.assertFalse(self.storage.get_sync_state()["was_muted_before_lock"])

        # Hết 20s khóa -> tự mở khóa và khôi phục loa về False (bật lại loa)
        env.is_locked = True
        snap_unlock_a = env.step_ticks(enforcer, total_seconds=20, step_sec=5)
        self.assertFalse(snap_unlock_a["lock_active"])
        self.assertTrue(snap_unlock_a["unlocked_triggered"])
        self.assertFalse(hw_muted)
        self.assertEqual(mute_calls[-1], False)

        # --- Trường hợp B: Trước khi khóa loa vốn đã tắt (hw_muted = True) ---
        env.is_locked = False
        hw_muted = True
        env.step_ticks(enforcer, total_seconds=30, step_sec=10)
        snap_lock_b = env.step_ticks(enforcer, total_seconds=5, step_sec=5)
        self.assertTrue(snap_lock_b["lock_active"])
        self.assertTrue(snap_lock_b["was_muted_before_lock"])
        self.assertTrue(self.storage.get_sync_state()["was_muted_before_lock"])
        self.assertTrue(hw_muted)

        # Hết 20s khóa -> giữ nguyên trạng thái tắt tiếng (hw_muted = True), không tự bật loa
        env.is_locked = True
        snap_unlock_b = env.step_ticks(enforcer, total_seconds=20, step_sec=5)
        self.assertFalse(snap_unlock_b["lock_active"])
        self.assertTrue(hw_muted)
        self.assertEqual(mute_calls[-1], True)

        # --- Trường hợp C: Reboot máy giữa lúc đang khóa (trước lúc khóa loa đang mở False) ---
        env.is_locked = False
        hw_muted = False
        env.step_ticks(enforcer, total_seconds=30, step_sec=10)
        env.step_ticks(enforcer, total_seconds=5, step_sec=5)
        self.assertTrue(enforcer.lock_active)
        self.assertTrue(hw_muted)
        # Trôi qua 10s khóa (còn 10s), trẻ bấm Reboot máy
        env.is_locked = True
        env.step_ticks(enforcer, total_seconds=10, step_sec=5)
        enforcer.stop()

        self.assertTrue(self.storage.get_sync_state()["lock_active"])
        self.assertFalse(self.storage.get_sync_state()["was_muted_before_lock"])

        # Khởi tạo instance ScreenTimeEnforcer mới sau Reboot với bộ điều khiển âm thanh mới
        audio_after_reboot = SystemAudioController(
            enabled=True,
            send_media_stop_fn=fake_send_stop,
            get_mute_fn=fake_get_mute,
            set_mute_fn=fake_set_mute,
        )
        env.mono = 50.0
        enforcer_rebooted = ScreenTimeEnforcer(
            storage=self.storage,
            policy_dict=policy,
            tick_interval=1.0,
            lock_duration_sec=20.0,
            audio_controller=audio_after_reboot,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            idle_sec_fn=lambda: env.idle_sec,
            is_locked_fn=lambda: env.is_locked,
            lock_workstation_fn=env.lock_workstation,
        )
        self.assertTrue(enforcer_rebooted.lock_active)
        self.assertFalse(enforcer_rebooted.was_muted_before_lock)

        # Đếm nốt 10s khóa còn lại sau Reboot -> mở khóa và bật lại loa (hw_muted = False)
        snap_unlock_c = env.step_ticks(enforcer_rebooted, total_seconds=10, step_sec=5)
        self.assertFalse(snap_unlock_c["lock_active"])
        self.assertFalse(hw_muted)
        self.assertEqual(mute_calls[-1], False)


if __name__ == "__main__":
    unittest.main()
