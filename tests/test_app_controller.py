r"""
Bộ kiểm thử tự động cho module kiểm soát ứng dụng, hạn mức nhóm và bộ điều phối
kết hợp (agent.enforcer.app_controller).
Tất cả kịch bản sử dụng Dependency Injection hoàn toàn (FakeProcess, FakeClock,
TemporaryDirectory SQLite), không tắt tiến trình thật trên hệ điều hành, không dùng
time.sleep() thật và tuyệt đối không đụng tới C:\ProgramData\Familio\ogk_agent.db.
"""

from datetime import datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any
import unittest

import psutil

from agent.enforcer import (
    DEFAULT_TMP_TEST_DIR,
    FAIL_OPEN_THRESHOLD_SEC,
    AppController,
    EnforcerCoordinator,
    ExeHashCache,
    SystemAudioController,
    build_default_schedule_7x48,
    is_system_whitelisted,
)
from agent.enforcer.app_controller import _run_cli as run_app_controller_cli
from agent.storage import LocalStorage
from agent.storage.db import TZ_UTC7


class FakeProcess:
    """
    Đối tượng giả lập psutil.Process phục vụ Unit Test:
    - Hỗ trợ giả lập lỗi psutil.AccessDenied khi gọi exe() (mô phỏng ứng dụng UWP trong WindowsApps).
    - Hỗ trợ kiểm tra quy trình đóng êm terminate() hoặc ngoan cố buộc phải gọi kill().
    """

    def __init__(
        self,
        pid: int,
        name: str,
        exe_path: str | None = None,
        raise_access_denied_on_exe: bool = False,
        stubborn_on_terminate: bool = False,
    ) -> None:
        self.pid: int = int(pid)
        self._name: str = name
        self._exe_path: str | None = exe_path
        self.raise_access_denied_on_exe: bool = bool(raise_access_denied_on_exe)
        self.stubborn_on_terminate: bool = bool(stubborn_on_terminate)

        self.alive: bool = True
        self.terminate_called: int = 0
        self.kill_called: int = 0

    def name(self) -> str:
        if not self.alive:
            raise psutil.NoSuchProcess(self.pid)
        return self._name

    def exe(self) -> str | None:
        if not self.alive:
            raise psutil.NoSuchProcess(self.pid)
        if self.raise_access_denied_on_exe:
            raise psutil.AccessDenied(self.pid, self._name)
        return self._exe_path

    def is_running(self) -> bool:
        return self.alive

    def terminate(self) -> None:
        if not self.alive:
            raise psutil.NoSuchProcess(self.pid)
        self.terminate_called += 1
        if not self.stubborn_on_terminate:
            self.alive = False

    def kill(self) -> None:
        if not self.alive:
            raise psutil.NoSuchProcess(self.pid)
        self.kill_called += 1
        self.alive = False


class FakeAppEnv:
    """Môi trường giả lập đồng hồ Monotonic, Wall Clock (UTC+7), Idle, Lock và danh sách tiến trình."""

    def __init__(
        self,
        start_mono: float = 1000.0,
        start_wall: datetime | None = None,
    ) -> None:
        self.mono: float = float(start_mono)
        self.wall: datetime = start_wall or datetime(
            2026, 11, 27, 9, 0, 0, tzinfo=TZ_UTC7
        )
        self.idle_sec: float = 0.0
        self.is_locked: bool = False
        self.lock_calls: int = 0
        self.processes: list[FakeProcess] = []
        self.process_iter_calls: int = 0

        self.blocked_events: list[dict[str, Any]] = []
        self.group_warnings: list[tuple[str, int, int, int]] = []
        self.app_starts: list[dict[str, Any]] = []
        self.app_stops: list[dict[str, Any]] = []

    @property
    def today_str(self) -> str:
        return self.wall.strftime("%Y-%m-%d")

    def advance(self, seconds: float, advance_wall: bool = True) -> None:
        self.mono += float(seconds)
        if advance_wall:
            self.wall += timedelta(seconds=float(seconds))

    def list_running_processes(self) -> list[FakeProcess]:
        self.process_iter_calls += 1
        return [p for p in self.processes if p.alive]

    def lock_workstation(self) -> bool:
        self.lock_calls += 1
        return True

    def on_block(self, ev: dict[str, Any]) -> None:
        self.blocked_events.append(ev)

    def on_group_warning(
        self, group_name: str, grace_sec: int, used_sec: int, limit_sec: int
    ) -> None:
        self.group_warnings.append((group_name, grace_sec, used_sec, limit_sec))

    def on_app_start(self, ev: dict[str, Any]) -> None:
        self.app_starts.append(ev)

    def on_app_stop(self, ev: dict[str, Any]) -> None:
        self.app_stops.append(ev)


class TestAppControllerAndCoordinator(unittest.TestCase):
    """Kiểm thử toàn diện 7 kịch bản bắt buộc của AppController và EnforcerCoordinator."""

    def setUp(self) -> None:
        DEFAULT_TMP_TEST_DIR.mkdir(parents=True, exist_ok=True)
        self.temp_dir = tempfile.TemporaryDirectory(dir=str(DEFAULT_TMP_TEST_DIR))
        self.base_path = Path(self.temp_dir.name)
        self.db_path = self.base_path / "test_app_controller.db"
        self.storage = LocalStorage(db_path=self.db_path)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _create_dummy_binary(self, filename: str, content: bytes) -> tuple[Path, str]:
        """Tạo tệp nhị phân giả trong thư mục tạm và trả về (đường_dẫn, mã_băm_sha256)."""
        file_path = self.base_path / filename
        file_path.write_bytes(content)
        sha256_hex = hashlib.sha256(content).hexdigest().lower()
        return file_path, sha256_hex

    def _create_controller(
        self,
        env: FakeAppEnv,
        policy: dict[str, Any],
        storage: LocalStorage | None = None,
        scan_interval_sec: float = 2.0,
        persist_interval_sec: float = 30.0,
        dry_run: bool = False,
        hash_cache: ExeHashCache | None = None,
    ) -> AppController:
        return AppController(
            storage=storage or self.storage,
            policy_dict=policy,
            scan_interval_sec=scan_interval_sec,
            persist_interval_sec=persist_interval_sec,
            dry_run=dry_run,
            hash_cache=hash_cache,
            process_iter_fn=env.list_running_processes,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            on_block=env.on_block,
            on_group_warning=env.on_group_warning,
            on_app_start=env.on_app_start,
            on_app_stop=env.on_app_stop,
        )

    def test_1_sha256_detection_prevents_exe_renaming_and_escalates_kill(self) -> None:
        """
        Kịch bản 1 — Nhận diện SHA-256 chống đổi tên file & Quy trình đóng êm -> cưỡng chế:
        - Tệp thực thi trong blacklist bị trẻ đổi tên từ 'secret_game.exe' thành 'word.exe'.
        - AppController băm SHA-256, phát hiện trùng mã băm trong blacklist (match_by='sha256'),
          đóng ngay lập tức và ghi sự kiện blocked_app (reason='blacklist') vào event_queue.
        - Kiểm chứng cả tiến trình đóng êm bằng terminate() và tiến trình ngoan cố buộc gọi kill().
        """
        renamed_exe_path, game_sha256 = self._create_dummy_binary(
            "word.exe", b"MZ_FAKE_SECRET_GAME_BINARY_PAYLOAD_V1"
        )
        policy = {
            "policy_id": 101,
            "blacklist": [
                {
                    "app_name": "secret_game.exe",
                    "sha256": game_sha256,
                    "exe_names": ["secret_game.exe"],
                }
            ],
        }
        env = FakeAppEnv(start_mono=100.0)
        # Tiến trình 1: đóng êm ngay khi gọi terminate()
        proc_normal = FakeProcess(
            pid=1101,
            name="word.exe",
            exe_path=str(renamed_exe_path),
            stubborn_on_terminate=False,
        )
        # Tiến trình 2: ngoan cố không tắt ở terminate(), buộc phải gọi kill() sau wait_procs
        proc_stubborn = FakeProcess(
            pid=1102,
            name="word.exe",
            exe_path=str(renamed_exe_path),
            stubborn_on_terminate=True,
        )
        env.processes = [proc_normal, proc_stubborn]

        controller = self._create_controller(env, policy)
        env.advance(1.0)
        snap = controller.tick(
            now_mono=env.mono,
            delta=1.0,
            is_counting=True,
            fail_open=False,
            today_str=env.today_str,
        )

        self.assertFalse(proc_normal.alive)
        self.assertEqual(proc_normal.terminate_called, 1)
        self.assertEqual(proc_normal.kill_called, 0)

        self.assertFalse(proc_stubborn.alive)
        self.assertEqual(proc_stubborn.terminate_called, 1)
        self.assertEqual(proc_stubborn.kill_called, 1)

        self.assertEqual(len(snap["blocked_apps"]), 2)
        for blocked_ev in snap["blocked_apps"]:
            self.assertEqual(blocked_ev["app_name"], "secret_game.exe")
            self.assertEqual(blocked_ev["process_name"], "word.exe")
            self.assertEqual(blocked_ev["sha256"], game_sha256)
            self.assertEqual(blocked_ev["match_by"], "sha256")
            self.assertEqual(blocked_ev["reason"], "blacklist")

        batch = self.storage.get_unsynced_batch()
        self.assertIsNotNone(batch)
        assert batch is not None
        _key, db_events = batch
        self.assertEqual(len(db_events), 2)
        self.assertEqual(db_events[0]["type"], "blocked_app")
        self.assertEqual(db_events[0]["subject"], "secret_game.exe")

    def test_2_sha256_cache_efficiency_and_invalidation_on_change(self) -> None:
        """
        Kịch bản 2 — Hiệu năng SHA-256 Cache:
        - Gọi get_sha256() 2 lần liên tiếp với cùng (path, mtime, size) chỉ băm đúng 1 lần (cache hit).
        - Khi nội dung/kích thước hoặc mtime của file thay đổi -> tự động tính lại mã băm mới.
        - Khi số lượng vượt max_entries -> tự động xoay vòng LRU.
        """
        cache = ExeHashCache(max_entries=2)
        exe_path, expected_sha_v1 = self._create_dummy_binary(
            "cached_app.exe", b"MZ_PAYLOAD_VERSION_1"
        )

        # Lần gọi 1: tính băm từ đĩa (compute_count = 1, hit_count = 0)
        digest_1 = cache.get_sha256(exe_path)
        self.assertEqual(digest_1, expected_sha_v1)
        self.assertEqual(cache.hash_computations, 1)
        self.assertEqual(cache.cache_hits, 0)

        # Lần gọi 2 (cùng path, mtime, size, kể cả viết hoa đường dẫn): lấy từ cache (compute_count vẫn = 1)
        digest_2 = cache.get_sha256(str(exe_path).upper())
        self.assertEqual(digest_2, expected_sha_v1)
        self.assertEqual(cache.hash_computations, 1)
        self.assertEqual(cache.cache_hits, 1)

        # Thay đổi nội dung và mtime của tệp thực thi -> tự động tính lại mã băm mới
        new_content = b"MZ_PAYLOAD_VERSION_2_MODIFIED_CONTENT"
        expected_sha_v2 = hashlib.sha256(new_content).hexdigest().lower()
        exe_path.write_bytes(new_content)
        st = os.stat(exe_path)
        os.utime(exe_path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))

        digest_3 = cache.get_sha256(exe_path)
        self.assertEqual(digest_3, expected_sha_v2)
        self.assertNotEqual(digest_3, expected_sha_v1)
        self.assertEqual(cache.hash_computations, 2)
        self.assertEqual(cache.cache_hits, 1)

        # Kiểm tra xoay vòng LRU khi vượt quá max_entries = 2
        p_a, _ = self._create_dummy_binary("a.exe", b"AAA")
        p_b, _ = self._create_dummy_binary("b.exe", b"BBBB")
        cache.get_sha256(p_a)
        cache.get_sha256(p_b)
        self.assertLessEqual(len(cache._cache), 2)

    def test_3_uwp_windowsapps_access_denied_fallback_to_exe_name(self) -> None:
        """
        Kịch bản 3 — Dự phòng .exe cho ứng dụng WindowsApps/UWP bị AccessDenied:
        - Giả lập tiến trình Notepad, Paint, Solitaire trong WindowsApps ném lỗi psutil.AccessDenied
          khi gọi proc.exe() -> vẫn nhận diện và xử lý chính xác qua tên tiến trình (match_by='exe_name').
        - Tuyệt đối không chặn khung chứa dùng chung ApplicationFrameHost.exe.
        """
        policy = {
            "policy_id": 102,
            "blacklist": [
                {
                    "app_name": "notepad.exe",
                    "sha256": "9e72114b5cc0a587cea8a8336f15b17fe321bd026fb96a12aa6ac4ab6f52065c",
                    "exe_names": ["notepad.exe"],
                }
            ],
            "group_budgets": {
                "games": {
                    "daily_limit_sec": 45,
                    "grace_period_sec": 10,
                    "apps": [
                        {
                            "app_name": "Solitaire.exe",
                            "sha256": "a2e3fe5ca9ae372f74fc588b54a0a942b71c2479285b3c2054fe532f140a6e0b",
                            "exe_names": [
                                "solitaire.exe",
                                "microsoft.microsoftsolitairecollection.exe",
                            ],
                        }
                    ],
                }
            },
        }
        env = FakeAppEnv(start_mono=500.0)
        uwp_notepad = FakeProcess(
            pid=2101,
            name="Notepad.exe",
            exe_path=r"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad\Notepad\Notepad.exe",
            raise_access_denied_on_exe=True,
        )
        uwp_solitaire = FakeProcess(
            pid=2102,
            name="Solitaire.exe",
            exe_path=r"C:\Program Files\WindowsApps\Microsoft.MicrosoftSolitaireCollection\Solitaire.exe",
            raise_access_denied_on_exe=True,
        )
        frame_host = FakeProcess(
            pid=2103,
            name="ApplicationFrameHost.exe",
            exe_path=r"C:\Windows\System32\ApplicationFrameHost.exe",
        )
        env.processes = [uwp_notepad, uwp_solitaire, frame_host]

        controller = self._create_controller(env, policy)
        env.advance(2.0)
        snap = controller.tick(
            now_mono=env.mono,
            delta=2.0,
            is_counting=True,
            fail_open=False,
            today_str=env.today_str,
        )

        # Notepad UWP bị AccessDenied khi đọc exe_path nhưng vẫn bị chặn ngay nhờ fallback tên file
        self.assertFalse(uwp_notepad.alive)
        self.assertEqual(len(snap["blocked_apps"]), 1)
        self.assertEqual(snap["blocked_apps"][0]["app_name"], "notepad.exe")
        self.assertEqual(snap["blocked_apps"][0]["match_by"], "exe_name")
        self.assertIsNone(snap["blocked_apps"][0]["sha256"])

        # Solitaire UWP được nhận diện vào nhóm 'games' qua fallback tên file và được cộng 2s
        self.assertTrue(uwp_solitaire.alive)
        self.assertEqual(controller.get_group_used_sec("games"), 2)
        self.assertEqual(len(env.app_starts), 1)
        self.assertEqual(env.app_starts[0]["app_name"], "Solitaire.exe")
        self.assertEqual(env.app_starts[0]["match_by"], "exe_name")

        # ApplicationFrameHost.exe nằm trong System Whitelist nên vẫn sống an toàn
        self.assertTrue(frame_host.alive)

    def test_4_system_whitelist_protection_against_bad_policy(self) -> None:
        """
        Kịch bản 4 — System Whitelist cứng:
        - Giả lập policy cấu hình sai cố tình đưa explorer.exe, svchost.exe, python.exe,
          taskmgr.exe, applicationframehost.exe và PID hiện tại của Agent vào blacklist.
        - Tất cả tiến trình hệ thống đó tuyệt đối không bị terminate/kill.
        """
        sys_exe_path, sys_sha = self._create_dummy_binary(
            "explorer.exe", b"MZ_FAKE_WINDOWS_EXPLORER"
        )
        bad_policy = {
            "policy_id": 103,
            "blacklist": [
                {"app_name": "explorer.exe", "sha256": sys_sha, "exe_names": ["explorer.exe"]},
                {"app_name": "svchost.exe", "exe_names": ["svchost.exe"]},
                {"app_name": "python.exe", "exe_names": ["python.exe"]},
                {"app_name": "taskmgr.exe", "exe_names": ["taskmgr.exe"]},
                {"app_name": "ApplicationFrameHost.exe", "exe_names": ["applicationframehost.exe"]},
                {"app_name": "custom_agent.exe", "exe_names": ["custom_agent.exe"]},
            ],
        }
        env = FakeAppEnv(start_mono=1000.0)
        protected_procs = [
            FakeProcess(pid=3001, name="explorer.exe", exe_path=str(sys_exe_path)),
            FakeProcess(pid=3002, name="svchost.exe", exe_path=r"C:\Windows\System32\svchost.exe"),
            FakeProcess(pid=3003, name="python.exe", exe_path=r"C:\Python311\python.exe"),
            FakeProcess(pid=3004, name="taskmgr.exe", exe_path=r"C:\Windows\System32\Taskmgr.exe"),
            FakeProcess(pid=3005, name="ApplicationFrameHost.exe"),
            FakeProcess(pid=os.getpid(), name="custom_agent.exe"),
        ]
        env.processes = list(protected_procs)

        controller = self._create_controller(env, bad_policy)
        env.advance(2.0)
        snap = controller.tick(
            now_mono=env.mono,
            delta=2.0,
            is_counting=True,
            fail_open=False,
            today_str=env.today_str,
        )

        for p in protected_procs:
            self.assertTrue(p.alive, f"Tiến trình hệ thống {p._name} (PID={p.pid}) không được phép bị tắt!")
            self.assertEqual(p.terminate_called, 0)
            self.assertEqual(p.kill_called, 0)

        self.assertEqual(len(snap["blocked_apps"]), 0)
        self.assertTrue(is_system_whitelisted(pid=os.getpid(), name="any_name.exe"))
        self.assertTrue(is_system_whitelisted(pid=4, name="unknown"))

    def test_5_group_budgets_single_delta_idle_grace_reopen_and_reboot_persistence(self) -> None:
        """
        Kịch bản 5 — Group Budgets & Đồng bộ ScreenTime:
        - Mở cùng lúc 2 tiến trình trong nhóm 'games' chỉ cộng đúng 1 * delta (không trừ gấp đôi).
        - Khi is_counting == False (idle/locked) hoặc cú nhảy Sleep (delta > max_delta_sec) -> không cộng giờ nhóm.
        - Đạt hạn mức nhóm -> phát group_warning, đếm ngược grace_period_sec -> kill toàn bộ app trong nhóm
          và ghi cả app_stop (kèm duration_sec) lẫn blocked_app (reason='group_budget_exceeded').
        - Sau khi đã hết giờ nhóm trong ngày, mở lại app thuộc nhóm đó bị đóng ngay lập tức (0s ân hạn).
        - Reboot máy trong cùng ngày -> nạp lại đúng group_used_json từ SQLite; sang ngày mới tự reset về {}.
        """
        policy = {
            "policy_id": 104,
            "group_budgets": {
                "games": {
                    "daily_limit_sec": 30,
                    "grace_period_sec": 10,
                    "apps": [
                        {
                            "app_name": "Solitaire.exe",
                            "exe_names": [
                                "solitaire.exe",
                                "microsoft.microsoftsolitairecollection.exe",
                            ],
                        }
                    ],
                },
                "creative": {
                    "daily_limit_sec": 40,
                    "grace_period_sec": 10,
                    "apps": [
                        {
                            "app_name": "mspaint.exe",
                            "exe_names": ["mspaint.exe"],
                        }
                    ],
                },
            },
        }
        env = FakeAppEnv(
            start_mono=2000.0,
            start_wall=datetime(2026, 11, 27, 10, 0, 0, tzinfo=TZ_UTC7),
        )
        # Mở cùng lúc 2 cửa sổ/tiến trình thuộc nhóm 'games' và 1 tiến trình thuộc nhóm 'creative'
        sol_1 = FakeProcess(pid=4001, name="Solitaire.exe")
        sol_2 = FakeProcess(pid=4002, name="Microsoft.MicrosoftSolitaireCollection.exe")
        paint_1 = FakeProcess(pid=4003, name="mspaint.exe")
        env.processes = [sol_1, sol_2, paint_1]

        controller = self._create_controller(env, policy, scan_interval_sec=2.0)

        # 1. Chạy 10 nhịp x 2.0s = 20 giây thực tế (is_counting = True)
        for _ in range(10):
            env.advance(2.0)
            controller.tick(
                now_mono=env.mono,
                delta=2.0,
                is_counting=True,
                fail_open=False,
                today_str=env.today_str,
            )

        # Dù có 2 tiến trình nhóm 'games' cùng chạy, thời gian nhóm chỉ cộng đúng 20 giây (không bị nhân đôi thành 40s)
        self.assertEqual(controller.get_group_used_sec("games"), 20)
        self.assertEqual(controller.get_group_used_sec("creative"), 20)

        # 2. Khi is_counting == False (máy Idle hoặc khóa màn hình) -> không cộng giờ nhóm
        for _ in range(5):
            env.advance(2.0)
            controller.tick(
                now_mono=env.mono,
                delta=2.0,
                is_counting=False,
                fail_open=False,
                today_str=env.today_str,
            )
        self.assertEqual(controller.get_group_used_sec("games"), 20)

        # 3. Khi máy vừa thức dậy từ Sleep/Hibernate (delta = 3600s > max_delta_sec = 15s) -> không cộng giờ nhóm
        env.advance(3600.0)
        controller.tick(
            now_mono=env.mono,
            delta=3600.0,
            is_counting=True,
            fail_open=False,
            today_str=env.today_str,
        )
        self.assertEqual(controller.get_group_used_sec("games"), 20)

        # 4. Giả lập Reboot máy giữa ngày (cùng ngày 2026-11-27): lưu state và khởi tạo AppController mới
        controller.stop()
        self.assertEqual(
            self.storage.get_sync_state()["group_used_sec"],
            {"creative": 20, "games": 20},
        )

        env_after_reboot = FakeAppEnv(
            start_mono=50.0,
            start_wall=datetime(2026, 11, 27, 11, 5, 0, tzinfo=TZ_UTC7),
        )
        sol_a = FakeProcess(pid=4101, name="Solitaire.exe")
        sol_b = FakeProcess(pid=4102, name="Solitaire.exe")
        env_after_reboot.processes = [sol_a, sol_b]

        controller_2 = self._create_controller(
            env_after_reboot, policy, scan_interval_sec=2.0
        )
        self.assertEqual(controller_2.get_group_used_sec("games"), 20)
        self.assertEqual(controller_2.get_group_used_sec("creative"), 20)

        # 5. Dùng tiếp 10 giây (5 nhịp x 2s) -> nhóm 'games' chạm hạn mức 30s -> kích hoạt 10s ân hạn (CHƯA kill ngay)
        last_snap: dict[str, Any] = {}
        for _ in range(5):
            env_after_reboot.advance(2.0)
            last_snap = controller_2.tick(
                now_mono=env_after_reboot.mono,
                delta=2.0,
                is_counting=True,
                fail_open=False,
                today_str=env_after_reboot.today_str,
            )

        self.assertEqual(controller_2.get_group_used_sec("games"), 30)
        self.assertTrue(controller_2.is_group_in_grace("games"))
        self.assertEqual(len(env_after_reboot.group_warnings), 1)
        self.assertEqual(env_after_reboot.group_warnings[0], ("games", 10, 30, 30))
        self.assertTrue(sol_a.alive)
        self.assertTrue(sol_b.alive)

        # 6. Sau 8 giây ân hạn (còn 2s) -> vẫn đang đếm ngược ân hạn, chưa đóng app
        for _ in range(4):
            env_after_reboot.advance(2.0)
            controller_2.tick(
                now_mono=env_after_reboot.mono,
                delta=2.0,
                is_counting=True,
                fail_open=False,
                today_str=env_after_reboot.today_str,
            )
        self.assertTrue(sol_a.alive)
        self.assertAlmostEqual(
            controller_2.get_group_grace_remaining_sec("games", env_after_reboot.mono),
            2.0,
        )

        # 7. Đủ 10 giây ân hạn (+2s nữa) -> đóng toàn bộ tiến trình nhóm 'games'
        env_after_reboot.advance(2.0)
        snap_killed = controller_2.tick(
            now_mono=env_after_reboot.mono,
            delta=2.0,
            is_counting=True,
            fail_open=False,
            today_str=env_after_reboot.today_str,
        )
        self.assertFalse(sol_a.alive)
        self.assertFalse(sol_b.alive)
        self.assertEqual(len(snap_killed["blocked_apps"]), 2)
        for b_ev in snap_killed["blocked_apps"]:
            self.assertEqual(b_ev["reason"], "group_budget_exceeded")
            self.assertEqual(b_ev["group"], "games")

        # Xác nhận đã ghi sự kiện app_stop kèm duration_sec cho cả 2 tiến trình
        self.assertEqual(len(env_after_reboot.app_stops), 2)
        self.assertGreaterEqual(env_after_reboot.app_stops[0]["duration_sec"], 18)

        # 8. Trẻ cố tình mở lại Solitaire sau khi nhóm 'games' đã hết giờ và hết ân hạn -> bị tắt NGAY LẬP TỨC
        sol_reopen = FakeProcess(pid=4199, name="Solitaire.exe")
        env_after_reboot.processes.append(sol_reopen)
        env_after_reboot.advance(2.0)
        snap_reopen = controller_2.tick(
            now_mono=env_after_reboot.mono,
            delta=2.0,
            is_counting=True,
            fail_open=False,
            today_str=env_after_reboot.today_str,
        )
        self.assertFalse(sol_reopen.alive)
        self.assertEqual(len(snap_reopen["blocked_apps"]), 1)
        self.assertEqual(
            snap_reopen["blocked_apps"][0]["reason"], "group_budget_exceeded"
        )

        # 9. Sang ngày mới (2026-11-28 theo UTC+7) -> tự động reset group_used_sec về {} / 0
        env_after_reboot.wall = datetime(2026, 11, 28, 8, 0, 0, tzinfo=TZ_UTC7)
        sol_new_day = FakeProcess(pid=4200, name="Solitaire.exe")
        env_after_reboot.processes = [sol_new_day]
        env_after_reboot.advance(2.0, advance_wall=False)
        controller_2.tick(
            now_mono=env_after_reboot.mono,
            delta=2.0,
            is_counting=True,
            fail_open=False,
            today_str=env_after_reboot.today_str,
        )
        self.assertTrue(sol_new_day.alive)
        self.assertEqual(controller_2.get_group_used_sec("games"), 2)
        self.assertEqual(controller_2.get_group_used_sec("creative"), 0)

    def test_6_fail_open_suspends_enforcement_and_grants_grace_on_recovery(self) -> None:
        """
        Kịch bản 6 — Cơ chế Fail-Open (> 4 ngày mất mạng):
        - Khi fail_open == True: tạm ngưng tắt cả ứng dụng Blacklist lẫn ứng dụng vượt hạn mức Group Budget.
        - Khi fail_open trở về False: ứng dụng Blacklist bị tắt ngay, còn nhóm đã vượt hạn mức
          được cấp lại đủ grace_period_sec trước khi bị đóng.
        """
        policy = {
            "policy_id": 105,
            "blacklist": [
                {"app_name": "notepad.exe", "exe_names": ["notepad.exe"]}
            ],
            "group_budgets": {
                "creative": {
                    "daily_limit_sec": 20,
                    "grace_period_sec": 10,
                    "apps": [
                        {"app_name": "mspaint.exe", "exe_names": ["mspaint.exe"]}
                    ],
                }
            },
        }
        env = FakeAppEnv(start_mono=5000.0)
        notepad_proc = FakeProcess(pid=5001, name="notepad.exe")
        paint_proc = FakeProcess(pid=5002, name="mspaint.exe")
        env.processes = [notepad_proc, paint_proc]

        controller = self._create_controller(env, policy, scan_interval_sec=2.0)

        # 1. Đang ở chế độ Fail-Open (fail_open=True): chạy 30 giây (vượt hạn mức 20s của 'creative')
        for _ in range(15):
            env.advance(2.0)
            controller.tick(
                now_mono=env.mono,
                delta=2.0,
                is_counting=True,
                fail_open=True,
                today_str=env.today_str,
            )

        # Cả Notepad (blacklist) lẫn Paint (đã dùng 30s > 20s) đều KHÔNG bị đóng khi fail_open=True
        self.assertTrue(notepad_proc.alive)
        self.assertTrue(paint_proc.alive)
        self.assertEqual(controller.get_group_used_sec("creative"), 30)
        self.assertEqual(len(env.blocked_events), 0)

        # 2. Kết nối Server phục hồi (fail_open trở về False):
        # - Notepad (blacklist) bị đóng ngay lập tức.
        # - Paint (nhóm 'creative' đã dùng 32s >= 20s) KHÔNG bị đóng ngay mà bắt đầu đếm ngược 10s ân hạn.
        env.advance(2.0)
        snap_recovered = controller.tick(
            now_mono=env.mono,
            delta=2.0,
            is_counting=True,
            fail_open=False,
            today_str=env.today_str,
        )
        self.assertFalse(notepad_proc.alive)
        self.assertTrue(paint_proc.alive)
        self.assertTrue(controller.is_group_in_grace("creative"))
        self.assertEqual(
            controller.get_group_grace_remaining_sec("creative", env.mono), 10.0
        )
        self.assertEqual(len(snap_recovered["blocked_apps"]), 1)
        self.assertEqual(snap_recovered["blocked_apps"][0]["app_name"], "notepad.exe")

        # 3. Sau 5 giây ân hạn: Paint vẫn chưa bị đóng
        env.advance(5.0)
        controller.tick(
            now_mono=env.mono,
            delta=5.0,
            is_counting=True,
            fail_open=False,
            today_str=env.today_str,
        )
        self.assertTrue(paint_proc.alive)

        # 4. Đủ 10 giây ân hạn (+5s nữa): Paint bị đóng và ghi sự kiện blocked_app
        env.advance(5.0)
        snap_paint_closed = controller.tick(
            now_mono=env.mono,
            delta=5.0,
            is_counting=True,
            fail_open=False,
            today_str=env.today_str,
        )
        self.assertFalse(paint_proc.alive)
        self.assertEqual(len(snap_paint_closed["blocked_apps"]), 1)
        self.assertEqual(
            snap_paint_closed["blocked_apps"][0]["app_name"], "mspaint.exe"
        )
        self.assertEqual(
            snap_paint_closed["blocked_apps"][0]["reason"], "group_budget_exceeded"
        )

    def test_7_enforcer_coordinator_integration_sync_state_and_scan_throttling(self) -> None:
        """
        Kịch bản 7 — Tích hợp EnforcerCoordinator (ScreenTimeEnforcer + AppController):
        - Chạy nhiều nhịp 1.0s liên tiếp trên cùng 1 DB SQLite với scan_interval_sec = 2.0s.
        - Kiểm chứng tối ưu tần suất quét: vòng lặp chạy mỗi 1.0s nhưng process_iter chỉ quét mỗi 2.0s
          và vẫn cộng dồn pending_delta chính xác tuyệt đối.
        - Xác nhận cả quota_used_sec và group_used_json trong bảng sync_state đều cập nhật chính xác,
          không ghi đè lẫn nhau, và event_queue ghi đủ các sự kiện hợp lệ theo Hợp đồng 1.
        """
        policy = {
            "policy_id": 301,
            "child_id": 2,
            "policy_version": 1,
            "daily_quota_min": 10,  # 600 giây tổng screentime
            "grace_period_sec": 10,
            "idle_timeout_sec": 300,
            "schedule_7x48": build_default_schedule_7x48(1),
            "blacklist": [
                {"app_name": "notepad.exe", "exe_names": ["notepad.exe"]}
            ],
            "group_budgets": {
                "creative": {
                    "daily_limit_sec": 30,
                    "grace_period_sec": 10,
                    "apps": [
                        {"app_name": "mspaint.exe", "exe_names": ["mspaint.exe"]}
                    ],
                },
                "games": {
                    "daily_limit_sec": 45,
                    "grace_period_sec": 10,
                    "apps": [
                        {
                            "app_name": "Solitaire.exe",
                            "exe_names": [
                                "solitaire.exe",
                                "microsoft.microsoftsolitairecollection.exe",
                            ],
                        }
                    ],
                },
            },
        }
        env = FakeAppEnv(
            start_mono=10000.0,
            start_wall=datetime(2026, 11, 27, 15, 0, 0, tzinfo=TZ_UTC7),
        )
        paint_proc = FakeProcess(pid=7001, name="mspaint.exe")
        sol_proc = FakeProcess(pid=7002, name="Solitaire.exe")
        notepad_proc = FakeProcess(pid=7003, name="notepad.exe")
        env.processes = [paint_proc, sol_proc, notepad_proc]

        coordinator = EnforcerCoordinator(
            storage=self.storage,
            policy_dict=policy,
            tick_interval=1.0,
            scan_interval_sec=2.0,
            persist_interval_sec=10.0,
            dry_run_lock=True,
            dry_run_apps=False,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            idle_sec_fn=lambda: env.idle_sec,
            is_locked_fn=lambda: env.is_locked,
            lock_workstation_fn=env.lock_workstation,
            process_iter_fn=env.list_running_processes,
            on_block=env.on_block,
            on_group_warning=env.on_group_warning,
            on_app_start=env.on_app_start,
            on_app_stop=env.on_app_stop,
        )

        # Chạy 30 nhịp x 1.0s = 30 giây hoạt động liên tục
        for _ in range(30):
            env.advance(1.0)
            coordinator.tick()

        # Notepad bị tắt ngay ở nhịp đầu tiên
        self.assertFalse(notepad_proc.alive)
        # Ở giây thứ 30: tổng quota_used_sec = 30s, creative = 30s (vừa chạm ngưỡng -> bắt đầu 10s ân hạn), games = 30s
        self.assertEqual(coordinator.screentime.quota_used_sec, 30)
        self.assertEqual(coordinator.app_controller.get_group_used_sec("creative"), 30)
        self.assertEqual(coordinator.app_controller.get_group_used_sec("games"), 30)
        self.assertTrue(coordinator.app_controller.is_group_in_grace("creative"))
        self.assertTrue(paint_proc.alive)

        # Kiểm chứng tối ưu tần suất quét: 30 nhịp 1.0s nhưng số lần gọi process_iter chỉ bằng ~16 lần (quét mỗi 2.0s)
        self.assertLessEqual(env.process_iter_calls, 17)

        # Chạy tiếp 10 nhịp x 1.0s (từ 30s -> 40s): hết 10s ân hạn của nhóm 'creative' -> Paint bị tắt ở giây 40!
        for _ in range(10):
            env.advance(1.0)
            coordinator.tick()

        self.assertFalse(paint_proc.alive)
        self.assertTrue(sol_proc.alive)
        self.assertEqual(coordinator.screentime.quota_used_sec, 40)
        self.assertEqual(coordinator.app_controller.get_group_used_sec("games"), 40)

        # Lưu trạng thái và kiểm tra bảng sync_state trong SQLite: cả hai trường đều chính xác, không đè nhau
        coordinator.stop()
        sync_state = self.storage.get_sync_state()
        self.assertEqual(sync_state["quota_date"], "2026-11-27")
        self.assertEqual(sync_state["quota_used_sec"], 40)
        self.assertEqual(sync_state["group_used_sec"]["games"], 40)
        self.assertGreaterEqual(sync_state["group_used_sec"]["creative"], 30)

        # Kiểm tra event_queue trong SQLite có đầy đủ sự kiện hợp lệ theo Hợp đồng 1
        batch = self.storage.get_unsynced_batch(limit=100)
        self.assertIsNotNone(batch)
        assert batch is not None
        _batch_key, events = batch
        event_types = [e["type"] for e in events]
        self.assertIn("blocked_app", event_types)
        self.assertIn("app_start", event_types)
        self.assertIn("quota_warning", event_types)
        self.assertIn("app_stop", event_types)

    def test_8_timed_test_lock_monotonic_countdown_and_synchronized_group_reset(
        self,
    ) -> None:
        """
        Kịch bản 8 — Chế độ Test khóa có thời hạn & Reset đồng bộ (ScreenTime + Creative/Games):
        - Dùng hết --use-min 0.5 (30s) -> qua 10s ân hạn -> vào khóa (lock_active=True, lock_remaining_sec=30s).
        - Giả lập chỉnh tiến/lùi wall_time +2 tiếng khi đang khóa -> lock_remaining_sec không hề bị ăn gian,
          chỉ giảm thuần túy theo monotonic delta.
        - Khi hết lock_remaining_sec -> tự động mở khóa, ghi sự kiện 'unlocked', reset cả quota_used_sec
          lẫn creative và games trong AppController về 0; mở lại Paint và Solitaire chạy bình thường,
          trong khi Notepad (Blacklist) vẫn bị chặn ngay.
        """
        policy = {
            "policy_id": 302,
            "child_id": 1,
            "policy_version": 1,
            "daily_quota_min": 0.5,  # 30 giây sử dụng (--use-min 0.5)
            "grace_period_sec": 10,
            "idle_timeout_sec": 300,
            "schedule_7x48": build_default_schedule_7x48(1),
            "blacklist": [
                {"app_name": "notepad.exe", "exe_names": ["notepad.exe"]}
            ],
            "group_budgets": {
                "creative": {
                    "daily_limit_sec": 20,
                    "grace_period_sec": 5,
                    "apps": [
                        {"app_name": "mspaint.exe", "exe_names": ["mspaint.exe"]}
                    ],
                },
                "games": {
                    "daily_limit_sec": 20,
                    "grace_period_sec": 5,
                    "apps": [
                        {"app_name": "Solitaire.exe", "exe_names": ["solitaire.exe"]}
                    ],
                },
            },
        }
        env = FakeAppEnv(
            start_mono=5000.0,
            start_wall=datetime(2026, 11, 27, 14, 0, 0, tzinfo=TZ_UTC7),
        )
        paint_1 = FakeProcess(pid=8001, name="mspaint.exe")
        sol_1 = FakeProcess(pid=8002, name="Solitaire.exe")
        env.processes = [paint_1, sol_1]

        coordinator = EnforcerCoordinator(
            storage=self.storage,
            policy_dict=policy,
            tick_interval=1.0,
            scan_interval_sec=2.0,
            lock_duration_sec=30.0,  # Khóa test trong 30 giây (--lock-min 0.5)
            dry_run_lock=False,
            dry_run_apps=False,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            idle_sec_fn=lambda: env.idle_sec,
            is_locked_fn=lambda: env.is_locked,
            lock_workstation_fn=env.lock_workstation,
            process_iter_fn=env.list_running_processes,
            on_block=env.on_block,
            on_group_warning=env.on_group_warning,
            on_app_start=env.on_app_start,
            on_app_stop=env.on_app_stop,
        )

        # 1. Chạy 30s sử dụng + 10s ân hạn khóa máy = 40 nhịp x 1.0s
        snap: dict[str, Any] = {}
        for _ in range(40):
            env.advance(1.0)
            snap = coordinator.tick()

        # Tại t=40s: Paint và Solitaire đã bị đóng do hết hạn mức nhóm (20s + 5s ân hạn);
        # Máy chính thức vào trạng thái LOCKED với lock_remaining_sec = 30.0s
        self.assertFalse(paint_1.alive)
        self.assertFalse(sol_1.alive)
        self.assertTrue(snap["lock_active"])
        self.assertEqual(snap["lock_remaining_sec"], 30.0)
        self.assertEqual(env.lock_calls, 1)
        env.is_locked = True

        # 2. Trẻ chỉnh đồng hồ hệ thống (wall_time) tiến thêm +2 tiếng (và lùi -1 tiếng),
        # nhưng đồng hồ monotonic chỉ mới trôi qua 10 giây
        env.wall += timedelta(hours=2)
        for _ in range(5):
            env.advance(2.0, advance_wall=False)
            snap = coordinator.tick()

        # lock_remaining_sec chỉ giảm đúng 10s (còn 20.0s), hoàn toàn không bị ảnh hưởng bởi wall_time +2 tiếng
        self.assertTrue(snap["lock_active"])
        self.assertAlmostEqual(snap["lock_remaining_sec"], 20.0)
        self.assertEqual(coordinator.screentime.quota_used_sec, 40)

        # 3. Đếm lùi nốt 20 giây monotonic còn lại -> Tự động mở khóa và reset toàn bộ chu kỳ!
        for _ in range(10):
            env.advance(2.0)
            snap = coordinator.tick()

        self.assertFalse(snap["lock_active"])
        self.assertTrue(snap["unlocked_triggered"])
        self.assertTrue(snap["cycle_reset_required"])
        self.assertEqual(coordinator.screentime.quota_used_sec, 0)
        self.assertEqual(coordinator.app_controller.get_group_used_sec("creative"), 0)
        self.assertEqual(coordinator.app_controller.get_group_used_sec("games"), 0)

        # Kiểm tra sync_state trong SQLite đã được reset sạch (group_used_json = '{}')
        saved_state = self.storage.get_sync_state()
        self.assertFalse(saved_state["lock_active"])
        self.assertEqual(saved_state["lock_remaining_sec"], 0.0)
        self.assertEqual(saved_state["quota_used_sec"], 0)
        self.assertEqual(saved_state["group_used_json"], "{}")
        self.assertEqual(saved_state["group_used_sec"], {})

        # 4. Người dùng đăng nhập lại (is_locked=False) và mở lại Paint, Solitaire và Notepad:
        # - Paint & Solitaire được phép chạy lại bình thường (không bị chặn do cờ exhausted cũ đã xóa).
        # - Notepad (Blacklist) vẫn bị chặn ngay lập tức.
        env.is_locked = False
        paint_new = FakeProcess(pid=8101, name="mspaint.exe")
        sol_new = FakeProcess(pid=8102, name="Solitaire.exe")
        notepad_new = FakeProcess(pid=8103, name="notepad.exe")
        env.processes = [paint_new, sol_new, notepad_new]

        env.advance(2.0)
        snap_after_unlock = coordinator.tick()
        self.assertTrue(paint_new.alive)
        self.assertTrue(sol_new.alive)
        self.assertFalse(notepad_new.alive)
        self.assertEqual(snap_after_unlock["quota_used_sec"], 2)
        self.assertEqual(
            coordinator.app_controller.get_group_used_sec("creative"), 2
        )
        self.assertEqual(coordinator.app_controller.get_group_used_sec("games"), 2)

        # Kiểm tra sự kiện 'unlocked' đã được ghi vào event_queue
        batch = self.storage.get_unsynced_batch(limit=200)
        assert batch is not None
        _bkey, all_events = batch
        self.assertIn("unlocked", [e["type"] for e in all_events])

    def test_9_anti_reboot_mid_lock_restores_immediately_relocks_and_completes_countdown(
        self,
    ) -> None:
        """
        Kịch bản 9 — Chống lách bằng Reboot giữa giờ khóa:
        - Khi đang khóa dở (lock_remaining_sec còn 20s), lưu DB và khởi tạo lại hoàn toàn
          EnforcerCoordinator (ScreenTimeEnforcer + AppController) mới trên cùng tệp SQLite.
        - Xác nhận vào thẳng trạng thái khóa (bỏ qua hoàn toàn grace_period_sec), gọi Re-lock ngay
          nếu màn hình đang mở, và tiếp tục đếm lùi đúng 20s còn lại rồi mới mở khóa & reset.
        """
        policy = {
            "policy_id": 303,
            "child_id": 1,
            "policy_version": 1,
            "daily_quota_min": 0.5,  # 30s
            "grace_period_sec": 10,
            "idle_timeout_sec": 300,
            "schedule_7x48": build_default_schedule_7x48(1),
            "group_budgets": {
                "creative": {
                    "daily_limit_sec": 25,
                    "grace_period_sec": 5,
                    "apps": [
                        {"app_name": "mspaint.exe", "exe_names": ["mspaint.exe"]}
                    ],
                },
                "games": {
                    "daily_limit_sec": 25,
                    "grace_period_sec": 5,
                    "apps": [
                        {"app_name": "Solitaire.exe", "exe_names": ["solitaire.exe"]}
                    ],
                },
            },
        }
        env = FakeAppEnv(
            start_mono=9000.0,
            start_wall=datetime(2026, 11, 27, 16, 0, 0, tzinfo=TZ_UTC7),
        )
        env.processes = [
            FakeProcess(pid=9001, name="mspaint.exe"),
            FakeProcess(pid=9002, name="Solitaire.exe"),
        ]

        coord_before_reboot = EnforcerCoordinator(
            storage=self.storage,
            policy_dict=policy,
            tick_interval=1.0,
            scan_interval_sec=2.0,
            lock_duration_sec=30.0,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            idle_sec_fn=lambda: env.idle_sec,
            is_locked_fn=lambda: env.is_locked,
            lock_workstation_fn=env.lock_workstation,
            process_iter_fn=env.list_running_processes,
        )

        # Dùng hết 30s + 10s ân hạn -> vào khóa (lock_remaining_sec = 30s)
        for _ in range(40):
            env.advance(1.0)
            coord_before_reboot.tick()
        env.is_locked = True

        # Đếm lùi 10s trong trạng thái khóa -> còn đúng 20.0s thì trẻ bấm nút nguồn Reboot máy!
        for _ in range(10):
            env.advance(1.0)
            coord_before_reboot.tick()
        coord_before_reboot.stop()

        state_on_disk = self.storage.get_sync_state()
        self.assertTrue(state_on_disk["lock_active"])
        self.assertAlmostEqual(state_on_disk["lock_remaining_sec"], 20.0)

        # Giả lập máy vừa khởi động lại (monotonic reset về 10.0, màn hình vừa đăng nhập is_locked=False)
        env_reboot = FakeAppEnv(
            start_mono=10.0,
            start_wall=datetime(2026, 11, 27, 16, 2, 0, tzinfo=TZ_UTC7),
        )
        env_reboot.is_locked = False

        coord_after_reboot = EnforcerCoordinator(
            storage=self.storage,
            policy_dict=policy,
            tick_interval=1.0,
            scan_interval_sec=2.0,
            lock_duration_sec=30.0,
            monotonic_fn=lambda: env_reboot.mono,
            wall_time_fn=lambda: env_reboot.wall,
            idle_sec_fn=lambda: env_reboot.idle_sec,
            is_locked_fn=lambda: env_reboot.is_locked,
            lock_workstation_fn=env_reboot.lock_workstation,
            process_iter_fn=env_reboot.list_running_processes,
        )

        # Khởi tạo xong phải ở thẳng trạng thái lock_active=True với 20.0s còn lại (không có ân hạn)
        self.assertTrue(coord_after_reboot.screentime.lock_active)
        self.assertFalse(coord_after_reboot.screentime.in_grace_period)
        self.assertAlmostEqual(
            coord_after_reboot.screentime.lock_remaining_sec, 20.0
        )

        # Nhịp đầu tiên (+0.5s) sau Reboot: phát hiện màn hình đang mở -> gọi Re-lock ngay lập tức
        env_reboot.advance(0.5)
        snap_first = coord_after_reboot.tick()
        self.assertTrue(snap_first["lock_active"])
        self.assertTrue(snap_first["relock_triggered"])
        self.assertEqual(env_reboot.lock_calls, 1)
        self.assertAlmostEqual(snap_first["lock_remaining_sec"], 19.5)
        env_reboot.is_locked = True

        # Đếm lùi thêm 18.5s (còn 1.0s) -> vẫn đang khóa
        for _ in range(37):
            env_reboot.advance(0.5)
            snap_mid = coord_after_reboot.tick()
        self.assertTrue(snap_mid["lock_active"])
        self.assertAlmostEqual(snap_mid["lock_remaining_sec"], 1.0)

        # Hết 1.0s cuối cùng (đủ đúng 20.0s còn lại sau Reboot) -> Mở khóa & Reset toàn bộ!
        env_reboot.advance(1.0)
        snap_unlocked = coord_after_reboot.tick()
        self.assertFalse(snap_unlocked["lock_active"])
        self.assertTrue(snap_unlocked["unlocked_triggered"])
        self.assertTrue(snap_unlocked["cycle_reset_required"])
        self.assertEqual(coord_after_reboot.screentime.quota_used_sec, 0)
        self.assertEqual(
            coord_after_reboot.app_controller.get_group_used_sec("creative"), 0
        )
        self.assertEqual(
            coord_after_reboot.app_controller.get_group_used_sec("games"), 0
        )

    def test_10_app_controller_cli_safety_valve(self) -> None:
        """
        Kịch bản 10 — Kiểm tra Van an toàn CLI của app_controller:
        - Truyền --lock-min > 5.0 (ví dụ 6) hoặc <= 0 bị từ chối ngay lập tức với mã thoát 2.
        """
        self.assertEqual(run_app_controller_cli(["--lock-min", "6"]), 2)
        self.assertEqual(run_app_controller_cli(["--lock-min", "0"]), 2)
        self.assertEqual(run_app_controller_cli(["--lock-min", "-2"]), 2)

    def test_11_kill_on_lock_closes_games_but_preserves_creative_study_and_browsers(
        self,
    ) -> None:
        """
        Kịch bản 11 — Phân loại kill_on_lock khi khóa máy:
        - Khi lock_active = True: toàn bộ tiến trình thuộc nhóm 'games' (kill_on_lock=True,
          như Solitaire.exe, RobloxPlayerBeta.exe) bị đóng ngay lập tức với reason='locked_kill_games'.
        - Các tiến trình thuộc nhóm 'creative' (kill_on_lock=False, như mspaint.exe), 'study'
          (kill_on_lock=False, như anki.exe) và trình duyệt (chrome.exe, msedge.exe) vẫn được giữ nguyên
          để trẻ không mất bài làm hay dữ liệu đang mở.
        """
        policy = {
            "policy_id": 310,
            "child_id": 1,
            "policy_version": 1,
            "daily_quota_min": 0.5,  # 30s
            "grace_period_sec": 5,
            "idle_timeout_sec": 300,
            "schedule_7x48": build_default_schedule_7x48(1),
            "group_budgets": {
                "games": {
                    "daily_limit_sec": 300,
                    "grace_period_sec": 10,
                    "kill_on_lock": True,
                    "apps": [
                        {"app_name": "Solitaire.exe", "exe_names": ["solitaire.exe"]},
                        {
                            "app_name": "RobloxPlayerBeta.exe",
                            "exe_names": ["robloxplayerbeta.exe"],
                        },
                    ],
                },
                "creative": {
                    "daily_limit_sec": 300,
                    "grace_period_sec": 10,
                    "kill_on_lock": False,
                    "apps": [
                        {"app_name": "mspaint.exe", "exe_names": ["mspaint.exe"]}
                    ],
                },
                "study": {
                    "daily_limit_sec": 600,
                    "grace_period_sec": 10,
                    "kill_on_lock": False,
                    "apps": [
                        {"app_name": "anki.exe", "exe_names": ["anki.exe"]}
                    ],
                },
            },
        }
        env = FakeAppEnv(start_mono=1000.0)
        sol_proc = FakeProcess(pid=11001, name="Solitaire.exe")
        roblox_proc = FakeProcess(pid=11002, name="RobloxPlayerBeta.exe")
        paint_proc = FakeProcess(pid=11003, name="mspaint.exe")
        study_proc = FakeProcess(pid=11004, name="anki.exe")
        chrome_proc = FakeProcess(pid=11005, name="chrome.exe")
        edge_proc = FakeProcess(pid=11006, name="msedge.exe")
        env.processes = [
            sol_proc,
            roblox_proc,
            paint_proc,
            study_proc,
            chrome_proc,
            edge_proc,
        ]

        coordinator = EnforcerCoordinator(
            storage=self.storage,
            policy_dict=policy,
            tick_interval=1.0,
            scan_interval_sec=2.0,
            lock_duration_sec=30.0,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            idle_sec_fn=lambda: env.idle_sec,
            is_locked_fn=lambda: env.is_locked,
            lock_workstation_fn=env.lock_workstation,
            process_iter_fn=env.list_running_processes,
            on_block=env.on_block,
        )

        # Trước khi hết tổng ScreenTime (20s < 30s): cả 6 tiến trình đều đang chạy bình thường
        for _ in range(20):
            env.advance(1.0)
            coordinator.tick()
        self.assertTrue(sol_proc.alive)
        self.assertTrue(roblox_proc.alive)
        self.assertTrue(paint_proc.alive)
        self.assertTrue(study_proc.alive)
        self.assertTrue(chrome_proc.alive)
        self.assertTrue(edge_proc.alive)

        # Chạy tiếp 10s quota + 5s ân hạn khóa máy = 15s -> Máy chuyển sang trạng thái LOCKED!
        snap_lock: dict[str, Any] = {}
        for _ in range(15):
            env.advance(1.0)
            snap_lock = coordinator.tick()

        self.assertTrue(snap_lock["lock_active"])
        # Ngay khi khóa máy: nhóm 'games' (Solitaire, Roblox) bị đóng ngay lập tức
        self.assertFalse(sol_proc.alive)
        self.assertFalse(roblox_proc.alive)
        # Nhóm 'creative' (Paint), 'study' (Anki) và trình duyệt (Chrome, Edge) được giữ nguyên
        self.assertTrue(paint_proc.alive)
        self.assertTrue(study_proc.alive)
        self.assertTrue(chrome_proc.alive)
        self.assertTrue(edge_proc.alive)

        reasons = [b["reason"] for b in snap_lock["blocked_apps"]]
        self.assertEqual(reasons, ["locked_kill_games", "locked_kill_games"])

    def test_12_hot_reload_policy_unlocks_restores_audio_and_get_status_snapshot(
        self,
    ) -> None:
        """
        Kịch bản 12 — Nạp nóng reload_policy & Báo cáo trạng thái get_status_snapshot():
        - Đang bị khóa do hết quota (loa đang bị mute bởi Enforcer, game đã bị tắt bởi kill_on_lock).
        - Gọi reload_policy tăng daily_quota_min từ 1 phút lên 30 phút -> lập tức gỡ khóa
          (lock_active = False), khôi phục loa về trạng thái mở (set_mute(False)), ghi sự kiện
          'unlocked' (reason='policy_updated') vào event_queue; các game đã bị tắt trước đó không tự
          mở lại nhưng trẻ có thể tự mở lại nếu còn hạn mức nhóm 'games'.
        - Kiểm chứng get_status_snapshot() trả đầy đủ các trường chuẩn JSON-serializable.
        """
        hw_muted = False
        mute_history: list[bool] = []

        def fake_set_mute(val: bool) -> bool:
            nonlocal hw_muted
            hw_muted = bool(val)
            mute_history.append(hw_muted)
            return True

        audio_ctrl = SystemAudioController(
            enabled=True,
            send_media_stop_fn=lambda: True,
            get_mute_fn=lambda: hw_muted,
            set_mute_fn=fake_set_mute,
        )

        initial_policy = {
            "policy_id": 312,
            "child_id": 1,
            "policy_version": 1,
            "daily_quota_min": 1,  # 60s
            "grace_period_sec": 10,
            "idle_timeout_sec": 300,
            "schedule_7x48": build_default_schedule_7x48(1),
            "group_budgets": {
                "games": {
                    "daily_limit_sec": 300,
                    "grace_period_sec": 10,
                    "kill_on_lock": True,
                    "apps": [
                        {"app_name": "Solitaire.exe", "exe_names": ["solitaire.exe"]}
                    ],
                },
                "creative": {
                    "daily_limit_sec": 300,
                    "grace_period_sec": 10,
                    "kill_on_lock": False,
                    "apps": [
                        {"app_name": "mspaint.exe", "exe_names": ["mspaint.exe"]}
                    ],
                },
            },
        }
        env = FakeAppEnv(start_mono=2000.0)
        sol_proc = FakeProcess(pid=12001, name="Solitaire.exe")
        paint_proc = FakeProcess(pid=12002, name="mspaint.exe")
        env.processes = [sol_proc, paint_proc]

        coordinator = EnforcerCoordinator(
            storage=self.storage,
            policy_dict=initial_policy,
            tick_interval=1.0,
            scan_interval_sec=2.0,
            audio_controller=audio_ctrl,
            monotonic_fn=lambda: env.mono,
            wall_time_fn=lambda: env.wall,
            idle_sec_fn=lambda: env.idle_sec,
            is_locked_fn=lambda: env.is_locked,
            lock_workstation_fn=env.lock_workstation,
            process_iter_fn=env.list_running_processes,
        )

        # Chạy 60s quota + 10s ân hạn = 70s -> máy bị khóa, loa bị mute, Solitaire bị đóng, Paint giữ nguyên
        for _ in range(70):
            env.advance(1.0)
            coordinator.tick()

        self.assertTrue(coordinator.screentime.lock_active)
        self.assertTrue(hw_muted)
        self.assertFalse(sol_proc.alive)
        self.assertTrue(paint_proc.alive)

        # Phụ huynh cấp thêm giờ từ Server (tăng daily_quota_min lên 30 phút = 1800s) qua reload_policy
        updated_policy = {
            **initial_policy,
            "policy_version": 2,
            "daily_quota_min": 30,
        }
        unlocked_now = coordinator.reload_policy(updated_policy)
        self.assertTrue(unlocked_now)
        self.assertFalse(coordinator.screentime.lock_active)
        self.assertFalse(hw_muted)  # Loa đã được bật lại tự động!
        self.assertEqual(mute_history[-1], False)
        self.assertFalse(sol_proc.alive)  # Game đã tắt vẫn giữ nguyên trạng thái đã tắt

        # Kiểm tra sự kiện unlocked (reason='policy_updated') trong event_queue
        batch = self.storage.get_unsynced_batch(limit=200)
        assert batch is not None
        _bkey, events = batch
        unlocked_events = [e for e in events if e["type"] == "unlocked"]
        self.assertEqual(len(unlocked_events), 1)
        self.assertIn("reason=policy_updated", unlocked_events[0]["subject"])

        # Trẻ tự mở lại Solitaire (vì nhóm 'games' mới dùng 70s/300s) -> chạy lại bình thường
        sol_reopened = FakeProcess(pid=12099, name="Solitaire.exe")
        env.processes.append(sol_reopened)
        env.advance(2.0)
        coordinator.tick()
        self.assertTrue(sol_reopened.alive)

        # Kiểm tra get_status_snapshot() trả đủ các trường chuẩn JSON-serializable cho Tray UI
        status_snap = coordinator.get_status_snapshot()
        serialized = json.dumps(status_snap)
        self.assertIsInstance(serialized, str)

        expected_keys = {
            "quota_date",
            "daily_quota_sec",
            "quota_used_sec",
            "quota_remaining_sec",
            "is_counting",
            "is_idle",
            "is_locked_screen",
            "fail_open_active",
            "lock_active",
            "lock_remaining_sec",
            "lock_reason",
            "group_usage",
            "active_monitored_apps",
        }
        self.assertEqual(set(status_snap.keys()), expected_keys)
        self.assertEqual(status_snap["daily_quota_sec"], 1800)
        self.assertFalse(status_snap["lock_active"])
        self.assertTrue(status_snap["group_usage"]["games"]["kill_on_lock"])
        self.assertFalse(status_snap["group_usage"]["creative"]["kill_on_lock"])
        self.assertIn("Solitaire.exe", status_snap["active_monitored_apps"])
        self.assertIn("mspaint.exe", status_snap["active_monitored_apps"])


if __name__ == "__main__":
    unittest.main()
