"""Unit tests for Familio Agent Enforcers (F1 ScreenTime, F2 AppController & LocalDnsProxy).

All tests run safely inside tmp_path with dependency injection / mocks:
- Never calls real LockWorkStation()
- Never modifies real Windows DNS adapters
- Uses safe RFC 2606 domains only for simulated blocked categories
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import time
from pathlib import Path
from typing import Any

from dnslib import A, DNSHeader, DNSRecord, QTYPE, RCODE, RR
import pytest

from agent.enforcer.app_controller import AppController
from agent.enforcer.dns_proxy import LocalDnsProxy, WindowsDnsManager
from agent.enforcer.screentime import (
    FAIL_OPEN_THRESHOLD_SEC,
    ScreenTimeEnforcer,
    TZ_UTC7,
)
from agent.storage.db import LocalStorage

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_60_PATH = REPO_ROOT / "tests" / "fixtures" / "test_domains_60.json"
CATALOG_PATH = REPO_ROOT / "agent" / "data" / "domain_categories.json"


def _make_storage(tmp_path: Path, name: str = "agent.db") -> LocalStorage:
    storage = LocalStorage(tmp_path / name)
    storage.init_db()
    storage.save_device_config(
        device_id="dev-unit-01",
        child_id=3,
        refresh_token="refresh-placeholder",
        policy_secret="secret-placeholder",
    )
    return storage


def _full_schedule(value: int = 1) -> list[list[int]]:
    return [[value] * 48 for _ in range(7)]


def _base_policy(**overrides: Any) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "policy_version": 1,
        "daily_quota_min": {"weekday": 60, "weekend": 120},
        "weekly_schedule": _full_schedule(1),
        "grace_period_sec": 60,
        "schedule_grace_sec": 3,
        "offline_fail_open_days": 4,
        "app_control": {
            "mode": "BLOCKLIST",
            "blocked_apps": [],
            "allowed_apps": [],
            "group_budgets": [
                {
                    "group_id": "study",
                    "apps": ["anki.exe"],
                    "daily_limit_min": None,
                    "kill_on_lock": False,
                },
                {
                    "group_id": "games",
                    "apps": ["solitaire.exe"],
                    "daily_limit_min": 1,
                    "kill_on_lock": True,
                },
            ],
        },
        "dns_control": {
            "enforce_safesearch": True,
            "blocked_categories": ["social_media", "games", "inappropriate"],
            "blocked_domains": [],
            "allowed_domains": [],
        },
    }
    policy.update(overrides)
    return policy


class _FakeProcess:
    def __init__(self, pid: int, name: str, exe: str) -> None:
        self.pid = pid
        self.info = {"pid": pid, "name": name, "exe": exe}
        self.terminated = False
        self.killed = False

    def name(self) -> str:
        return self.info["name"]

    def exe(self) -> str:
        return self.info["exe"]

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True


def _fake_upstream_resolver(raw_query: bytes, upstream: tuple[str, int], timeout: float) -> bytes:
    req = DNSRecord.parse(raw_query)
    reply = DNSRecord(
        DNSHeader(id=req.header.id, qr=1, aa=1, ra=1, rcode=RCODE.NOERROR),
        q=req.q,
    )
    if req.q.qtype in (QTYPE.A, QTYPE.ANY):
        reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=120))
    return reply.pack()


# ---------------------------------------------------------------------------
# F1 — ScreenTimeEnforcer & AppController Group Budgets
# ---------------------------------------------------------------------------


def test_01_f1_weekday_weekend_quota_warnings_grace_and_lock(tmp_path: Path) -> None:
    """Weekday vs weekend quota, 10/5/1 min warnings, 60s grace period, then mocked lock."""
    storage = _make_storage(tmp_path)
    mono = [1000.0]
    # Monday 2026-12-14 10:00 UTC+7 (weekday -> 15 min = 900s)
    wall = [datetime(2026, 12, 14, 10, 0, 0, tzinfo=TZ_UTC7)]
    warnings: list[int] = []
    locks: list[str] = []

    enforcer = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=_base_policy(daily_quota_min={"weekday": 15, "weekend": 30}),
        dry_run=False,
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: (locks.append("locked") or True),
        on_warning=lambda rem_min, _rem_sec: warnings.append(rem_min),
    )

    assert enforcer.daily_quota_sec == 900

    # Advance 15 minutes in 5s increments to trigger 10, 5, 1 minute warnings
    for _ in range(180):
        mono[0] += 5.0
        wall[0] += timedelta(seconds=5)
        enforcer.tick()

    assert 600 in warnings and 300 in warnings and 60 in warnings
    assert not enforcer.lock_active
    assert len(locks) == 0

    # Still within 60s grace period at +55s
    for _ in range(11):
        mono[0] += 5.0
        wall[0] += timedelta(seconds=5)
        enforcer.tick()
    assert not enforcer.lock_active

    # Exceed 60s grace period -> real lock callback fires
    mono[0] += 6.0
    wall[0] += timedelta(seconds=6)
    enforcer.tick()
    assert enforcer.lock_active is True
    assert len(locks) >= 1

    # Weekend check (Saturday 2026-12-19 10:00 UTC+7 -> 30 min = 1800s)
    wall[0] = datetime(2026, 12, 19, 10, 0, 0, tzinfo=TZ_UTC7)
    mono[0] += 1.0
    enforcer.tick()
    assert enforcer.daily_quota_sec == 1800
    storage.close()


def test_02_f1_weekly_schedule_7x48_locks_within_5s(tmp_path: Path) -> None:
    """Outside 7x48 schedule locks within <= 5s (schedule_grace_sec = 3s)."""
    storage = _make_storage(tmp_path)
    mono = [2000.0]
    # Monday 10:00 UTC+7 -> day_idx=0, slot_idx=20
    wall = [datetime(2026, 12, 14, 10, 0, 0, tzinfo=TZ_UTC7)]
    schedule = _full_schedule(1)
    schedule[0][20] = 0  # Disallow Monday 10:00-10:30
    locks: list[str] = []

    enforcer = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=_base_policy(weekly_schedule=schedule, schedule_grace_sec=3),
        dry_run=False,
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: (locks.append("locked") or True),
    )

    # Tick 1s..4s -> must lock within <= 5s
    for _ in range(4):
        mono[0] += 1.0
        wall[0] += timedelta(seconds=1)
        enforcer.tick()

    assert enforcer.lock_active is True
    assert enforcer.lock_reason in ("outside_schedule", "schedule_restricted")
    assert len(locks) >= 1
    storage.close()


def test_03_f1_idle_5min_and_clock_rollback_3h_and_date_rollback(tmp_path: Path) -> None:
    """Idle >= 5 min pauses counting; rolling clock back 3h or date back 1d cannot increase quota."""
    storage = _make_storage(tmp_path)
    mono = [3000.0]
    wall = [datetime(2026, 12, 14, 14, 0, 0, tzinfo=TZ_UTC7)]
    idle = [0.0]
    locked = [False]

    enforcer = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=_base_policy(),
        dry_run=True,
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: idle[0],
        is_locked_fn=lambda: locked[0],
    )

    # Active 10s
    mono[0] += 10.0
    wall[0] += timedelta(seconds=10)
    enforcer.tick()
    assert enforcer.quota_used_sec == pytest.approx(10.0, abs=0.1)

    # Idle 305s (>= 5 min) -> must NOT count
    idle[0] = 305.0
    mono[0] += 10.0
    wall[0] += timedelta(seconds=10)
    enforcer.tick()
    assert enforcer.quota_used_sec == pytest.approx(10.0, abs=0.1)

    # Locked screen -> must NOT count
    idle[0] = 0.0
    locked[0] = True
    mono[0] += 10.0
    wall[0] += timedelta(seconds=10)
    enforcer.tick()
    assert enforcer.quota_used_sec == pytest.approx(10.0, abs=0.1)

    # Resume active AND roll system clock back 3 hours -> quota_used_sec still increases!
    locked[0] = False
    wall[0] -= timedelta(hours=3)
    mono[0] += 10.0
    enforcer.tick()
    assert enforcer.quota_used_sec == pytest.approx(20.0, abs=0.1)

    # Roll system date back 1 full day -> must NOT reset quota_used_sec!
    wall[0] -= timedelta(days=1)
    mono[0] += 5.0
    enforcer.tick()
    assert enforcer.quota_used_sec == pytest.approx(25.0, abs=0.1)
    storage.close()


def test_04_f1_offline_fail_open_after_n_days(tmp_path: Path) -> None:
    """Offline > N days (4 days = 345,600s per contract) triggers fail-open and suspends locking."""
    storage = _make_storage(tmp_path)
    wall = [datetime(2026, 12, 14, 10, 0, 0, tzinfo=TZ_UTC7)]
    mono = [4000.0]
    last_contact = int(wall[0].timestamp()) - (FAIL_OPEN_THRESHOLD_SEC + 60)
    storage.update_sync_state(last_server_contact_ts=last_contact)

    locks: list[str] = []
    enforcer = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=_base_policy(daily_quota_min={"weekday": 1, "weekend": 1}, grace_period_sec=5),
        dry_run=False,
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: (locks.append("locked") or True),
    )

    assert FAIL_OPEN_THRESHOLD_SEC == 4 * 86400
    assert enforcer.fail_open_active is True

    # Exceed quota + grace while fail-open -> still counts, NEVER locks
    for _ in range(15):
        mono[0] += 5.0
        wall[0] += timedelta(seconds=5)
        snap = enforcer.tick()
    assert snap["status"] == "FAIL_OPEN"
    assert enforcer.quota_used_sec >= 70.0
    assert enforcer.lock_active is False
    assert len(locks) == 0

    # Reconnect clears fail-open -> enforcement resumes cleanly
    storage.update_sync_state(last_server_contact_ts=int(wall[0].timestamp()))
    enforcer.set_fail_open(False)
    assert enforcer.fail_open_active is False
    storage.close()


def test_05_f1_independent_group_budgets_study_null_vs_games(tmp_path: Path) -> None:
    """Study group (daily_limit_min=null) is unlimited while Games group enforces its own counter."""
    storage = _make_storage(tmp_path)
    mono = [5000.0]
    wall = [datetime(2026, 12, 14, 10, 0, 0, tzinfo=TZ_UTC7)]

    anki = _FakeProcess(1001, "anki.exe", str(tmp_path / "anki.exe"))
    solitaire = _FakeProcess(1002, "solitaire.exe", str(tmp_path / "solitaire.exe"))
    procs = [anki, solitaire]

    controller = AppController(
        storage=storage,
        policy_dict=_base_policy(grace_period_sec=5),
        scan_interval_sec=0.0,
        dry_run=False,
        process_iter_fn=lambda: list(procs),
        wait_procs_fn=lambda ps, _t: (ps, []),
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
    )

    assert controller.group_budgets["study"].limit_sec is None
    assert controller.group_budgets["games"].limit_sec == 60

    # Run 70s in 5s steps (exceeds games 60s + 5s grace)
    for _ in range(14):
        mono[0] += 5.0
        wall[0] += timedelta(seconds=5)
        controller.tick(
            delta=5.0,
            now_mono=mono[0],
            is_counting=True,
            lock_active=False,
            fail_open=False,
            today_str="2026-12-14",
        )

    assert solitaire.terminated is True
    assert anki.terminated is False
    assert controller.group_used_sec["study"] >= 60.0
    assert controller.group_used_sec["games"] >= 60.0
    storage.close()


# ---------------------------------------------------------------------------
# F2 — AppController SHA-256 Rename Detection & LocalDnsProxy
# ---------------------------------------------------------------------------


def test_06_f2_app_controller_sha256_detects_renamed_executable(tmp_path: Path) -> None:
    """Renaming notepad.exe -> game.exe is still caught via SHA-256 hash and emits app_blocked."""
    storage = _make_storage(tmp_path)
    orig_bin = tmp_path / "notepad.exe"
    orig_bin.write_bytes(b"MZ-familio-test-binary-payload-v1")
    target_sha = hashlib.sha256(orig_bin.read_bytes()).hexdigest()

    renamed_bin = tmp_path / "game.exe"
    renamed_bin.write_bytes(orig_bin.read_bytes())

    fake_proc = _FakeProcess(2001, "game.exe", str(renamed_bin))
    blocked_events: list[dict[str, Any]] = []

    policy = _base_policy()
    policy["app_control"]["blocked_apps"] = [
        {"name": "notepad.exe", "sha256": target_sha}
    ]

    mono = [6000.0]
    controller = AppController(
        storage=storage,
        policy_dict=policy,
        scan_interval_sec=0.0,
        dry_run=False,
        process_iter_fn=lambda: [fake_proc],
        wait_procs_fn=lambda ps, _t: (ps, []),
        monotonic_fn=lambda: mono[0],
        on_block=lambda info: blocked_events.append(info),
    )

    mono[0] += 2.0
    controller.tick(
        delta=2.0,
        now_mono=mono[0],
        is_counting=True,
        lock_active=False,
        fail_open=False,
        today_str="2026-12-14",
    )

    assert fake_proc.terminated is True
    assert len(blocked_events) == 1
    assert blocked_events[0]["match_by"] == "sha256"
    assert blocked_events[0]["reason"] == "blacklist"
    storage.close()


def test_07_f2_dns_proxy_blocks_domain_and_subdomains(tmp_path: Path) -> None:
    """LocalDnsProxy blocks exact domain and all subdomains via NXDOMAIN without false suffix match."""
    storage = _make_storage(tmp_path)
    proxy = LocalDnsProxy(
        storage=storage,
        policy=_base_policy(),
        port=0,
        upstream_resolver=_fake_upstream_resolver,
    )

    for blocked in ("tiktok.com", "m.tiktok.com", "api.v2.tiktok.com"):
        resp = DNSRecord.parse(proxy.handle_raw_query(DNSRecord.question(blocked, "A").pack()))
        assert resp.header.rcode == RCODE.NXDOMAIN

    # Must NOT false-block unrelated suffix domain
    ok_resp = DNSRecord.parse(proxy.handle_raw_query(DNSRecord.question("my-tiktok.com", "A").pack()))
    assert ok_resp.header.rcode == RCODE.NOERROR
    storage.close()


def test_08_f2_dns_60_domains_accuracy_and_zero_edu_false_positives(tmp_path: Path) -> None:
    """60-domain fixture achieves >= 95% block accuracy and 0% false positives on 20 education domains."""
    fixture = json.loads(FIXTURE_60_PATH.read_text(encoding="utf-8"))
    assert len(fixture["education"]) == 20
    assert len(fixture["entertainment"]) == 10
    assert len(fixture["social_media"]) == 8
    assert len(fixture["games"]) == 7
    assert len(fixture["doh_endpoints"]) == 5
    assert len(fixture["inappropriate"]) == 10
    for dom in fixture["inappropriate"]:
        assert dom.endswith((".example", ".test")), f"Non-RFC2606 domain: {dom}"

    storage = _make_storage(tmp_path)
    proxy = LocalDnsProxy(
        storage=storage,
        policy=_base_policy(),
        port=0,
        upstream_resolver=_fake_upstream_resolver,
    )

    # 1. Education (20) & Entertainment (10) -> must be ALLOWED (0% false positives)
    edu_fp = 0
    for dom in fixture["education"]:
        resp = DNSRecord.parse(proxy.handle_raw_query(DNSRecord.question(dom, "A").pack()))
        if resp.header.rcode != RCODE.NOERROR:
            edu_fp += 1
    assert edu_fp == 0

    for dom in fixture["entertainment"]:
        resp = DNSRecord.parse(proxy.handle_raw_query(DNSRecord.question(dom, "A").pack()))
        assert resp.header.rcode == RCODE.NOERROR

    # 2. Blocked groups (8 + 7 + 5 + 10 = 30) -> must block >= 95%
    blocked_targets = (
        fixture["social_media"]
        + fixture["games"]
        + fixture["doh_endpoints"]
        + fixture["inappropriate"]
    )
    blocked_hits = 0
    for dom in blocked_targets:
        resp = DNSRecord.parse(proxy.handle_raw_query(DNSRecord.question(dom, "A").pack()))
        if resp.header.rcode == RCODE.NXDOMAIN:
            blocked_hits += 1

    accuracy = blocked_hits / len(blocked_targets)
    assert accuracy >= 0.95, f"Block accuracy too low: {accuracy:.2%}"
    storage.close()


def test_09_f2_dns_safesearch_and_doh_canary_nxdomain(tmp_path: Path) -> None:
    """SafeSearch CNAME+A enforced for Google/Bing/YouTube; DoH canary returns NXDOMAIN."""
    storage = _make_storage(tmp_path)
    proxy = LocalDnsProxy(
        storage=storage,
        policy=_base_policy(),
        port=0,
        upstream_resolver=_fake_upstream_resolver,
    )

    expected_cnames = {
        "www.google.com": "forcesafesearch.google.com",
        "www.bing.com": "strict.bing.com",
        "www.youtube.com": "restrict.youtube.com",
    }
    for domain, cname_target in expected_cnames.items():
        resp = DNSRecord.parse(proxy.handle_raw_query(DNSRecord.question(domain, "A").pack()))
        assert resp.header.rcode == RCODE.NOERROR
        rr_texts = [str(rr.rdata).rstrip(".").lower() for rr in resp.rr]
        assert cname_target in rr_texts

    # DoH canary domain must return NXDOMAIN
    canary = DNSRecord.parse(
        proxy.handle_raw_query(DNSRecord.question("use-application-dns.net", "A").pack())
    )
    assert canary.header.rcode == RCODE.NXDOMAIN
    storage.close()


def test_10_f2_windows_dns_manager_backup_and_restore_mocked(tmp_path: Path) -> None:
    """WindowsDnsManager backs up adapters, applies 127.0.0.1, and restores cleanly on exit (mocked)."""
    backup_file = tmp_path / "dns_backup.json"
    applied_calls: list[tuple[str, str]] = []
    restored_calls: list[str] = []
    flushed = [0]

    fake_adapters = [
        {
            "alias": "Wi-Fi",
            "if_index": 12,
            "ipv4_dhcp": True,
            "ipv4_servers": ["192.168.1.1"],
            "ipv6_dhcp": True,
            "ipv6_servers": [],
        }
    ]

    mgr = WindowsDnsManager(
        backup_path=backup_file,
        adapter_probe_fn=lambda: list(fake_adapters),
        apply_adapter_fn=lambda adapter, v4, _v6: applied_calls.append((adapter["alias"], v4)),
        restore_adapter_fn=lambda adapter: restored_calls.append(adapter["alias"]),
        flush_dns_fn=lambda: flushed.__setitem__(0, flushed[0] + 1),
        is_admin_fn=lambda: True,
    )

    mgr.apply_local_dns()
    assert backup_file.exists()
    assert applied_calls == [("Wi-Fi", "127.0.0.1")]

    mgr.restore_dns()
    assert restored_calls == ["Wi-Fi"]
    assert flushed[0] >= 2


def test_11_f2_domain_categories_catalog_validation() -> None:
    """domain_categories.json has >= 200 domains, all 6 groups, and zero real adult domains."""
    data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    required_groups = [
        "education",
        "entertainment",
        "social_media",
        "games",
        "inappropriate",
        "uncategorized",
    ]
    total = 0
    for grp in required_groups:
        assert grp in data and isinstance(data[grp], list) and len(data[grp]) >= 20
        total += len(data[grp])

    assert total >= 200, f"Expected >= 200 domains, got {total}"
    for dom in data["inappropriate"]:
        assert dom.endswith((".example", ".test")), f"Unsafe inappropriate domain: {dom}"
    assert len(data.get("doh_endpoints", [])) >= 5
    assert "use-application-dns.net" in data.get("doh_canary_domains", [])


def test_12_f4_pause_mode_2_hours_suspends_all_enforcers_and_auto_resumes(tmp_path: Path) -> None:
    """2-hour pause mode suspends ScreenTime counting/locking, AppController blocking, and DNS blocking; auto-resumes on expiry."""
    storage = _make_storage(tmp_path)
    wall = [datetime(2026, 12, 14, 10, 0, 0, tzinfo=TZ_UTC7)]
    mono = [7000.0]
    locks: list[str] = []

    policy = _base_policy(daily_quota_min={"weekday": 1, "weekend": 1}, grace_period_sec=5)
    policy["app_control"]["blocked_apps"] = [{"name": "blockedgame.exe"}]

    screentime = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=policy,
        dry_run=False,
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: (locks.append("locked") or True),
    )

    fake_proc = _FakeProcess(3001, "blockedgame.exe", str(tmp_path / "blockedgame.exe"))
    app_ctrl = AppController(
        storage=storage,
        policy_dict=policy,
        scan_interval_sec=0.0,
        dry_run=False,
        process_iter_fn=lambda: [fake_proc],
        wait_procs_fn=lambda ps, _t: (ps, []),
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
    )

    dns_proxy = LocalDnsProxy(
        storage=storage,
        policy=policy,
        port=0,
        upstream_resolver=_fake_upstream_resolver,
    )

    # Activate 2-hour pause mode
    now_ts = int(wall[0].timestamp())
    pause_until = now_ts + 7200
    screentime.set_pause_until(pause_until)
    app_ctrl.set_pause_until(pause_until)
    dns_proxy.set_pause_until(int(time.time()) + 7200)

    # 1. ScreenTime must NOT count and must NOT lock during pause
    for _ in range(15):
        mono[0] += 5.0
        wall[0] += timedelta(seconds=5)
        snap = screentime.tick()
    assert snap["status"] == "PAUSED"
    assert snap["pause_active"] is True
    assert screentime.quota_used_sec == 0.0
    assert screentime.lock_active is False
    assert len(locks) == 0

    # 2. AppController must NOT terminate blocked app during pause
    app_ctrl.tick(
        delta=5.0,
        now_mono=mono[0],
        is_counting=False,
        lock_active=False,
        fail_open=True,  # coordinator passes fail_open or pause_active
        today_str="2026-12-14",
    )
    assert fake_proc.terminated is False

    # 3. DNS Proxy allows previously blocked domain during pause
    paused_dns = DNSRecord.parse(dns_proxy.handle_raw_query(DNSRecord.question("tiktok.com", "A").pack()))
    assert paused_dns.header.rcode == RCODE.NOERROR

    # 4. After pause expires -> all 3 enforcers auto-resume enforcement
    wall[0] = datetime.fromtimestamp(pause_until + 5, tz=TZ_UTC7)
    mono[0] += 5.0
    snap_after = screentime.tick()
    assert snap_after["pause_active"] is False
    assert screentime.pause_until == 0
    assert screentime.quota_used_sec > 0.0

    app_ctrl.set_pause_until(0)
    app_ctrl.tick(
        delta=5.0,
        now_mono=mono[0] + 5.0,
        is_counting=True,
        lock_active=False,
        fail_open=False,
        today_str="2026-12-14",
    )
    assert fake_proc.terminated is True

    dns_proxy.set_pause_until(int(time.time()) - 5)
    resumed_dns = DNSRecord.parse(dns_proxy.handle_raw_query(DNSRecord.question("tiktok.com", "A").pack()))
    assert resumed_dns.header.rcode == RCODE.NXDOMAIN
    storage.close()


def test_13_f2_collect_user_apps_filters_windows_core_and_resolves_friendly_names(tmp_path: Path) -> None:
    """AppController.collect_user_apps filters Windows core/Familio processes and resolves friendly display names."""
    storage = _make_storage(tmp_path)
    procs = [
        _FakeProcess(4, "System", ""),
        _FakeProcess(100, "explorer.exe", r"C:\Windows\explorer.exe"),
        _FakeProcess(101, "svchost.exe", r"C:\Windows\System32\svchost.exe"),
        _FakeProcess(102, "dwm.exe", r"C:\Windows\System32\dwm.exe"),
        _FakeProcess(103, "csrss.exe", r"C:\Windows\System32\csrss.exe"),
        _FakeProcess(104, "RuntimeBroker.exe", r"C:\Windows\System32\RuntimeBroker.exe"),
        _FakeProcess(105, "Taskmgr.exe", r"C:\Windows\System32\Taskmgr.exe"),
        _FakeProcess(106, "SearchHost.exe", r"C:\Windows\SystemApps\SearchHost.exe"),
        _FakeProcess(107, "familio_agent.exe", r"C:\Program Files\Familio\familio_agent.exe"),
        _FakeProcess(201, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        _FakeProcess(202, "RobloxPlayerBeta.exe", r"C:\Users\Kid\AppData\Local\Roblox\RobloxPlayerBeta.exe"),
        _FakeProcess(203, "acs.exe", r"C:\Games\Assetto Corsa\acs.exe"),
        _FakeProcess(204, "Discord.exe", r"C:\Users\Kid\AppData\Local\Discord\Discord.exe"),
    ]
    controller = AppController(
        storage=storage,
        policy_dict=_base_policy(),
        process_iter_fn=lambda: procs,
    )
    collected = controller.collect_user_apps(now_ts=1_700_000_000)
    by_exe = {item["exe_name"]: item for item in collected}

    # Core Windows & Familio processes MUST be excluded
    for forbidden in (
        "system",
        "explorer.exe",
        "svchost.exe",
        "dwm.exe",
        "csrss.exe",
        "runtimebroker.exe",
        "taskmgr.exe",
        "searchhost.exe",
        "familio_agent.exe",
    ):
        assert forbidden not in by_exe

    # User apps present with friendly names
    assert by_exe["chrome.exe"]["display_name"] == "Google Chrome"
    assert by_exe["robloxplayerbeta.exe"]["display_name"] == "Roblox"
    assert by_exe["acs.exe"]["display_name"] == "Assetto Corsa"
    assert by_exe["discord.exe"]["display_name"] == "Discord"
    assert all(item["is_running"] is True for item in collected)
    storage.close()


def test_14_os_detection_windows_11_vs_windows_10() -> None:
    """detect_os_display_name returns 'Windows 11' for build >= 22000 and 'Windows 10' for build < 22000."""
    from agent.utils.os_info import detect_os_display_name

    assert detect_os_display_name(system_name="Windows", release="10", version="10.0.22631", build=22631) == "Windows 11"
    assert detect_os_display_name(system_name="Windows", release="10", version="10.0.22000") == "Windows 11"
    assert detect_os_display_name(system_name="Windows", release="10", version="10.0.19045", build=19045) == "Windows 10"
    assert detect_os_display_name(system_name="Windows", release="10", version="10.0.19045") == "Windows 10"
    detailed = detect_os_display_name(
        include_details=True, system_name="Windows", release="10", version="10.0.26100", arch="AMD64"
    )
    assert detailed.startswith("Windows 11")
    assert "26100" in detailed


def test_15_afk_60s_computer_activity_and_app_launch_debounce(tmp_path: Path) -> None:
    """AFK >= 60s records 'Máy tính'; new user app launches emit friendly app_start with 5s debounce and ignore system procs."""
    storage = _make_storage(tmp_path)
    procs: list[_FakeProcess] = [
        _FakeProcess(4, "System", ""),
        _FakeProcess(100, "explorer.exe", r"C:\Windows\explorer.exe"),
        _FakeProcess(201, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    ]
    fg_state = {"val": (201, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe")}

    controller = AppController(
        storage=storage,
        policy_dict=_base_policy(),
        scan_interval_sec=0.0,
        process_iter_fn=lambda: list(procs),
        foreground_proc_fn=lambda: fg_state["val"],
        afk_threshold_sec=60.0,
        launch_cooldown_sec=5.0,
    )

    # 1. AFK < 60s with Chrome in foreground -> "Google Chrome"
    assert controller.resolve_active_activity_subject(idle_sec=10.0) == "Google Chrome"
    # AFK >= 60s -> "Máy tính"
    assert controller.resolve_active_activity_subject(idle_sec=60.0) == "Máy tính"
    assert controller.resolve_active_activity_subject(idle_sec=120.0) == "Máy tính"
    # System process in foreground -> "Máy tính"
    fg_state["val"] = (100, "explorer.exe", r"C:\Windows\explorer.exe")
    assert controller.resolve_active_activity_subject(idle_sec=2.0) == "Máy tính"

    # 2. First scan seeds already-running apps without spamming launches
    launched_0 = controller.detect_new_user_app_launches(now_mono=100.0, now_utc_ts=1_700_000_000)
    assert launched_0 == []

    # 3. System process spawns + Roblox spawns -> ONLY Roblox fires app_start with friendly name
    procs.append(_FakeProcess(102, "svchost.exe", r"C:\Windows\System32\svchost.exe"))
    procs.append(_FakeProcess(202, "RobloxPlayerBeta.exe", r"C:\Users\Kid\AppData\Local\Roblox\RobloxPlayerBeta.exe"))
    launched_1 = controller.detect_new_user_app_launches(now_mono=102.0, now_utc_ts=1_700_000_002)
    assert len(launched_1) == 1
    assert launched_1[0]["subject"] == "Roblox"

    # 4. Close & reopen Roblox within 5s cooldown -> debounced (no duplicate popup)
    procs.pop()
    controller.detect_new_user_app_launches(now_mono=103.0, now_utc_ts=1_700_000_003)
    procs.append(_FakeProcess(203, "RobloxPlayerBeta.exe", r"C:\Users\Kid\AppData\Local\Roblox\RobloxPlayerBeta.exe"))
    launched_2 = controller.detect_new_user_app_launches(now_mono=104.0, now_utc_ts=1_700_000_004)
    assert launched_2 == []

    # 5. After 5s cooldown expires -> reopening fires again
    procs.pop()
    controller.detect_new_user_app_launches(now_mono=108.0, now_utc_ts=1_700_000_008)
    procs.append(_FakeProcess(204, "RobloxPlayerBeta.exe", r"C:\Users\Kid\AppData\Local\Roblox\RobloxPlayerBeta.exe"))
    launched_3 = controller.detect_new_user_app_launches(now_mono=109.0, now_utc_ts=1_700_000_009)
    assert len(launched_3) == 1 and launched_3[0]["subject"] == "Roblox"

    # 6. Live foreground activity records "Máy tính" when AFK >= 60s
    controller._record_foreground_activity(delta=20.0, idle_sec=75.0, now_utc_ts=int(time.time()))
    live_apps = controller.get_live_today_activity_apps()
    assert any(a["name"] == "Máy tính" and a["duration_sec"] >= 20 for a in live_apps)
    storage.close()


def test_16_lock_failure_returns_failed_and_parent_lock_overrides_pause(tmp_path: Path) -> None:
    """Real-mode LOCK returns FAILED when LockWorkStation returns False; parent LOCK overrides active PAUSE."""
    from agent.network.command_dispatcher import CommandDispatcher

    storage = _make_storage(tmp_path)
    wall_dt = datetime(2026, 3, 2, 14, 0, tzinfo=TZ_UTC7)
    wall = lambda: wall_dt
    mono = [100.0]

    # 1. LockWorkStation returning False in real mode -> CommandDispatcher MUST report FAILED
    st_fail = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=_base_policy(),
        dry_run=False,
        wall_time_fn=wall,
        monotonic_fn=lambda: mono[0],
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: False,
    )
    disp_fail = CommandDispatcher(storage=storage, screentime=st_fail, safe_mode=False)
    res_fail = disp_fail.dispatch({"command_id": 501, "type": "LOCK", "payload": {"reason": "Test lock fail"}})
    assert res_fail.status == "FAILED"
    assert "LockWorkStation" in res_fail.detail

    # 2. Parent LOCK during active PAUSE clears pause_until and stays locked across ticks
    locks: list[str] = []
    st_ok = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=_base_policy(),
        dry_run=False,
        wall_time_fn=wall,
        monotonic_fn=lambda: mono[0],
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: (locks.append("locked") or True),
    )
    disp_ok = CommandDispatcher(storage=storage, screentime=st_ok, safe_mode=False)
    now_ts = int(wall().timestamp())
    st_ok.set_pause_until(now_ts + 7200)
    assert st_ok.is_paused(now_utc_ts=now_ts) is True

    res_lock = disp_ok.dispatch({"command_id": 502, "type": "LOCK", "payload": {"reason": "Khóa khẩn cấp"}})
    assert res_lock.status == "EXECUTED"
    assert len(locks) == 1
    assert st_ok.lock_active is True
    assert st_ok.pause_until == 0

    # Even if pause_until is set again while manual lock is active, tick() MUST NOT auto-unlock
    st_ok.pause_until = now_ts + 3600
    mono[0] += 1.0
    snap = st_ok.tick()
    assert snap["lock_active"] is True
    assert snap["status"] == "LOCKED"

    # UNLOCK records 'unlocked' event in LocalStorage event_queue
    res_unlock = disp_ok.dispatch({"command_id": 503, "type": "UNLOCK", "payload": {"reason": "parent_unlock"}})
    assert res_unlock.status == "EXECUTED"
    batch = storage.get_unsynced_batch(limit=50)
    assert batch is not None
    assert any(ev["type"] == "unlocked" for ev in batch[1])
    storage.close()


def test_17_is_user_reportable_app_filters_noisy_helpers_and_keeps_roblox() -> None:
    """is_user_reportable_app rejects noisy background helpers and still detects Roblox (Win32 & UWP / AccessDenied)."""
    from agent.enforcer.app_controller import is_user_reportable_app, resolve_friendly_app_name

    for noisy in (
        "RobloxCrashHandler.exe",
        "obs-ffmpeg-mux.exe",
        "HPPrinterHealthMonitor.exe",
        "Lenovo.Vantage.AddinHost.Amd64.exe",
        "MoUsoCoreWorker.exe",
        "GameBarFTServer.exe",
        "GameBar.exe",
        "AppUpdater.exe",
        "Setup.exe",
        "Installer.exe",
    ):
        assert is_user_reportable_app(pid=4000, name=noisy, exe_path=None) is False, f"Should filter {noisy}"

    # Roblox Win32 (even with exe_path=None from AccessDenied) & Roblox Microsoft Store UWP
    assert is_user_reportable_app(pid=4001, name="RobloxPlayerBeta.exe", exe_path=None) is True
    assert resolve_friendly_app_name("RobloxPlayerBeta.exe", None) == "Roblox"
    assert is_user_reportable_app(pid=4002, name="Windows10Universal.exe", exe_path=None) is True
    assert resolve_friendly_app_name("Windows10Universal.exe", None) == "Roblox"
    for oem_noise in ("Storedesktopextension.exe", "EdgeGameAssist.exe", "ConfigServiceAgent.exe"):
        assert is_user_reportable_app(pid=4003, name=oem_noise, exe_path=None) is False


def test_18_roblox_usage_exceeds_60s_with_access_denied_fallback(tmp_path: Path) -> None:
    """Active Roblox counts > 60s in group_used_sec and live activity (friendly 'Roblox') even when foreground AccessDenied occurs."""
    storage = _make_storage(tmp_path)
    pol = _base_policy()
    pol["app_control"]["group_budgets"] = [
        {
            "group_id": "games",
            "daily_limit_min": 45,
            "apps": ["robloxplayerbeta.exe", "windows10universal.exe"],
        }
    ]
    procs = [_FakeProcess(5501, "RobloxPlayerBeta.exe", None)]
    now_wall = [datetime(2026, 12, 25, 14, 0, 0, tzinfo=TZ_UTC7)]
    mono = [100.0]

    controller = AppController(
        storage=storage,
        policy_dict=pol,
        scan_interval_sec=0.0,
        wall_time_fn=lambda: now_wall[0],
        monotonic_fn=lambda: mono[0],
        process_iter_fn=lambda: list(procs),
        # Simulate Roblox Hyperion AccessDenied blocking foreground_proc_fn
        foreground_proc_fn=lambda: None,
    )

    today_str = now_wall[0].strftime("%Y-%m-%d")
    for step in range(1, 76):
        mono[0] += 1.0
        now_wall[0] = datetime(2026, 12, 25, 14, 0, 0, tzinfo=TZ_UTC7) + timedelta(seconds=step)
        controller.tick(
            now_mono=mono[0],
            delta=1.0,
            is_counting=True,
            fail_open=False,
            today_str=today_str,
            lock_active=False,
            idle_sec=2.0,
        )

    assert controller.group_used_sec["games"] >= 70
    live = controller.get_live_today_activity_apps()
    roblox_rows = [r for r in live if r["name"] == "Roblox"]
    assert len(roblox_rows) == 1
    assert roblox_rows[0]["duration_sec"] >= 70
    assert all(not r["name"].lower().endswith(".exe") for r in live)
    storage.close()


def test_19_c3_offline_clock_forward_tamper_and_dynamic_fail_open_days(tmp_path: Path) -> None:
    """C3: Offline +1 day wall-clock forward jump does NOT reset quota and logs clock_tamper_forward; _evaluate_fail_open honors policy.offline_fail_open_days."""
    storage = _make_storage(tmp_path)
    wall = [datetime(2026, 3, 2, 14, 0, 0, tzinfo=TZ_UTC7)]
    mono = [100.0]

    pol = _base_policy(weekday_min=10)
    pol["offline_fail_open_days"] = 2
    st = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=pol,
        dry_run=True,
        wall_time_fn=lambda: wall[0],
        monotonic_fn=lambda: mono[0],
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: True,
    )
    assert st.offline_fail_open_days == 2

    # Accumulate 30 seconds on 2026-03-02
    for _ in range(30):
        mono[0] += 1.0
        wall[0] += timedelta(seconds=1)
        st.tick()
    used_before = st.quota_used_sec
    assert used_before >= 29.0

    # Child manually jumps Windows clock FORWARD by +1 day while monotonic advances only 1s
    mono[0] += 1.0
    wall[0] += timedelta(days=1, seconds=1)
    st.tick()
    assert st.quota_used_sec >= used_before
    assert st.quota_date == "2026-03-02"

    # Subsequent normal ticks must ALSO keep the tampered offset (never reset quota)
    mono[0] += 1.0
    wall[0] += timedelta(seconds=1)
    st.tick()
    assert st.quota_used_sec >= used_before
    assert st.quota_date == "2026-03-02"

    batch = storage.get_unsynced_batch(limit=50)
    assert batch is not None
    assert any(ev["type"] == "quota_warning" and ev["subject"] == "clock_tamper_forward" for ev in batch[1])

    # Dynamic offline_fail_open_days = 2 (172800s): contact 2d+60s ago activates fail-open
    now_ts = int(datetime(2026, 3, 2, 14, 1, 0, tzinfo=TZ_UTC7).timestamp())
    last_contact = now_ts - (2 * 86400 + 60)
    storage.update_sync_state(last_server_contact_ts=last_contact, fail_open_active=False)
    assert st._evaluate_fail_open(now_utc_ts=now_ts, last_server_contact_ts=last_contact) is True

    # With offline_fail_open_days = 5, 2d+60s ago must NOT activate fail-open
    pol_5 = _base_policy(weekday_min=10)
    pol_5["offline_fail_open_days"] = 5
    st.reload_policy(pol_5)
    assert st.offline_fail_open_days == 5
    assert st._evaluate_fail_open(now_utc_ts=now_ts, last_server_contact_ts=last_contact) is False
    storage.close()


def test_20_c8_pause_unchanged_preserves_cache_and_decouples_fail_open(tmp_path: Path) -> None:
    """C8: Unchanged set_pause_until does not clear DNS cache or group grace; Pause does not corrupt sync_state.fail_open_active; add_time respects manual lock & lock_now logs 'locked'."""
    from agent.enforcer.app_controller import EnforcerCoordinator
    from agent.enforcer.dns_proxy import LocalDnsProxy

    storage = _make_storage(tmp_path)
    wall_dt = datetime(2026, 3, 2, 14, 0, 0, tzinfo=TZ_UTC7)
    mono = [100.0]
    pol = _base_policy(weekday_min=90)
    pol["app_control"]["group_budgets"] = [
        {"group_id": "games", "daily_limit_min": 1, "apps": ["game.exe"]}
    ]

    st = ScreenTimeEnforcer(
        storage=storage,
        policy_dict=pol,
        dry_run=True,
        wall_time_fn=lambda: wall_dt,
        monotonic_fn=lambda: mono[0],
        idle_sec_fn=lambda: 0.0,
        is_locked_fn=lambda: False,
        lock_workstation_fn=lambda: True,
    )
    app = AppController(
        storage=storage,
        policy_dict=pol,
        dry_run=True,
        scan_interval_sec=0.0,
        wall_time_fn=lambda: wall_dt,
        monotonic_fn=lambda: mono[0],
        process_iter_fn=lambda: [],
    )
    dns = LocalDnsProxy(
        storage=storage,
        port=0,
    )

    # 1. Repeated set_pause_until(0) does NOT clear DNS cache or exhausted app group state
    dns.cache.put("example.edu", "A", b"\x00\x01\x81\x80\x00\x00\x00\x00\x00\x00\x00\x00", ttl=60)
    app._group_grace_start_mono["games"] = 90.0
    app._group_exhausted_today.add("games")
    dns.set_pause_until(0)
    app.set_pause_until(0)
    assert len(dns.cache) == 1
    assert "games" in app._group_grace_start_mono
    assert "games" in app._group_exhausted_today

    # 2. Pause mode must NOT overwrite fail_open_active in AppController or SQLite sync_state
    now_ts = int(wall_dt.timestamp())
    coord = EnforcerCoordinator(storage=storage, screentime=st, app_controller=app)
    st.set_pause_until(now_ts + 3600)
    app.set_pause_until(now_ts + 3600)
    mono[0] += 1.0
    coord.tick()
    assert app.fail_open_active is False
    assert storage.get_sync_state()["fail_open_active"] is False

    # 3. Manual LOCK records 'locked' event and add_time() must NOT unlock manual lock
    st.set_pause_until(0)
    st.lock_now(reason="manual_lock")
    assert st.lock_active is True
    assert st._manual_lock_active is True
    st.add_time(15)
    assert st.lock_active is True
    assert st._manual_lock_active is True
    batch = storage.get_unsynced_batch(limit=50)
    assert batch is not None
    assert any(ev["type"] == "locked" for ev in batch[1])
    storage.close()





