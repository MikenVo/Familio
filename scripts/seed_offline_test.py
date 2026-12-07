"""
Khởi tạo tệp SQLite cục bộ hợp lệ cho kiểm thử ngoại tuyến (`--offline`) của Familio Agent.

Dùng đúng `LocalStorage` (SQLite WAL + Windows DPAPI) và cơ chế ký toàn vẹn
`compute_policy_hmac` hiện có trong `agent/storage/`. Tuyệt đối không đụng vào
cơ sở dữ liệu mặc định trong `C:\\ProgramData\\Familio`.

Ví dụ:
    python scripts/seed_offline_test.py --db .\\test_vong2.db --block-domain blocked-demo.test
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import time
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.config import DATA_DIR, DB_PATH
from agent.storage.crypto import compute_policy_hmac
from agent.storage.db import LocalStorage

DEFAULT_DEVICE_ID = "99-11111111-2222-3333-4444-555555555555"
DEFAULT_CHILD_ID = 9
DEFAULT_REFRESH_TOKEN = "offline-test-refresh-token"
DEFAULT_POLICY_SECRET = (
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)


def _configure_utf8_streams() -> None:
    """Đảm bảo stdout/stderr không lỗi encoding cp1252 trên Windows."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _is_default_data_path(target_path: Path) -> bool:
    """Kiểm tra đường dẫn đích có trùng hoặc nằm trong thư mục DB mặc định không."""
    resolved_target = os.path.normcase(str(target_path.resolve()))
    resolved_db = os.path.normcase(str(DB_PATH.resolve()))
    resolved_dir = os.path.normcase(str(DATA_DIR.resolve()))
    if resolved_target == resolved_db:
        return True
    try:
        return os.path.commonpath([resolved_target, resolved_dir]) == resolved_dir
    except ValueError:
        return False


def _normalize_domains(raw_domains: list[str]) -> list[str]:
    """Chuẩn hóa danh sách tên miền (chữ thường, loại dấu chấm đầu/cuối, bỏ trùng)."""
    seen: set[str] = set()
    result: list[str] = []
    for item in raw_domains:
        for part in item.split(","):
            domain = part.strip().lower().strip(".")
            if domain and domain not in seen:
                seen.add(domain)
                result.append(domain)
    return result


def _normalize_sha256_hashes(raw_hashes: list[str]) -> list[str]:
    """Chuẩn hóa và kiểm tra danh sách mã băm SHA-256 (64 ký tự hex chữ thường, bỏ trùng)."""
    seen: set[str] = set()
    result: list[str] = []
    for item in raw_hashes:
        for part in item.split(","):
            digest = part.strip().lower()
            if not digest:
                continue
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError(
                    f"Mã băm SHA-256 không hợp lệ: {part!r} (cần đúng 64 ký tự hex)."
                )
            if digest not in seen:
                seen.add(digest)
                result.append(digest)
    return result


def build_offline_policy(
    blocked_domains: list[str],
    *,
    blocked_app_hashes: list[str] | None = None,
    policy_id: int = 303,
    child_id: int = DEFAULT_CHILD_ID,
    policy_version: int = 1,
) -> dict[str, Any]:
    """Tạo đối tượng Policy hợp lệ theo chuẩn Hợp đồng 1 để kiểm thử ngoại tuyến."""
    normalized_blocked = _normalize_domains(blocked_domains)
    blocked_set = set(normalized_blocked)
    allowed_domains = [
        d for d in ("google.com", "khanacademy.org") if d not in blocked_set
    ]
    normalized_hashes = _normalize_sha256_hashes(blocked_app_hashes or [])
    blocked_apps = [
        {
            "name": f"blocked_app_{digest[:12]}",
            "sha256": digest,
            "sha256_only": True,
            "reason": "Blocked by SHA-256 hash (offline test)",
        }
        for digest in normalized_hashes
    ]

    return {
        "policy_id": policy_id,
        "child_id": child_id,
        "policy_version": policy_version,
        "updated_at": int(time.time()),
        "offline_fail_open_days": 4,
        "clock_skew_threshold_sec": 120,
        "daily_quota_min": {
            "weekday": 120,
            "weekend": 180,
        },
        "weekly_schedule": [[1 for _ in range(48)] for _ in range(7)],
        "app_control": {
            "mode": "BLOCKLIST",
            "blocked_apps": blocked_apps,
            "allowed_apps": [],
            "group_budgets": [],
        },
        "dns_control": {
            "enforce_safesearch": False,
            "blocked_categories": [],
            "blocked_domains": normalized_blocked,
            "allowed_domains": allowed_domains,
            "category_domains": {},
        },
    }


def seed_offline_db(
    db_path: Path,
    blocked_domains: list[str],
    *,
    blocked_app_hashes: list[str] | None = None,
    fail_open_days: float | None = None,
    policy_version: int = 1,
) -> dict[str, Any]:
    """Khởi tạo SQLite, lưu `device_config` (DPAPI), Policy đã ký HMAC-SHA256 và `sync_state`."""
    if _is_default_data_path(db_path):
        raise ValueError(
            f"Từ chối ghi vào đường dẫn DB mặc định ({DATA_DIR}). "
            "Vui lòng chỉ định tệp SQLite cục bộ riêng cho kiểm thử."
        )

    normalized_blocked = _normalize_domains(blocked_domains)
    if not normalized_blocked:
        raise ValueError("Danh sách tên miền cần chặn (--block-domain) không được rỗng.")

    if fail_open_days is not None and fail_open_days < 0:
        raise ValueError("--fail-open-days phải >= 0.")

    policy = build_offline_policy(
        blocked_domains=normalized_blocked,
        blocked_app_hashes=blocked_app_hashes,
        policy_version=policy_version,
    )
    signature = compute_policy_hmac(policy, DEFAULT_POLICY_SECRET)

    last_sync_ts = (
        max(1, int(time.time()) - int(round(fail_open_days * 86400)))
        if fail_open_days is not None
        else 0
    )

    storage = LocalStorage(db_path=db_path)
    try:
        storage.save_device_config(
            device_id=DEFAULT_DEVICE_ID,
            child_id=DEFAULT_CHILD_ID,
            refresh_token=DEFAULT_REFRESH_TOKEN,
            policy_secret=DEFAULT_POLICY_SECRET,
        )
        storage.save_policy(
            policy,
            signature,
            policy_secret_hex=DEFAULT_POLICY_SECRET,
        )
        sync_state = storage.update_sync_state(
            last_sync_success=last_sync_ts,
            fail_open_active=False,
            lock_active=False,
            lock_remaining_sec=0.0,
            lock_reason="",
        )
        saved = storage.get_policy()
        if saved is None:
            raise RuntimeError("Không đọc lại được Policy vừa lưu trong SQLite.")
        saved["sync_state"] = sync_state
        return saved
    finally:
        storage.close()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Khởi tạo SQLite cục bộ hợp lệ (DPAPI + HMAC-SHA256) để kiểm thử "
            "Familio Agent ở chế độ ngoại tuyến (--offline)."
        )
    )
    parser.add_argument(
        "--db",
        type=Path,
        required=True,
        help="Đường dẫn tệp SQLite đích (ví dụ: .\\test_vong2.db). Không cho phép ghi vào C:\\ProgramData\\Familio.",
    )
    parser.add_argument(
        "--block-domain",
        dest="block_domains",
        action="append",
        default=[],
        help="Tên miền cần chặn (có thể lặp lại nhiều lần hoặc ngăn cách bằng dấu phẩy; mặc định: blocked-demo.test).",
    )
    parser.add_argument(
        "--block-app-hash",
        dest="block_app_hashes",
        action="append",
        default=[],
        help="Mã băm SHA-256 (64 ký tự hex) của ứng dụng cần chặn theo schema AppController (có thể lặp lại hoặc ngăn cách bằng dấu phẩy).",
    )
    parser.add_argument(
        "--fail-open-days",
        type=float,
        default=None,
        help="Ghi mốc last_sync_success lùi về N ngày trước trong SQLite để kiểm thử Fail-Open (M5).",
    )
    parser.add_argument(
        "--policy-version",
        type=int,
        default=1,
        help="Phiên bản policy (mặc định: 1).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    _configure_utf8_streams()
    args = parse_args(argv)
    blocked_domains = args.block_domains or ["blocked-demo.test"]

    try:
        saved = seed_offline_db(
            db_path=args.db,
            blocked_domains=blocked_domains,
            blocked_app_hashes=args.block_app_hashes,
            fail_open_days=args.fail_open_days,
            policy_version=args.policy_version,
        )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    dns_ctrl = saved["policy"]["dns_control"]
    app_ctrl = saved["policy"]["app_control"]
    sync_state = saved["sync_state"]
    blocked_hashes = [item["sha256"] for item in app_ctrl["blocked_apps"]]

    print(f"[OK] Đã khởi tạo SQLite kiểm thử ngoại tuyến: {args.db.resolve()}")
    print(f"     policy_id={saved['policy_id']} | policy_version={saved['policy_version']}")
    print(f"     blocked_domains={dns_ctrl['blocked_domains']}")
    print(f"     allowed_domains={dns_ctrl['allowed_domains']}")
    if blocked_hashes:
        print(f"     blocked_app_hashes={blocked_hashes}")
    if args.fail_open_days is not None:
        print(
            f"     last_sync_success={sync_state['last_sync_success']} "
            f"(lùi {args.fail_open_days:g} ngày)"
        )
    print(f"     hmac_signature={saved['signature'][:16]}... (verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
