"""
Module quản lý SQLite (chế độ WAL) cho OGK-Server.
Tuân thủ đặc tả docs/api_contract_v1.md.
"""

from contextlib import contextmanager
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Iterator

try:
    from crypto_utils import encrypt_secret, hash_session_id, is_encrypted_secret, is_hashed_session_id
except ImportError:
    from server.crypto_utils import encrypt_secret, hash_session_id, is_encrypted_secret, is_hashed_session_id

REPO_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = (
    Path(os.environ["OGK_DB_PATH"])
    if os.environ.get("OGK_DB_PATH")
    else (REPO_ROOT / ".runtime" / "server" / "ogk_server.db")
)


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Mở kết nối SQLite với chế độ WAL, tự động tạo thư mục cha, commit/rollback và đóng kết nối."""
    db_file = Path(DB_PATH)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_file, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def build_default_policy() -> dict:
    """Tạo chính sách mặc định hợp lệ khi khởi tạo hồ sơ trẻ mới."""
    weekday_row = [0] * 14 + [1] * 28 + [0] * 6
    weekend_row = [0] * 14 + [1] * 30 + [0] * 4
    return {
        "offline_fail_open_days": 4,
        "clock_skew_threshold_sec": 120,
        "daily_quota_min": {"weekday": 90, "weekend": 150},
        "weekly_schedule": [list(weekday_row) for _ in range(5)] + [list(weekend_row) for _ in range(2)],
        "app_control": {
            "mode": "BLOCKLIST",
            "blocked_apps": [],
            "allowed_apps": [],
            "group_budgets": [
                {
                    "group_id": "study",
                    "daily_limit_min": None,
                    "apps": ["code.exe", "notepad.exe", "winword.exe", "onenote.exe"],
                },
                {
                    "group_id": "games",
                    "daily_limit_min": 45,
                    "apps": [
                        "robloxplayerbeta.exe",
                        "windows10universal.exe",
                        "minecraft.exe",
                        "league of legends.exe",
                    ],
                },
            ],
        },
        "dns_control": {
            "enforce_safesearch": True,
            "blocked_categories": ["social_media", "inappropriate"],
            "blocked_domains": [],
            "allowed_domains": ["khanacademy.org"],
            "category_domains": {
                "education": ["khanacademy.org"],
                "entertainment": ["youtubekids.com"],
                "social_media": ["tiktok.com"],
                "games": ["roblox.com"],
                "inappropriate": ["test-inappropriate.example"],
                "uncategorized": [],
            },
        },
    }


def init_db() -> None:
    """Khởi tạo toàn bộ bảng dữ liệu và thực hiện migration an toàn nếu DB cũ đã tồn tại."""
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS enroll_codes (
                code TEXT PRIMARY KEY,
                child_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                device_display_name TEXT
            );

            CREATE TABLE IF NOT EXISTS devices (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT UNIQUE NOT NULL,
                child_id INTEGER NOT NULL,
                device_fingerprint TEXT NOT NULL,
                device_name TEXT NOT NULL,
                display_name TEXT,
                os_version TEXT NOT NULL,
                agent_version TEXT NOT NULL,
                policy_secret TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                last_heartbeat_at INTEGER,
                last_agent_status TEXT,
                quota_used_sec INTEGER DEFAULT 0,
                tray_ui_alive INTEGER DEFAULT 0,
                fail_open_active INTEGER DEFAULT 0,
                pause_until INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS refresh_tokens (
                token_hash TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (device_id) REFERENCES devices(device_id)
            );

            CREATE TABLE IF NOT EXISTS policies (
                policy_id INTEGER PRIMARY KEY AUTOINCREMENT,
                child_id INTEGER NOT NULL,
                policy_version INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS event_batches (
                idempotency_key TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                accepted_count INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                batch_key TEXT NOT NULL,
                ts INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                child_id INTEGER NOT NULL,
                type TEXT NOT NULL,
                subject TEXT NOT NULL,
                duration_sec INTEGER NOT NULL,
                policy_id INTEGER NOT NULL,
                FOREIGN KEY (batch_key) REFERENCES event_batches(idempotency_key)
            );

            CREATE TABLE IF NOT EXISTS commands (
                command_id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                issued_at INTEGER NOT NULL,
                executed_at INTEGER,
                detail TEXT,
                FOREIGN KEY (device_id) REFERENCES devices(device_id)
            );

            CREATE TABLE IF NOT EXISTS parents (
                parent_id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'parent',
                linked_child_id INTEGER,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS children (
                child_id INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                age_group TEXT NOT NULL DEFAULT '6-11',
                created_at INTEGER NOT NULL,
                FOREIGN KEY (parent_id) REFERENCES parents(parent_id)
            );

            CREATE TABLE IF NOT EXISTS web_sessions (
                session_id TEXT PRIMARY KEY,
                parent_id INTEGER NOT NULL,
                csrf_token TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (parent_id) REFERENCES parents(parent_id)
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                key TEXT PRIMARY KEY,
                failed_count INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER NOT NULL,
                actor_role TEXT NOT NULL,
                child_id INTEGER,
                action TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                old_value_json TEXT,
                new_value_json TEXT,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS unlock_request_decisions (
                event_id INTEGER PRIMARY KEY,
                child_id INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                status TEXT NOT NULL,
                granted_minutes INTEGER NOT NULL DEFAULT 0,
                decided_by INTEGER NOT NULL,
                decided_at INTEGER NOT NULL,
                command_id INTEGER,
                note TEXT,
                FOREIGN KEY (event_id) REFERENCES events(id)
            );

            CREATE TABLE IF NOT EXISTS reward_tasks (
                task_id INTEGER PRIMARY KEY AUTOINCREMENT,
                child_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                reward_min INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                created_at INTEGER NOT NULL,
                child_done_at INTEGER,
                completed_at INTEGER,
                FOREIGN KEY (child_id) REFERENCES children(child_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS device_apps (
                device_id TEXT NOT NULL,
                child_id INTEGER NOT NULL,
                exe_name TEXT NOT NULL,
                display_name TEXT NOT NULL,
                is_running INTEGER NOT NULL DEFAULT 0,
                last_seen_at INTEGER NOT NULL,
                PRIMARY KEY (device_id, exe_name),
                FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE
            );
            """
        )

        # Migration an toàn cho DB cũ
        parent_cols = {r["name"] for r in conn.execute("PRAGMA table_info(parents)").fetchall()}
        if "linked_child_id" not in parent_cols:
            conn.execute("ALTER TABLE parents ADD COLUMN linked_child_id INTEGER")

        dev_cols = {r["name"] for r in conn.execute("PRAGMA table_info(devices)").fetchall()}
        if "display_name" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN display_name TEXT")
        if "pause_until" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN pause_until INTEGER NOT NULL DEFAULT 0")

        code_cols = {r["name"] for r in conn.execute("PRAGMA table_info(enroll_codes)").fetchall()}
        if "device_display_name" not in code_cols:
            conn.execute("ALTER TABLE enroll_codes ADD COLUMN device_display_name TEXT")

        task_cols = {r["name"] for r in conn.execute("PRAGMA table_info(reward_tasks)").fetchall()}
        if "child_done_at" not in task_cols:
            conn.execute("ALTER TABLE reward_tasks ADD COLUMN child_done_at INTEGER")

        # Migration bảo mật C1: mã hóa AES-256-GCM cho devices.policy_secret & web_sessions.csrf_token,
        # và băm SHA-256 cho web_sessions.session_id còn ở dạng plaintext cũ.
        for drow in conn.execute("SELECT seq_id, policy_secret FROM devices").fetchall():
            raw_sec = str(drow["policy_secret"] or "")
            if raw_sec and not is_encrypted_secret(raw_sec):
                conn.execute(
                    "UPDATE devices SET policy_secret = ? WHERE seq_id = ?",
                    (encrypt_secret(raw_sec), int(drow["seq_id"])),
                )

        for srow in conn.execute("SELECT session_id, csrf_token FROM web_sessions").fetchall():
            old_sid = str(srow["session_id"] or "")
            old_csrf = str(srow["csrf_token"] or "")
            new_sid = old_sid if is_hashed_session_id(old_sid) else hash_session_id(old_sid)
            new_csrf = old_csrf if is_encrypted_secret(old_csrf) else encrypt_secret(old_csrf)
            if new_sid != old_sid:
                dup = conn.execute(
                    "SELECT 1 FROM web_sessions WHERE session_id = ?",
                    (new_sid,),
                ).fetchone()
                if dup is not None:
                    conn.execute("DELETE FROM web_sessions WHERE session_id = ?", (old_sid,))
                else:
                    conn.execute(
                        "UPDATE web_sessions SET session_id = ?, csrf_token = ? WHERE session_id = ?",
                        (new_sid, new_csrf, old_sid),
                    )
            elif new_csrf != old_csrf:
                conn.execute(
                    "UPDATE web_sessions SET csrf_token = ? WHERE session_id = ?",
                    (new_csrf, old_sid),
                )


if __name__ == "__main__":
    init_db()
    print(f"Đã khởi tạo SQLite WAL tại: {DB_PATH}")
