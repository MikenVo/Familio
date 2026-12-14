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

DB_PATH = (
    Path(os.environ["OGK_DB_PATH"])
    if os.environ.get("OGK_DB_PATH")
    else Path(__file__).parent / "ogk_server.db"
)


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Mở kết nối SQLite với chế độ WAL, tự động commit/rollback và đóng kết nối khi thoát."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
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


def init_db() -> None:
    """Khởi tạo toàn bộ bảng dữ liệu và seed dữ liệu mẫu nếu DB chưa có."""
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS enroll_codes (
                code TEXT PRIMARY KEY,
                child_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS devices (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT UNIQUE NOT NULL,
                child_id INTEGER NOT NULL,
                device_fingerprint TEXT NOT NULL,
                device_name TEXT NOT NULL,
                os_version TEXT NOT NULL,
                agent_version TEXT NOT NULL,
                policy_secret TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                last_heartbeat_at INTEGER,
                last_agent_status TEXT,
                quota_used_sec INTEGER DEFAULT 0,
                tray_ui_alive INTEGER DEFAULT 0,
                fail_open_active INTEGER DEFAULT 0,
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
            """
        )

        # Migration an toàn cho DB cũ: bổ sung cột linked_child_id nếu chưa có
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(parents)").fetchall()}
        if "linked_child_id" not in cols:
            conn.execute("ALTER TABLE parents ADD COLUMN linked_child_id INTEGER")

        # Seed mã enroll mẫu & policy mặc định cho child_id = 3 nếu bảng policies đang trống
        row = conn.execute("SELECT COUNT(*) AS cnt FROM policies").fetchone()
        if row["cnt"] == 0:
            now = int(time.time())
            weekday_row = [0] * 14 + [1] * 28 + [0] * 6
            weekend_row = [0] * 14 + [1] * 30 + [0] * 4
            default_policy = {
                "offline_fail_open_days": 4,
                "clock_skew_threshold_sec": 120,
                "daily_quota_min": {"weekday": 90, "weekend": 150},
                "weekly_schedule": [weekday_row] * 5 + [weekend_row] * 2,
                "app_control": {
                    "mode": "BLOCKLIST",
                    "blocked_apps": [
                        {
                            "name": "game_x.exe",
                            "sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
                            "reason": "Trò chơi bị hạn chế",
                        }
                    ],
                    "allowed_apps": [],
                    "group_budgets": [
                        {
                            "group_id": "study",
                            "daily_limit_min": None,
                            "apps": [
                                {
                                    "name": "winword.exe",
                                    "sha256": "d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3",
                                }
                            ],
                        },
                        {
                            "group_id": "games",
                            "daily_limit_min": 45,
                            "apps": [
                                {
                                    "name": "robloxplayerbeta.exe",
                                    "sha256": "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
                                }
                            ],
                        },
                    ],
                },
                "dns_control": {
                    "enforce_safesearch": True,
                    "blocked_categories": ["social_media", "inappropriate"],
                    "blocked_domains": ["example-social.com", "example-blocked.test"],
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
            conn.execute(
                """
                INSERT INTO policies (policy_id, child_id, policy_version, policy_json, updated_at)
                VALUES (105, 3, 5, ?, ?)
                """,
                (json.dumps(default_policy, ensure_ascii=False), now),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO enroll_codes (code, child_id, expires_at, used)
                VALUES ('A7K9-M2P4', 3, ?, 0)
                """,
                (now + 86400,),
            )


if __name__ == "__main__":
    init_db()
    print(f"Đã khởi tạo SQLite WAL tại: {DB_PATH}")
