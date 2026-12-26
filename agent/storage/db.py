"""
Module lưu trữ cục bộ SQLite (WAL) cho Familio Agent.
Quản lý 4 bảng dữ liệu: device_config, policy_cache, event_queue, sync_state.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any
import uuid

from agent.config import DB_PATH
from agent.storage.crypto import (
    decrypt_secret,
    encrypt_secret,
    verify_policy_hmac,
)

# Múi giờ chuẩn cho tính toán ngày hạn mức (UTC+7 theo Hợp đồng 1)
TZ_UTC7 = timezone(timedelta(hours=7))

# 9 loại sự kiện hợp lệ theo Hợp đồng 1 (Mục 2.5)
VALID_EVENT_TYPES: frozenset[str] = frozenset({
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
})

# Các loại sự kiện vận hành nội bộ mở rộng của bộ cưỡng chế (Re-lock, Unlock chu kỳ test, Cảnh báo nhóm)
EXTENDED_ENFORCER_EVENT_TYPES: frozenset[str] = frozenset({
    "unlock_attempt_blocked",
    "unlocked",
    "group_warning",
})

_ALL_ALLOWED_EVENT_TYPES: frozenset[str] = (
    VALID_EVENT_TYPES | EXTENDED_ENFORCER_EVENT_TYPES
)


def _current_quota_date_utc7() -> str:
    """Trả về chuỗi ngày hiện tại định dạng YYYY-MM-DD theo múi giờ UTC+7."""
    return datetime.now(TZ_UTC7).strftime("%Y-%m-%d")


def _is_strict_int(val: Any) -> bool:
    """Kiểm tra giá trị là kiểu int thuần (loại trừ bool vì bool kế thừa int trong Python)."""
    return isinstance(val, int) and not isinstance(val, bool)


class LocalStorage:
    """
    Lớp quản lý cơ sở dữ liệu SQLite cục bộ của Familio Agent.
    An toàn cho đa luồng (thread-safe) nhờ chế độ WAL, busy_timeout và RLock.
    """

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path: Path = Path(db_path) if db_path is not None else DB_PATH
        self._lock = threading.RLock()
        self.init_db()

    def _get_connection(self, *, enable_wal: bool = False) -> sqlite3.Connection:
        """Tạo kết nối SQLite mới đã bật foreign_keys và busy_timeout=5000ms (kèm WAL khi init_db)."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        if enable_wal:
            conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def init_db(self) -> None:
        """Khởi tạo thư mục cha, 4 bảng chuẩn và các chỉ mục (index) trong SQLite."""
        with self._lock:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = self._get_connection(enable_wal=True)
            try:
                with conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS device_config (
                            id INTEGER PRIMARY KEY CHECK (id = 1),
                            device_id TEXT NOT NULL,
                            child_id INTEGER NOT NULL,
                            refresh_token_enc TEXT NOT NULL,
                            policy_secret_enc TEXT NOT NULL,
                            enrolled_at INTEGER NOT NULL,
                            is_revoked INTEGER NOT NULL DEFAULT 0
                        );
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS policy_cache (
                            id INTEGER PRIMARY KEY CHECK (id = 1),
                            policy_id INTEGER NOT NULL,
                            policy_version INTEGER NOT NULL,
                            policy_json TEXT NOT NULL,
                            signature TEXT NOT NULL,
                            updated_at INTEGER NOT NULL
                        );
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS event_queue (
                            seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                            ts INTEGER NOT NULL,
                            device_id TEXT NOT NULL,
                            child_id INTEGER NOT NULL,
                            type TEXT NOT NULL,
                            subject TEXT NOT NULL,
                            duration_sec INTEGER NOT NULL DEFAULT 0,
                            policy_id INTEGER NOT NULL,
                            synced INTEGER NOT NULL DEFAULT 0,
                            batch_key TEXT DEFAULT NULL
                        );
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_event_queue_synced_seq
                        ON event_queue(synced, seq_id);
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_event_queue_ts
                        ON event_queue(ts);
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS sync_state (
                            id INTEGER PRIMARY KEY CHECK (id = 1),
                            last_server_contact_ts INTEGER NOT NULL DEFAULT 0,
                            quota_date TEXT NOT NULL,
                            quota_used_sec INTEGER NOT NULL DEFAULT 0,
                            group_used_json TEXT NOT NULL DEFAULT '{}',
                            fail_open_active INTEGER NOT NULL DEFAULT 0,
                            lock_active INTEGER NOT NULL DEFAULT 0,
                            lock_remaining_sec REAL NOT NULL DEFAULT 0.0,
                            lock_reason TEXT NOT NULL DEFAULT '',
                            was_muted_before_lock INTEGER NOT NULL DEFAULT 0,
                            bonus_quota_sec INTEGER NOT NULL DEFAULT 0,
                            child_name TEXT NOT NULL DEFAULT '',
                            device_display_name TEXT NOT NULL DEFAULT '',
                            pause_until INTEGER NOT NULL DEFAULT 0
                        );
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS processed_commands (
                            command_id INTEGER PRIMARY KEY,
                            cmd_type TEXT NOT NULL,
                            status TEXT NOT NULL DEFAULT 'EXECUTED',
                            detail TEXT NOT NULL DEFAULT '',
                            executed_at INTEGER NOT NULL
                        );
                        """
                    )
                    # Tự động migration tương thích ngược cho các tệp SQLite tạo từ phiên bản cũ
                    existing_cols = {
                        str(r["name"]).lower()
                        for r in conn.execute(
                            "PRAGMA table_info(sync_state);"
                        ).fetchall()
                    }
                    if "lock_active" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE sync_state ADD COLUMN lock_active INTEGER NOT NULL DEFAULT 0;"
                        )
                    if "lock_remaining_sec" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE sync_state ADD COLUMN lock_remaining_sec REAL NOT NULL DEFAULT 0.0;"
                        )
                    if "lock_reason" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE sync_state ADD COLUMN lock_reason TEXT NOT NULL DEFAULT '';"
                        )
                    if "was_muted_before_lock" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE sync_state ADD COLUMN was_muted_before_lock INTEGER NOT NULL DEFAULT 0;"
                        )
                    if "bonus_quota_sec" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE sync_state ADD COLUMN bonus_quota_sec INTEGER NOT NULL DEFAULT 0;"
                        )
                    if "child_name" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE sync_state ADD COLUMN child_name TEXT NOT NULL DEFAULT '';"
                        )
                    if "device_display_name" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE sync_state ADD COLUMN device_display_name TEXT NOT NULL DEFAULT '';"
                        )
                    if "pause_until" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE sync_state ADD COLUMN pause_until INTEGER NOT NULL DEFAULT 0;"
                        )

                    conn.execute(
                        """
                        INSERT OR IGNORE INTO sync_state (
                            id,
                            last_server_contact_ts,
                            quota_date,
                            quota_used_sec,
                            group_used_json,
                            fail_open_active,
                            lock_active,
                            lock_remaining_sec,
                            lock_reason,
                            was_muted_before_lock,
                            bonus_quota_sec,
                            child_name,
                            device_display_name,
                            pause_until
                        ) VALUES (1, 0, ?, 0, '{}', 0, 0, 0.0, '', 0, 0, '', '', 0);
                        """,
                        (_current_quota_date_utc7(),),
                    )
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # 1. Quản lý cấu hình thiết bị (device_config)
    # -------------------------------------------------------------------------

    def save_device_config(
        self,
        device_id: str,
        child_id: int,
        refresh_token: str,
        policy_secret: str,
        enrolled_at: int | None = None,
        is_revoked: bool | int = 0,
    ) -> None:
        """
        Lưu thông tin ghép đôi thiết bị (chỉ 1 dòng id = 1).
        Tự động mã hóa refresh_token và policy_secret bằng Windows DPAPI trước khi ghi.
        """
        if not isinstance(device_id, str) or not device_id.strip():
            raise ValueError("device_id không hợp lệ.")
        if not _is_strict_int(child_id) or child_id <= 0:
            raise ValueError("child_id phải là số nguyên dương.")
        if not isinstance(refresh_token, str) or not refresh_token.strip():
            raise ValueError("refresh_token không được để trống.")
        if not isinstance(policy_secret, str) or not policy_secret.strip():
            raise ValueError("policy_secret không được để trống.")

        enrolled_ts = int(time.time()) if enrolled_at is None else int(enrolled_at)
        revoked_flag = 1 if bool(is_revoked) else 0

        refresh_token_enc = encrypt_secret(refresh_token)
        policy_secret_enc = encrypt_secret(policy_secret)

        clean_device_id = device_id.strip()
        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO device_config (
                            id,
                            device_id,
                            child_id,
                            refresh_token_enc,
                            policy_secret_enc,
                            enrolled_at,
                            is_revoked
                        ) VALUES (1, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            device_id = excluded.device_id,
                            child_id = excluded.child_id,
                            refresh_token_enc = excluded.refresh_token_enc,
                            policy_secret_enc = excluded.policy_secret_enc,
                            enrolled_at = excluded.enrolled_at,
                            is_revoked = excluded.is_revoked;
                        """,
                        (
                            clean_device_id,
                            child_id,
                            refresh_token_enc,
                            policy_secret_enc,
                            enrolled_ts,
                            revoked_flag,
                        ),
                    )
                    if clean_device_id and clean_device_id != "0-00000000-0000-0000-0000-000000000000":
                        self._rebind_unsynced_events_conn(conn, clean_device_id, child_id)
            finally:
                conn.close()

    @staticmethod
    def _rebind_unsynced_events_conn(
        conn: sqlite3.Connection,
        device_id: str,
        child_id: int,
    ) -> int:
        """
        Gắn lại các sự kiện chưa đồng bộ ghi trước lúc ghép đôi (placeholder 0-00000000-...)
        sang device_id/child_id thật và loại bỏ lô cũ từ thiết bị khác để không kẹt HTTP 403.
        """
        placeholder = "0-00000000-0000-0000-0000-000000000000"
        cur_rebind = conn.execute(
            """
            UPDATE event_queue
            SET device_id = ?, child_id = ?, batch_key = NULL
            WHERE synced = 0 AND (device_id = ? OR device_id = '');
            """,
            (device_id, int(child_id), placeholder),
        )
        cur_foreign = conn.execute(
            """
            UPDATE event_queue
            SET synced = 1, batch_key = NULL
            WHERE synced = 0 AND (device_id != ? OR child_id != ?);
            """,
            (device_id, int(child_id)),
        )
        changed = int(cur_rebind.rowcount or 0) + int(cur_foreign.rowcount or 0)
        if changed > 0:
            # Xóa batch_key đang kẹt trên các dòng còn lại để tạo batch_key mới sạch
            conn.execute(
                "UPDATE event_queue SET batch_key = NULL WHERE synced = 0 AND batch_key IS NOT NULL;"
            )
        return changed

    def rebind_unsynced_events(self, device_id: str, child_id: int) -> int:
        """Chuẩn hóa toàn bộ sự kiện chưa đồng bộ về đúng (device_id, child_id) hiện hành."""
        clean_id = str(device_id or "").strip()
        if not clean_id or clean_id == "0-00000000-0000-0000-0000-000000000000":
            return 0
        if not _is_strict_int(child_id) or child_id <= 0:
            return 0
        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    return self._rebind_unsynced_events_conn(conn, clean_id, int(child_id))
            finally:
                conn.close()

    def get_device_config(self) -> dict[str, Any] | None:
        """
        Đọc cấu hình thiết bị và tự động giải mã refresh_token, policy_secret qua DPAPI.
        Trả về None nếu thiết bị chưa được ghép đôi.
        """
        with self._lock:
            conn = self._get_connection()
            try:
                row = conn.execute(
                    """
                    SELECT device_id, child_id, refresh_token_enc, policy_secret_enc,
                           enrolled_at, is_revoked
                    FROM device_config
                    WHERE id = 1;
                    """
                ).fetchone()
            finally:
                conn.close()

        if row is None:
            return None

        return {
            "device_id": row["device_id"],
            "child_id": int(row["child_id"]),
            "refresh_token": decrypt_secret(row["refresh_token_enc"]),
            "policy_secret": decrypt_secret(row["policy_secret_enc"]),
            "enrolled_at": int(row["enrolled_at"]),
            "is_revoked": bool(row["is_revoked"]),
        }

    def get_device_identity(self) -> tuple[str, int] | None:
        """
        Đọc nhanh `(device_id, child_id)` từ `device_config` (chỉ khi chưa bị thu hồi)
        mà KHÔNG giải mã DPAPI `refresh_token`/`policy_secret`, giảm chi phí syscall và
        tránh đưa bí mật lên RAM trên vòng lặp ghi sự kiện / IPC tần suất cao.
        """
        with self._lock:
            conn = self._get_connection()
            try:
                row = conn.execute(
                    "SELECT device_id, child_id, is_revoked FROM device_config WHERE id = 1;"
                ).fetchone()
            finally:
                conn.close()

        if row is None or bool(row["is_revoked"]):
            return None
        return str(row["device_id"]), int(row["child_id"])

    def mark_device_revoked(self, revoked: bool = True) -> bool:
        """Đánh dấu thiết bị đã bị thu hồi quyền ghép đôi (is_revoked = 1)."""
        flag = 1 if revoked else 0
        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    cur = conn.execute(
                        "UPDATE device_config SET is_revoked = ? WHERE id = 1;",
                        (flag,),
                    )
                    return cur.rowcount > 0
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # 2. Quản lý bộ nhớ đệm chính sách (policy_cache)
    # -------------------------------------------------------------------------

    def save_policy(
        self,
        policy_obj: dict[str, Any],
        signature: str,
        policy_secret_hex: str | None = None,
    ) -> None:
        """
        Kiểm tra chữ ký HMAC-SHA256 và lưu bản chính sách hợp lệ gần nhất vào policy_cache.
        Nếu sai chữ ký, raise ValueError và giữ nguyên bản chính sách cũ trong DB.
        """
        if not isinstance(policy_obj, dict):
            raise ValueError("policy_obj phải là kiểu dict.")
        if not isinstance(signature, str) or not signature.strip():
            raise ValueError("signature không được để trống.")

        secret_hex = policy_secret_hex
        if secret_hex is None:
            cfg = self.get_device_config()
            if cfg is None or not cfg.get("policy_secret"):
                raise ValueError("Chưa có policy_secret để xác thực chính sách.")
            secret_hex = cfg["policy_secret"]

        if not verify_policy_hmac(policy_obj, secret_hex, signature):
            raise ValueError("Chữ ký HMAC-SHA256 của chính sách không hợp lệ.")

        if "policy_id" not in policy_obj or "policy_version" not in policy_obj:
            raise ValueError("policy_obj thiếu trường bắt buộc policy_id hoặc policy_version.")

        policy_id = int(policy_obj["policy_id"])
        policy_version = int(policy_obj["policy_version"])
        updated_at = int(policy_obj.get("updated_at") or int(time.time()))
        policy_json = json.dumps(
            policy_obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO policy_cache (
                            id,
                            policy_id,
                            policy_version,
                            policy_json,
                            signature,
                            updated_at
                        ) VALUES (1, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            policy_id = excluded.policy_id,
                            policy_version = excluded.policy_version,
                            policy_json = excluded.policy_json,
                            signature = excluded.signature,
                            updated_at = excluded.updated_at;
                        """,
                        (
                            policy_id,
                            policy_version,
                            policy_json,
                            signature.strip().lower(),
                            updated_at,
                        ),
                    )
            finally:
                conn.close()

    def get_policy(self) -> dict[str, Any] | None:
        """
        Lấy bản chính sách hợp lệ gần nhất từ policy_cache.
        Trả về None nếu chưa có chính sách nào được lưu.
        """
        with self._lock:
            conn = self._get_connection()
            try:
                row = conn.execute(
                    """
                    SELECT policy_id, policy_version, policy_json, signature, updated_at
                    FROM policy_cache
                    WHERE id = 1;
                    """
                ).fetchone()
            finally:
                conn.close()

        if row is None:
            return None

        parsed_policy = json.loads(row["policy_json"])
        return {
            "policy_id": int(row["policy_id"]),
            "policy_version": int(row["policy_version"]),
            "policy": parsed_policy,
            "policy_json": row["policy_json"],
            "signature": row["signature"],
            "updated_at": int(row["updated_at"]),
        }

    # -------------------------------------------------------------------------
    # 3. Hàng đợi sự kiện & chống trùng lặp (event_queue)
    # -------------------------------------------------------------------------

    def enqueue_event(
        self,
        ts: int,
        device_id: str,
        child_id: int,
        event_type: str,
        subject: str,
        duration_sec: int,
        policy_id: int,
    ) -> int:
        """
        Thêm một sự kiện mới vào hàng đợi event_queue.
        Kiểm tra nghiêm ngặt event_type thuộc 9 giá trị chuẩn và duration_sec >= 0.
        Trả về seq_id của sự kiện vừa chèn.
        """
        if not _is_strict_int(ts) or ts < 0:
            raise ValueError("ts phải là số nguyên không âm.")
        if not isinstance(device_id, str) or not device_id.strip():
            raise ValueError("device_id không được để trống.")
        if not _is_strict_int(child_id) or child_id <= 0:
            raise ValueError("child_id phải là số nguyên dương.")
        if not isinstance(event_type, str) or event_type not in _ALL_ALLOWED_EVENT_TYPES:
            raise ValueError(
                f"event_type không hợp lệ: {event_type!r}. "
                f"Chỉ chấp nhận một trong: {sorted(_ALL_ALLOWED_EVENT_TYPES)}"
            )
        if not isinstance(subject, str) or not subject.strip():
            raise ValueError("subject không được để trống.")
        if "://" in subject:
            raise ValueError("subject chỉ lưu tên ứng dụng hoặc tên miền, không lưu URL đầy đủ.")
        if not _is_strict_int(duration_sec) or duration_sec < 0:
            raise ValueError("duration_sec phải là số nguyên >= 0.")
        if not _is_strict_int(policy_id) or policy_id < 0:
            raise ValueError("policy_id phải là số nguyên không âm.")

        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    cur = conn.execute(
                        """
                        INSERT INTO event_queue (
                            ts,
                            device_id,
                            child_id,
                            type,
                            subject,
                            duration_sec,
                            policy_id,
                            synced,
                            batch_key
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL);
                        """,
                        (
                            ts,
                            device_id.strip(),
                            child_id,
                            event_type,
                            subject.strip(),
                            duration_sec,
                            policy_id,
                        ),
                    )
                    return int(cur.lastrowid)
            finally:
                conn.close()

    def get_unsynced_batch(
        self, limit: int = 200
    ) -> tuple[str, list[dict[str, Any]]] | None:
        """
        Lấy tối đa `limit` sự kiện chưa đồng bộ (synced = 0) theo thứ tự seq_id ASC.
        - Nếu có lô đang gửi dở (đã gán batch_key nhưng synced = 0), trả lại đúng lô đó
          kèm batch_key cũ để đảm bảo idempotency_key theo Hợp đồng 1.
        - Nếu chưa có, gán batch_key mới dạng '<first_seq_id>-<uuidv4>' và trả về
          (idempotency_key, events) với mỗi sự kiện chỉ gồm đúng 7 khóa chuẩn.
        - Trả về None nếu không có sự kiện nào cần đồng bộ.
        """
        if not _is_strict_int(limit) or limit <= 0:
            raise ValueError("limit phải là số nguyên dương.")

        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    pending_row = conn.execute(
                        """
                        SELECT batch_key
                        FROM event_queue
                        WHERE synced = 0 AND batch_key IS NOT NULL
                        ORDER BY seq_id ASC
                        LIMIT 1;
                        """
                    ).fetchone()

                    if pending_row is not None:
                        batch_key = str(pending_row["batch_key"])
                        rows = conn.execute(
                            """
                            SELECT ts, device_id, child_id, type, subject, duration_sec, policy_id
                            FROM event_queue
                            WHERE synced = 0 AND batch_key = ?
                            ORDER BY seq_id ASC;
                            """,
                            (batch_key,),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            """
                            SELECT seq_id, ts, device_id, child_id, type, subject, duration_sec, policy_id
                            FROM event_queue
                            WHERE synced = 0
                            ORDER BY seq_id ASC
                            LIMIT ?;
                            """,
                            (limit,),
                        ).fetchall()

                        if not rows:
                            return None

                        first_seq_id = int(rows[0]["seq_id"])
                        batch_key = f"{first_seq_id}-{uuid.uuid4()}"
                        seq_ids = [int(r["seq_id"]) for r in rows]
                        placeholders = ",".join("?" for _ in seq_ids)
                        conn.execute(
                            f"UPDATE event_queue SET batch_key = ? WHERE seq_id IN ({placeholders});",
                            [batch_key, *seq_ids],
                        )

                    events: list[dict[str, Any]] = [
                        {
                            "ts": int(r["ts"]),
                            "device_id": r["device_id"],
                            "child_id": int(r["child_id"]),
                            "type": r["type"],
                            "subject": r["subject"],
                            "duration_sec": int(r["duration_sec"]),
                            "policy_id": int(r["policy_id"]),
                        }
                        for r in rows
                    ]
                    return batch_key, events
            finally:
                conn.close()

    def mark_batch_synced(self, batch_key: str) -> int:
        """
        Đánh dấu lô sự kiện có batch_key tương ứng là đã đồng bộ (synced = 1).
        Trả về số dòng được cập nhật.
        """
        if not isinstance(batch_key, str) or not batch_key.strip():
            raise ValueError("batch_key không được để trống.")

        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    cur = conn.execute(
                        """
                        UPDATE event_queue
                        SET synced = 1
                        WHERE batch_key = ? AND synced = 0;
                        """,
                        (batch_key.strip(),),
                    )
                    return int(cur.rowcount)
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # 4. Quản lý trạng thái đồng bộ & hạn mức (sync_state)
    # -------------------------------------------------------------------------

    @staticmethod
    def _row_to_sync_state_dict(row: sqlite3.Row | None) -> dict[str, Any]:
        """Chuyển đổi dòng dữ liệu sync_state sang dict chuẩn hóa."""
        if row is None:
            default_date = _current_quota_date_utc7()
            return {
                "last_server_contact_ts": 0,
                "last_sync_success": 0,
                "quota_date": default_date,
                "quota_used_sec": 0,
                "group_used_json": "{}",
                "group_used_sec": {},
                "fail_open_active": False,
                "lock_active": False,
                "lock_remaining_sec": 0.0,
                "lock_reason": "",
                "was_muted_before_lock": False,
                "bonus_quota_sec": 0,
                "child_name": "",
                "device_display_name": "",
                "pause_until": 0,
            }

        raw_group_json = row["group_used_json"] or "{}"
        try:
            group_used_dict = json.loads(raw_group_json)
        except json.JSONDecodeError:
            group_used_dict = {}

        contact_ts = int(row["last_server_contact_ts"])
        row_keys = set(row.keys())
        bonus_sec = (
            max(0, int(row["bonus_quota_sec"] or 0))
            if "bonus_quota_sec" in row_keys
            else 0
        )
        child_name = str(row["child_name"] or "") if "child_name" in row_keys else ""
        device_display_name = (
            str(row["device_display_name"] or "")
            if "device_display_name" in row_keys
            else ""
        )
        pause_until = (
            max(0, int(row["pause_until"] or 0))
            if "pause_until" in row_keys
            else 0
        )

        return {
            "last_server_contact_ts": contact_ts,
            "last_sync_success": contact_ts,
            "quota_date": row["quota_date"],
            "quota_used_sec": int(row["quota_used_sec"]),
            "group_used_json": raw_group_json,
            "group_used_sec": group_used_dict,
            "fail_open_active": bool(row["fail_open_active"]),
            "lock_active": bool(row["lock_active"]),
            "lock_remaining_sec": max(0.0, float(row["lock_remaining_sec"] or 0.0)),
            "lock_reason": str(row["lock_reason"] or ""),
            "was_muted_before_lock": bool(row["was_muted_before_lock"]),
            "bonus_quota_sec": bonus_sec,
            "child_name": child_name,
            "device_display_name": device_display_name,
            "pause_until": pause_until,
        }

    def get_sync_state(self) -> dict[str, Any]:
        """Lấy trạng thái đồng bộ, thời lượng sử dụng, trạng thái khóa và âm thanh trong ngày (id = 1)."""
        with self._lock:
            conn = self._get_connection()
            try:
                row = conn.execute(
                    """
                    SELECT last_server_contact_ts, quota_date, quota_used_sec,
                           group_used_json, fail_open_active,
                           lock_active, lock_remaining_sec, lock_reason,
                           was_muted_before_lock, bonus_quota_sec,
                           child_name, device_display_name, pause_until
                    FROM sync_state
                    WHERE id = 1;
                    """
                ).fetchone()
            finally:
                conn.close()

        return self._row_to_sync_state_dict(row)

    def update_sync_state(
        self,
        last_server_contact_ts: int | None = None,
        quota_date: str | None = None,
        quota_used_sec: int | None = None,
        group_used: dict[str, int] | str | None = None,
        fail_open_active: bool | int | None = None,
        lock_active: bool | int | None = None,
        lock_remaining_sec: float | int | None = None,
        lock_reason: str | None = None,
        was_muted_before_lock: bool | int | None = None,
        bonus_quota_sec: int | None = None,
        *,
        last_sync_success: int | None = None,
        group_used_sec: dict[str, int] | None = None,
        group_used_json: str | None = None,
        child_name: str | None = None,
        device_display_name: str | None = None,
        pause_until: int | None = None,
    ) -> dict[str, Any]:
        """
        Cập nhật nguyên tử (atomic) một phần hoặc toàn bộ các trường của bảng sync_state (id = 1)
        trên cùng một kết nối/giao dịch SQLite. Trả về dict trạng thái mới sau khi cập nhật.
        """
        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    row = conn.execute(
                        """
                        SELECT last_server_contact_ts, quota_date, quota_used_sec,
                               group_used_json, fail_open_active,
                               lock_active, lock_remaining_sec, lock_reason,
                               was_muted_before_lock, bonus_quota_sec,
                               child_name, device_display_name, pause_until
                        FROM sync_state
                        WHERE id = 1;
                        """
                    ).fetchone()
                    current = self._row_to_sync_state_dict(row)

                    resolved_contact_ts = (
                        last_server_contact_ts
                        if last_server_contact_ts is not None
                        else last_sync_success
                    )
                    new_contact_ts = (
                        int(resolved_contact_ts)
                        if resolved_contact_ts is not None
                        else current["last_server_contact_ts"]
                    )
                    new_quota_date = (
                        quota_date.strip()
                        if quota_date is not None
                        else current["quota_date"]
                    )
                    new_quota_used = (
                        int(quota_used_sec)
                        if quota_used_sec is not None
                        else current["quota_used_sec"]
                    )
                    if new_quota_used < 0:
                        raise ValueError("quota_used_sec không được âm.")

                    # Xử lý tham số group_used linh hoạt (dict hoặc chuỗi JSON)
                    chosen_group = (
                        group_used
                        if group_used is not None
                        else (
                            group_used_sec
                            if group_used_sec is not None
                            else group_used_json
                        )
                    )
                    if chosen_group is None:
                        new_group_json = current["group_used_json"]
                    elif isinstance(chosen_group, dict):
                        new_group_json = json.dumps(
                            chosen_group, sort_keys=True, separators=(",", ":")
                        )
                    elif isinstance(chosen_group, str):
                        parsed = json.loads(chosen_group)
                        if not isinstance(parsed, dict):
                            raise ValueError(
                                "group_used_json phải biểu diễn một JSON object."
                            )
                        new_group_json = json.dumps(
                            parsed, sort_keys=True, separators=(",", ":")
                        )
                    else:
                        raise ValueError(
                            "group_used phải là kiểu dict hoặc chuỗi JSON."
                        )

                    new_fail_open = (
                        (1 if bool(fail_open_active) else 0)
                        if fail_open_active is not None
                        else (1 if current["fail_open_active"] else 0)
                    )
                    new_lock_active = (
                        (1 if bool(lock_active) else 0)
                        if lock_active is not None
                        else (1 if current["lock_active"] else 0)
                    )
                    new_lock_remaining = (
                        max(0.0, float(lock_remaining_sec))
                        if lock_remaining_sec is not None
                        else max(0.0, float(current["lock_remaining_sec"]))
                    )
                    new_lock_reason = (
                        str(lock_reason).strip()
                        if lock_reason is not None
                        else str(current["lock_reason"])
                    )
                    new_was_muted = (
                        (1 if bool(was_muted_before_lock) else 0)
                        if was_muted_before_lock is not None
                        else (1 if current["was_muted_before_lock"] else 0)
                    )
                    new_bonus_sec = (
                        max(0, int(bonus_quota_sec))
                        if bonus_quota_sec is not None
                        else max(0, int(current.get("bonus_quota_sec", 0)))
                    )
                    new_child_name = (
                        str(child_name).strip()
                        if child_name is not None
                        else str(current.get("child_name", ""))
                    )
                    new_device_display_name = (
                        str(device_display_name).strip()
                        if device_display_name is not None
                        else str(current.get("device_display_name", ""))
                    )
                    new_pause_until = (
                        max(0, int(pause_until))
                        if pause_until is not None
                        else max(0, int(current.get("pause_until", 0)))
                    )

                    conn.execute(
                        """
                        INSERT INTO sync_state (
                            id,
                            last_server_contact_ts,
                            quota_date,
                            quota_used_sec,
                            group_used_json,
                            fail_open_active,
                            lock_active,
                            lock_remaining_sec,
                            lock_reason,
                            was_muted_before_lock,
                            bonus_quota_sec,
                            child_name,
                            device_display_name,
                            pause_until
                        ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            last_server_contact_ts = excluded.last_server_contact_ts,
                            quota_date = excluded.quota_date,
                            quota_used_sec = excluded.quota_used_sec,
                            group_used_json = excluded.group_used_json,
                            fail_open_active = excluded.fail_open_active,
                            lock_active = excluded.lock_active,
                            lock_remaining_sec = excluded.lock_remaining_sec,
                            lock_reason = excluded.lock_reason,
                            was_muted_before_lock = excluded.was_muted_before_lock,
                            bonus_quota_sec = excluded.bonus_quota_sec,
                            child_name = excluded.child_name,
                            device_display_name = excluded.device_display_name,
                            pause_until = excluded.pause_until;
                        """,
                        (
                            new_contact_ts,
                            new_quota_date,
                            new_quota_used,
                            new_group_json,
                            new_fail_open,
                            new_lock_active,
                            new_lock_remaining,
                            new_lock_reason,
                            new_was_muted,
                            new_bonus_sec,
                            new_child_name,
                            new_device_display_name,
                            new_pause_until,
                        ),
                    )
                    updated_row = conn.execute(
                        """
                        SELECT last_server_contact_ts, quota_date, quota_used_sec,
                               group_used_json, fail_open_active,
                               lock_active, lock_remaining_sec, lock_reason,
                               was_muted_before_lock, bonus_quota_sec,
                               child_name, device_display_name, pause_until
                        FROM sync_state
                        WHERE id = 1;
                        """
                    ).fetchone()
                    return self._row_to_sync_state_dict(updated_row)
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # 5. Chống thực thi trùng lệnh khẩn (processed_commands)
    # -------------------------------------------------------------------------

    def is_command_processed(self, command_id: int) -> bool:
        """Kiểm tra xem command_id đã từng được xử lý hay chưa."""
        if not _is_strict_int(command_id) or command_id <= 0:
            raise ValueError("command_id phải là số nguyên dương.")

        with self._lock:
            conn = self._get_connection()
            try:
                row = conn.execute(
                    "SELECT 1 FROM processed_commands WHERE command_id = ?;",
                    (int(command_id),),
                ).fetchone()
                return row is not None
            finally:
                conn.close()

    def get_processed_command(self, command_id: int) -> dict[str, Any] | None:
        """Lấy thông tin lệnh đã xử lý từ bảng processed_commands (hoặc None nếu chưa xử lý)."""
        if not _is_strict_int(command_id) or command_id <= 0:
            raise ValueError("command_id phải là số nguyên dương.")

        with self._lock:
            conn = self._get_connection()
            try:
                row = conn.execute(
                    """
                    SELECT command_id, cmd_type, status, detail, executed_at
                    FROM processed_commands
                    WHERE command_id = ?;
                    """,
                    (int(command_id),),
                ).fetchone()
            finally:
                conn.close()

        if row is None:
            return None

        return {
            "command_id": int(row["command_id"]),
            "type": str(row["cmd_type"]),
            "status": str(row["status"]),
            "detail": str(row["detail"]),
            "executed_at": int(row["executed_at"]),
        }

    def record_processed_command(
        self,
        command_id: int,
        cmd_type: str,
        status: str = "EXECUTED",
        detail: str = "",
        executed_at: int | None = None,
    ) -> bool:
        """
        Ghi nhận một command_id đã được xử lý vào bảng processed_commands.
        Trả về True nếu ghi nhận mới thành công, False nếu command_id đã tồn tại trước đó.
        """
        if not _is_strict_int(command_id) or command_id <= 0:
            raise ValueError("command_id phải là số nguyên dương.")
        if not isinstance(cmd_type, str) or not cmd_type.strip():
            raise ValueError("cmd_type không được để trống.")

        exec_ts = int(time.time()) if executed_at is None else int(executed_at)
        clean_status = str(status or "EXECUTED").strip().upper()
        clean_detail = str(detail or "").strip()

        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO processed_commands (
                            command_id,
                            cmd_type,
                            status,
                            detail,
                            executed_at
                        ) VALUES (?, ?, ?, ?, ?);
                        """,
                        (
                            int(command_id),
                            cmd_type.strip().upper(),
                            clean_status,
                            clean_detail,
                            exec_ts,
                        ),
                    )
                    return int(cur.rowcount) > 0
            finally:
                conn.close()

    mark_command_processed = record_processed_command

    # -------------------------------------------------------------------------
    # 6. Dọn dẹp dữ liệu & thực thi lệnh WIPE_LOCAL_DATA
    # -------------------------------------------------------------------------

    def wipe_local_data(self, wipe_before_ts: int) -> int:
        """
        Thực thi lệnh WIPE_LOCAL_DATA:
        - Xóa toàn bộ sự kiện trong event_queue có ts <= wipe_before_ts.
        - Reset thống kê thời lượng sử dụng ngày hiện tại trong sync_state.
        Trả về số lượng sự kiện đã xóa.
        """
        if not _is_strict_int(wipe_before_ts):
            raise ValueError("wipe_before_ts phải là số nguyên.")

        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    cur = conn.execute(
                        "DELETE FROM event_queue WHERE ts <= ?;",
                        (wipe_before_ts,),
                    )
                    deleted_count = int(cur.rowcount)
                    conn.execute(
                        """
                        UPDATE sync_state
                        SET quota_used_sec = 0,
                            group_used_json = '{}',
                            lock_active = 0,
                            lock_remaining_sec = 0.0,
                            lock_reason = '',
                            was_muted_before_lock = 0,
                            bonus_quota_sec = 0
                        WHERE id = 1;
                        """
                    )
                    return deleted_count
            finally:
                conn.close()

    def purge_old_events(
        self, retention_days: int = 90, now_ts: int | None = None
    ) -> int:
        """
        Xóa các sự kiện đã đồng bộ (synced = 1) cũ hơn `retention_days` ngày.
        Trả về số lượng sự kiện đã xóa.
        """
        if not _is_strict_int(retention_days) or retention_days < 0:
            raise ValueError("retention_days phải là số nguyên không âm.")

        current_ts = int(time.time()) if now_ts is None else int(now_ts)
        cutoff_ts = current_ts - (retention_days * 86400)

        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    cur = conn.execute(
                        "DELETE FROM event_queue WHERE synced = 1 AND ts < ?;",
                        (cutoff_ts,),
                    )
                    return int(cur.rowcount)
            finally:
                conn.close()

    def get_today_activity_summary(self, quota_date: str | None = None) -> dict[str, Any]:
        """
        Tổng hợp hoạt động thực tế trong ngày hiện tại (theo múi giờ UTC+7) từ `event_queue`
        phục vụ màn hình 'Hôm nay em đã dùng gì?' trên Child Tray UI (nguyên tắc minh bạch F3).
        """
        date_str = quota_date or _current_quota_date_utc7()
        try:
            day_start_dt = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=TZ_UTC7)
        except ValueError:
            day_start_dt = datetime.now(TZ_UTC7).replace(
                hour=0, minute=0, second=0, microsecond=0
            )
        start_ts = int(day_start_dt.timestamp())
        end_ts = start_ts + 86400

        with self._lock:
            conn = self._get_connection()
            try:
                app_rows = conn.execute(
                    """
                    SELECT subject,
                           COALESCE(SUM(duration_sec), 0) AS total_sec,
                           COUNT(*) AS cnt
                    FROM event_queue
                    WHERE ts >= ? AND ts < ? AND type IN ('app_start', 'app_stop')
                    GROUP BY subject
                    ORDER BY total_sec DESC, cnt DESC
                    LIMIT 20;
                    """,
                    (start_ts, end_ts),
                ).fetchall()
                domain_rows = conn.execute(
                    """
                    SELECT subject,
                           SUM(CASE WHEN type = 'blocked_domain' THEN 1 ELSE 0 END) AS blocked_cnt,
                           COUNT(*) AS cnt
                    FROM event_queue
                    WHERE ts >= ? AND ts < ? AND type IN ('domain_query', 'blocked_domain')
                    GROUP BY subject
                    ORDER BY cnt DESC
                    LIMIT 20;
                    """,
                    (start_ts, end_ts),
                ).fetchall()
            finally:
                conn.close()

        return {
            "quota_date": date_str,
            "apps": [
                {
                    "name": str(r["subject"]),
                    "duration_sec": int(r["total_sec"] or 0),
                    "count": int(r["cnt"] or 0),
                }
                for r in app_rows
            ],
            "domains": [
                {
                    "domain": str(r["subject"]),
                    "count": int(r["cnt"] or 0),
                    "blocked": bool(int(r["blocked_cnt"] or 0) > 0),
                }
                for r in domain_rows
            ],
        }

    def close(self) -> None:
        """Thực hiện checkpoint WAL an toàn khi đóng tầng lưu trữ cục bộ."""
        with self._lock:
            if not self.db_path.exists():
                return
            conn = self._get_connection()
            try:
                conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
            except sqlite3.Error:
                pass
            finally:
                conn.close()
