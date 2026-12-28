"""
Script khởi tạo cơ sở dữ liệu cho OGK-Server (chế độ thật vs chế độ demo `-SafeMode`).

- Mặc định (không có cờ `--demo`): CHỈ khởi tạo schema SQLite rỗng (0 tài khoản,
  0 hồ sơ trẻ, 0 thiết bị, 0 lịch sử, 0 nhiệm vụ, 0 audit logs). Phụ huynh sẽ tự
  tạo tài khoản lần đầu qua màn hình Thiết lập (`POST /api/v1/web/setup-initial-parent`).
- Khi chạy với cờ `--demo` (chế độ `-SafeMode` để demo): nạp sẵn tài khoản mẫu
  (`parent@familio.local` / `Familio@2026!`, `child@familio.local` / `FamilioChild@2026!`,
  `admin@familio.local` / `FamilioAdmin@2026!`) cùng hồ sơ trẻ mẫu **Bé Minh**.
"""

import argparse
import hashlib
import json
import os
import sys
import time

from database import build_default_policy, get_connection, init_db


def _safe_print(text: str) -> None:
    """In an toàn tiếng Việt trên Windows console chưa bật UTF-8 (cp1252/cp437)."""
    try:
        print(text)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "ascii"
        print(text.encode(enc, errors="replace").decode(enc, errors="replace"))


def hash_password_scrypt(password: str) -> str:
    """Băm mật khẩu bằng scrypt (chuẩn mục F5: Argon2id hoặc scrypt)."""
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"


def init_empty_db() -> None:
    """Khởi tạo schema SQLite rỗng 100% cho chế độ thật (0 tài khoản, 0 trẻ, 0 dữ liệu mẫu)."""
    init_db()
    _safe_print("[DB] Đã khởi tạo cơ sở dữ liệu trống (chế độ thật — chưa có tài khoản phụ huynh).")


def seed_demo_data() -> None:
    """Nạp dữ liệu mẫu cho chế độ Safe Mode / Demo (tài khoản mẫu + hồ sơ Bé Minh)."""
    init_db()
    now = int(time.time())
    demo_email = "parent@familio.local"
    demo_password = "Familio@2026!"  # >= 10 ký tự theo mục F5

    with get_connection() as conn:
        parent = conn.execute(
            "SELECT parent_id FROM parents WHERE email = ?",
            (demo_email,),
        ).fetchone()

        if parent is None:
            cursor = conn.execute(
                """
                INSERT INTO parents (email, password_hash, full_name, role, created_at)
                VALUES (?, ?, ?, 'parent', ?)
                """,
                (demo_email, hash_password_scrypt(demo_password), "Phụ huynh", now),
            )
            parent_id = int(cursor.lastrowid)
            _safe_print(f"[SEED --demo] Đã tạo phụ huynh demo: {demo_email} / {demo_password}")
        else:
            parent_id = int(parent["parent_id"])
            _safe_print(f"[SEED --demo] Phụ huynh demo đã tồn tại (parent_id={parent_id})")

        # Hồ sơ trẻ mẫu "Bé Minh" (chỉ có trong chế độ --demo / -SafeMode)
        child_row = conn.execute(
            "SELECT child_id FROM children WHERE parent_id = ? AND name = ?",
            (parent_id, "Bé Minh"),
        ).fetchone()
        if child_row is None:
            cur_child = conn.execute(
                """
                INSERT INTO children (parent_id, name, age_group, created_at)
                VALUES (?, 'Bé Minh', '6-11', ?)
                """,
                (parent_id, now),
            )
            child_id = int(cur_child.lastrowid)
            conn.execute(
                """
                INSERT INTO policies (child_id, policy_version, policy_json, updated_at)
                VALUES (?, 1, ?, ?)
                """,
                (child_id, json.dumps(build_default_policy(), ensure_ascii=False), now),
            )
            _safe_print(f"[SEED --demo] Đã tạo hồ sơ trẻ mẫu: Bé Minh (child_id={child_id})")
        else:
            child_id = int(child_row["child_id"])

        # Tài khoản vai trò child-view gắn với Bé Minh trong chế độ demo
        child_view_email = "child@familio.local"
        child_view_pass = "FamilioChild@2026!"
        if conn.execute("SELECT 1 FROM parents WHERE email = ?", (child_view_email,)).fetchone() is None:
            conn.execute(
                """
                INSERT INTO parents (email, password_hash, full_name, role, linked_child_id, created_at)
                VALUES (?, ?, ?, 'child-view', ?, ?)
                """,
                (child_view_email, hash_password_scrypt(child_view_pass), "Bé Minh (Child View)", child_id, now),
            )
            _safe_print(f"[SEED --demo] Đã tạo tài khoản child-view: {child_view_email} / {child_view_pass}")

        # Tài khoản vai trò admin
        admin_email = "admin@familio.local"
        admin_pass = "FamilioAdmin@2026!"
        if conn.execute("SELECT 1 FROM parents WHERE email = ?", (admin_email,)).fetchone() is None:
            conn.execute(
                """
                INSERT INTO parents (email, password_hash, full_name, role, linked_child_id, created_at)
                VALUES (?, ?, ?, 'admin', NULL, ?)
                """,
                (admin_email, hash_password_scrypt(admin_pass), "Quản trị viên", now),
            )
            _safe_print(f"[SEED --demo] Đã tạo tài khoản admin: {admin_email} / {admin_pass}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Khởi tạo DB cho OGK-Server (rỗng mặc định; --demo để nạp dữ liệu mẫu).")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Nạp tài khoản mẫu và hồ sơ Bé Minh cho chế độ demo (-SafeMode).",
    )
    args = parser.parse_args()
    if args.demo:
        seed_demo_data()
    else:
        init_empty_db()
