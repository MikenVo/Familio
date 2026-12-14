"""
Script tạo dữ liệu mẫu (seed) cho OGK-Server (Mục 8 & F5).
Tạo tài khoản phụ huynh demo và trẻ mẫu (child_id = 3) nếu chưa có.
"""

import hashlib
import os
import time

from database import get_connection, init_db


def hash_password_scrypt(password: str) -> str:
    """Băm mật khẩu bằng scrypt (chuẩn mục F5: Argon2id hoặc scrypt)."""
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"


def seed_demo_data() -> None:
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
                (demo_email, hash_password_scrypt(demo_password), "Phụ huynh Demo", now),
            )
            parent_id = cursor.lastrowid
            print(f"[SEED] Đã tạo phụ huynh demo: {demo_email} / {demo_password}")
        else:
            parent_id = parent["parent_id"]
            print(f"[SEED] Phụ huynh demo đã tồn tại (parent_id={parent_id})")

        child = conn.execute("SELECT child_id FROM children WHERE child_id = 3").fetchone()
        if child is None:
            conn.execute(
                """
                INSERT INTO children (child_id, parent_id, name, age_group, created_at)
                VALUES (3, ?, 'Bé Minh', '6-11', ?)
                """,
                (parent_id, now),
            )
            print("[SEED] Đã tạo trẻ mẫu: Bé Minh (child_id=3, nhóm 6-11 tuổi)")
        else:
            print("[SEED] Trẻ mẫu child_id=3 đã tồn tại")

        # Tài khoản vai trò child-view (minh bạch cho trẻ xem báo cáo & audit logs của chính mình)
        child_view_email = "child@familio.local"
        child_view_pass = "FamilioChild@2026!"
        if conn.execute("SELECT 1 FROM parents WHERE email = ?", (child_view_email,)).fetchone() is None:
            conn.execute(
                """
                INSERT INTO parents (email, password_hash, full_name, role, linked_child_id, created_at)
                VALUES (?, ?, ?, 'child-view', 3, ?)
                """,
                (child_view_email, hash_password_scrypt(child_view_pass), "Bé Minh (Child View)", now),
            )
            print(f"[SEED] Đã tạo tài khoản child-view: {child_view_email} / {child_view_pass}")

        # Tài khoản vai trò admin
        admin_email = "admin@familio.local"
        admin_pass = "FamilioAdmin@2026!"
        if conn.execute("SELECT 1 FROM parents WHERE email = ?", (admin_email,)).fetchone() is None:
            conn.execute(
                """
                INSERT INTO parents (email, password_hash, full_name, role, linked_child_id, created_at)
                VALUES (?, ?, ?, 'admin', NULL, ?)
                """,
                (admin_email, hash_password_scrypt(admin_pass), "Quản trị viên Demo", now),
            )
            print(f"[SEED] Đã tạo tài khoản admin: {admin_email} / {admin_pass}")


if __name__ == "__main__":
    seed_demo_data()
