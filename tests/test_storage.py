r"""
Bộ kiểm thử tự động cho tầng lưu trữ cục bộ và bảo mật dữ liệu tại chỗ (agent.storage).
Tất cả các bài kiểm thử chạy hoàn toàn trên thư mục tạm (TemporaryDirectory),
tuyệt đối không ghi vào C:\ProgramData\Familio\ogk_agent.db.
"""

import base64
from pathlib import Path
import re
import sqlite3
import tempfile
import unittest

from agent.storage import (
    VALID_EVENT_TYPES,
    LocalStorage,
    compute_policy_hmac,
    decrypt_secret,
    encrypt_secret,
    get_device_fingerprint,
    verify_policy_hmac,
)


class TestCryptoModule(unittest.TestCase):
    """Kiểm thử các hàm mã hóa DPAPI, device_fingerprint và HMAC-SHA256 trong crypto.py."""

    def test_encrypt_decrypt_secret_roundtrip_and_tamper(self) -> None:
        """Mã hóa và giải mã DPAPI thành công; phát hiện lỗi khi dữ liệu rỗng hoặc bị sửa hỏng."""
        original = "rt_9f86d081884c7d659a2feaa0c55ad015_Bí_Mật_Tiếng_Việt"
        encrypted_b64 = encrypt_secret(original)

        self.assertIsInstance(encrypted_b64, str)
        self.assertNotEqual(encrypted_b64, original)
        self.assertNotIn("rt_9f86d081884c7d659a2feaa0c55ad015", encrypted_b64)

        decrypted = decrypt_secret(encrypted_b64)
        self.assertEqual(decrypted, original)

        # Kiểm tra dữ liệu rỗng hoặc Base64 không hợp lệ
        with self.assertRaises(ValueError):
            encrypt_secret("")
        with self.assertRaises(ValueError):
            decrypt_secret("")
        with self.assertRaises(ValueError):
            decrypt_secret("   ")
        with self.assertRaises(ValueError):
            decrypt_secret("@@@not-valid-base64@@@")

        # Sửa hỏng byte trong dữ liệu đã mã hóa -> DPAPI bắt buộc từ chối giải mã
        raw_bytes = bytearray(base64.b64decode(encrypted_b64))
        raw_bytes[-1] ^= 0xFF
        raw_bytes[len(raw_bytes) // 2] ^= 0x55
        tampered_b64 = base64.b64encode(bytes(raw_bytes)).decode("ascii")
        with self.assertRaises(ValueError):
            decrypt_secret(tampered_b64)

    def test_device_fingerprint_format_and_stability(self) -> None:
        """get_device_fingerprint trả về đúng 64 ký tự hex viết thường và ổn định qua nhiều lần gọi."""
        fp1 = get_device_fingerprint()
        fp2 = get_device_fingerprint()

        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64)
        self.assertIsNotNone(re.fullmatch(r"[0-9a-f]{64}", fp1))

    def test_policy_hmac_vietnamese_and_key_ordering(self) -> None:
        """
        compute_policy_hmac và verify_policy_hmac xử lý đúng tiếng Việt có dấu,
        không phụ thuộc thứ tự key trong dict và phát hiện khi thay đổi 1 ký tự.
        """
        secret_hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

        policy_a = {
            "policy_id": 105,
            "child_id": 3,
            "policy_version": 5,
            "updated_at": 1795537900,
            "app_control": {
                "mode": "BLOCKLIST",
                "blocked_apps": [
                    {
                        "name": "game_x.exe",
                        "sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
                        "reason": "Trò chơi bị hạn chế theo khung giờ học tập",
                    }
                ],
            },
        }
        # Cùng nội dung nhưng đảo thứ tự các khóa ở cả cấp ngoài và cấp trong
        policy_b = {
            "updated_at": 1795537900,
            "app_control": {
                "blocked_apps": [
                    {
                        "reason": "Trò chơi bị hạn chế theo khung giờ học tập",
                        "name": "game_x.exe",
                        "sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
                    }
                ],
                "mode": "BLOCKLIST",
            },
            "policy_version": 5,
            "child_id": 3,
            "policy_id": 105,
        }

        sig_a = compute_policy_hmac(policy_a, secret_hex)
        sig_b = compute_policy_hmac(policy_b, secret_hex)

        self.assertEqual(sig_a, sig_b)
        self.assertTrue(verify_policy_hmac(policy_a, secret_hex, sig_a))
        self.assertTrue(verify_policy_hmac(policy_b, secret_hex, sig_a))

        # Thay đổi 1 ký tự trong trường tiếng Việt
        policy_tampered = {
            **policy_a,
            "app_control": {
                "mode": "BLOCKLIST",
                "blocked_apps": [
                    {
                        "name": "game_x.exe",
                        "sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
                        "reason": "Trò chơi bị hạn chế theo khung giờ học tậP",
                    }
                ],
            },
        }
        self.assertFalse(verify_policy_hmac(policy_tampered, secret_hex, sig_a))
        self.assertFalse(verify_policy_hmac(policy_a, secret_hex, "0" * 64))


class TestLocalStorage(unittest.TestCase):
    """Kiểm thử toàn diện LocalStorage trên cơ sở dữ liệu SQLite tạm."""

    def setUp(self) -> None:
        tmp_root = Path(__file__).resolve().parents[1] / ".tmp_test"
        tmp_root.mkdir(parents=True, exist_ok=True)
        self.temp_dir = tempfile.TemporaryDirectory(dir=str(tmp_root))
        self.db_path = Path(self.temp_dir.name) / "nested_dir" / "test_ogk_agent.db"
        self.storage = LocalStorage(db_path=self.db_path)
        self.policy_secret = (
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        )
        self.device_id = "12-550e8400-e29b-41d4-a716-446655440000"
        self.child_id = 3

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_init_db_creates_parent_dirs_and_wal_mode(self) -> None:
        """init_db tự tạo thư mục cha nếu chưa có và bật chế độ WAL."""
        self.assertTrue(self.db_path.exists())
        conn = sqlite3.connect(str(self.db_path))
        try:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")
        finally:
            conn.close()

    def test_device_config_encryption_at_rest_and_revocation(self) -> None:
        """
        Lưu & đọc device_config; kiểm tra dữ liệu thô trong SQLite không chứa plaintext
        của refresh_token và policy_secret.
        """
        self.assertIsNone(self.storage.get_device_config())

        plain_refresh = "Plaintext_RefreshToken_Secret_123456789"
        plain_policy_secret = self.policy_secret

        self.storage.save_device_config(
            device_id=self.device_id,
            child_id=self.child_id,
            refresh_token=plain_refresh,
            policy_secret=plain_policy_secret,
            enrolled_at=1795538000,
        )

        # Kiểm tra trực tiếp trong bảng SQLite thô
        conn = sqlite3.connect(str(self.db_path))
        try:
            raw_row = conn.execute(
                "SELECT refresh_token_enc, policy_secret_enc FROM device_config WHERE id = 1;"
            ).fetchone()
            self.assertIsNotNone(raw_row)
            raw_rt_enc, raw_ps_enc = raw_row
            self.assertNotEqual(raw_rt_enc, plain_refresh)
            self.assertNotEqual(raw_ps_enc, plain_policy_secret)
            self.assertNotIn(plain_refresh, raw_rt_enc)
            self.assertNotIn(plain_policy_secret, raw_ps_enc)
        finally:
            conn.close()

        # Đọc qua API LocalStorage phải giải mã đúng
        cfg = self.storage.get_device_config()
        self.assertIsNotNone(cfg)
        assert cfg is not None
        self.assertEqual(cfg["device_id"], self.device_id)
        self.assertEqual(cfg["child_id"], self.child_id)
        self.assertEqual(cfg["refresh_token"], plain_refresh)
        self.assertEqual(cfg["policy_secret"], plain_policy_secret)
        self.assertEqual(cfg["enrolled_at"], 1795538000)
        self.assertFalse(cfg["is_revoked"])

        # Đánh dấu thu hồi thiết bị
        self.assertTrue(self.storage.mark_device_revoked())
        cfg_revoked = self.storage.get_device_config()
        assert cfg_revoked is not None
        self.assertTrue(cfg_revoked["is_revoked"])

    def test_save_and_get_policy_hmac_verification(self) -> None:
        """save_policy lưu khi chữ ký đúng và từ chối (giữ bản cũ) khi chữ ký HMAC sai."""
        self.assertIsNone(self.storage.get_policy())

        valid_policy_v1 = {
            "policy_id": 105,
            "child_id": self.child_id,
            "policy_version": 1,
            "updated_at": 1795537000,
            "reason": "Chính sách học tập buổi tối",
        }
        sig_v1 = compute_policy_hmac(valid_policy_v1, self.policy_secret)
        self.storage.save_policy(valid_policy_v1, sig_v1, self.policy_secret)

        cached = self.storage.get_policy()
        self.assertIsNotNone(cached)
        assert cached is not None
        self.assertEqual(cached["policy_id"], 105)
        self.assertEqual(cached["policy_version"], 1)
        self.assertEqual(cached["policy"], valid_policy_v1)
        self.assertEqual(cached["signature"], sig_v1)

        # Thử lưu chính sách v2 với chữ ký giả mạo -> phải raise ValueError và giữ nguyên v1
        invalid_policy_v2 = {
            "policy_id": 105,
            "child_id": self.child_id,
            "policy_version": 2,
            "updated_at": 1795538000,
            "reason": "Chính sách bị sửa trái phép",
        }
        with self.assertRaises(ValueError):
            self.storage.save_policy(invalid_policy_v2, sig_v1, self.policy_secret)

        cached_after = self.storage.get_policy()
        assert cached_after is not None
        self.assertEqual(cached_after["policy_version"], 1)
        self.assertEqual(cached_after["policy"], valid_policy_v1)

    def test_event_queue_validation_and_idempotency_batching(self) -> None:
        """
        Kiểm tra:
        - Từ chối event_type ngoài 9 giá trị chuẩn hoặc duration_sec < 0.
        - Mỗi dict sự kiện trong get_unsynced_batch() chỉ có đúng 7 trường chuẩn.
        - Gọi get_unsynced_batch() 2 lần liên tiếp trước khi mark_batch_synced() trả về
          cùng idempotency_key và cùng danh sách sự kiện.
        - Sau mark_batch_synced() lô đó không xuất hiện lại.
        """
        with self.assertRaises(ValueError):
            self.storage.enqueue_event(
                ts=1795537500,
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="invalid_event_type",
                subject="tiktok.com",
                duration_sec=0,
                policy_id=105,
            )

        with self.assertRaises(ValueError):
            self.storage.enqueue_event(
                ts=1795537500,
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="app_stop",
                subject="game.exe",
                duration_sec=-5,
                policy_id=105,
            )

        with self.assertRaises(ValueError):
            self.storage.enqueue_event(
                ts=1795537500,
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="domain_query",
                subject="https://tiktok.com/full/path?secret=1",
                duration_sec=0,
                policy_id=105,
            )

        # Khi hàng đợi rỗng -> get_unsynced_batch trả về None
        self.assertIsNone(self.storage.get_unsynced_batch())

        # Chèn 3 sự kiện hợp lệ
        seq1 = self.storage.enqueue_event(
            ts=1795537501,
            device_id=self.device_id,
            child_id=self.child_id,
            event_type="blocked_domain",
            subject="tiktok.com",
            duration_sec=0,
            policy_id=105,
        )
        seq2 = self.storage.enqueue_event(
            ts=1795537510,
            device_id=self.device_id,
            child_id=self.child_id,
            event_type="app_start",
            subject="winword.exe",
            duration_sec=0,
            policy_id=105,
        )
        seq3 = self.storage.enqueue_event(
            ts=1795537570,
            device_id=self.device_id,
            child_id=self.child_id,
            event_type="app_stop",
            subject="winword.exe",
            duration_sec=60,
            policy_id=105,
        )
        self.assertEqual((seq1, seq2, seq3), (1, 2, 3))

        # Lần gọi 1: lấy batch
        batch1 = self.storage.get_unsynced_batch(limit=200)
        self.assertIsNotNone(batch1)
        assert batch1 is not None
        key1, events1 = batch1

        self.assertTrue(key1.startswith(f"{seq1}-"))
        self.assertEqual(len(events1), 3)

        expected_keys = {
            "ts",
            "device_id",
            "child_id",
            "type",
            "subject",
            "duration_sec",
            "policy_id",
        }
        for ev in events1:
            self.assertEqual(set(ev.keys()), expected_keys)

        # Giả lập rớt mạng và có thêm sự kiện thứ 4 chèn vào trước khi batch 1 kịp đồng bộ
        self.storage.enqueue_event(
            ts=1795537600,
            device_id=self.device_id,
            child_id=self.child_id,
            event_type="locked",
            subject="workstation",
            duration_sec=0,
            policy_id=105,
        )

        # Lần gọi 2 (trước khi mark_batch_synced): bắt buộc trả về đúng key1 và 3 sự kiện cũ
        batch2 = self.storage.get_unsynced_batch(limit=200)
        self.assertIsNotNone(batch2)
        assert batch2 is not None
        key2, events2 = batch2
        self.assertEqual(key1, key2)
        self.assertEqual(events1, events2)

        # Đánh dấu lô 1 đã đồng bộ
        synced_count = self.storage.mark_batch_synced(key1)
        self.assertEqual(synced_count, 3)

        # Lần gọi 3: chỉ trả về sự kiện thứ 4 với idempotency_key mới
        batch3 = self.storage.get_unsynced_batch(limit=200)
        self.assertIsNotNone(batch3)
        assert batch3 is not None
        key3, events3 = batch3
        self.assertNotEqual(key3, key1)
        self.assertTrue(key3.startswith("4-"))
        self.assertEqual(len(events3), 1)
        self.assertEqual(events3[0]["type"], "locked")

        self.storage.mark_batch_synced(key3)
        self.assertIsNone(self.storage.get_unsynced_batch())

    def test_all_nine_valid_event_types(self) -> None:
        """Đảm bảo cả 9 loại sự kiện theo Hợp đồng 1 đều được chấp nhận."""
        self.assertEqual(len(VALID_EVENT_TYPES), 9)
        for idx, ev_type in enumerate(sorted(VALID_EVENT_TYPES), start=1):
            seq_id = self.storage.enqueue_event(
                ts=1795537000 + idx,
                device_id=self.device_id,
                child_id=self.child_id,
                event_type=ev_type,
                subject="example.com",
                duration_sec=10,
                policy_id=105,
            )
            self.assertEqual(seq_id, idx)

    def test_sync_state_read_update_and_wipe_local_data(self) -> None:
        """
        Kiểm tra update_sync_state / get_sync_state và wipe_local_data:
        xóa đúng sự kiện có ts <= wipe_before_ts và reset thống kê sử dụng ngày hiện tại.
        """
        self.storage.update_sync_state(
            last_server_contact_ts=1795538000,
            quota_date="2026-11-26",
            quota_used_sec=1800,
            group_used={"study": 1200, "games": 600},
            fail_open_active=True,
        )
        state = self.storage.get_sync_state()
        self.assertEqual(state["last_server_contact_ts"], 1795538000)
        self.assertEqual(state["quota_date"], "2026-11-26")
        self.assertEqual(state["quota_used_sec"], 1800)
        self.assertEqual(state["group_used_sec"], {"games": 600, "study": 1200})
        self.assertTrue(state["fail_open_active"])

        # Chèn 3 sự kiện ở các mốc thời gian: 1000, 2000, 3000
        for ts_val in (1000, 2000, 3000):
            self.storage.enqueue_event(
                ts=ts_val,
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="app_start",
                subject="chrome.exe",
                duration_sec=0,
                policy_id=105,
            )

        deleted = self.storage.wipe_local_data(wipe_before_ts=2000)
        self.assertEqual(deleted, 2)

        # Kiểm tra chỉ còn lại sự kiện ts=3000
        batch = self.storage.get_unsynced_batch()
        self.assertIsNotNone(batch)
        assert batch is not None
        _key, remaining_events = batch
        self.assertEqual(len(remaining_events), 1)
        self.assertEqual(remaining_events[0]["ts"], 3000)

        # Kiểm tra quota_used_sec và group_used_json đã được reset về 0 / '{}'
        state_after_wipe = self.storage.get_sync_state()
        self.assertEqual(state_after_wipe["quota_used_sec"], 0)
        self.assertEqual(state_after_wipe["group_used_sec"], {})
        self.assertEqual(state_after_wipe["group_used_json"], "{}")

    def test_purge_old_events_respects_retention_and_sync_status(self) -> None:
        """
        purge_old_events chỉ xóa các sự kiện đã đồng bộ (synced = 1) cũ hơn retention_days,
        giữ lại sự kiện chưa đồng bộ (synced = 0) và sự kiện mới.
        """
        now_ts = 1800000000
        old_ts = now_ts - (91 * 86400)   # Cũ hơn 90 ngày
        recent_ts = now_ts - (10 * 86400)  # Mới 10 ngày

        # Sự kiện 1 & 2: đồng bộ ngay
        self.storage.enqueue_event(
            ts=old_ts,
            device_id=self.device_id,
            child_id=self.child_id,
            event_type="app_stop",
            subject="old_synced.exe",
            duration_sec=30,
            policy_id=105,
        )
        self.storage.enqueue_event(
            ts=recent_ts,
            device_id=self.device_id,
            child_id=self.child_id,
            event_type="app_stop",
            subject="recent_synced.exe",
            duration_sec=45,
            policy_id=105,
        )
        batch = self.storage.get_unsynced_batch()
        assert batch is not None
        self.storage.mark_batch_synced(batch[0])

        # Sự kiện 3: cũ hơn 90 ngày nhưng CHƯA đồng bộ (synced = 0)
        self.storage.enqueue_event(
            ts=old_ts,
            device_id=self.device_id,
            child_id=self.child_id,
            event_type="blocked_app",
            subject="old_unsynced.exe",
            duration_sec=0,
            policy_id=105,
        )

        purged_count = self.storage.purge_old_events(retention_days=90, now_ts=now_ts)
        self.assertEqual(purged_count, 1)

        # Kiểm tra trong DB còn đúng 2 sự kiện: recent_synced.exe và old_unsynced.exe
        conn = sqlite3.connect(str(self.db_path))
        try:
            subjects = [
                row[0]
                for row in conn.execute(
                    "SELECT subject FROM event_queue ORDER BY seq_id ASC;"
                ).fetchall()
            ]
            self.assertEqual(subjects, ["recent_synced.exe", "old_unsynced.exe"])
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
