"""Contract V2 TCP and Qt regression tests. Run without Windows Agent imports."""

from functools import partial
import os
from threading import Thread
from time import monotonic
import unittest

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QSystemTrayIcon

from agent.tray_ui.audio.mock_audio import MockAudio
from agent.tray_ui.dialogs.extra_time import ExtraTimeDialog
from agent.tray_ui.ipc.base import MAX_FRAME, Decoder, encode
from agent.tray_ui.ipc.client import AgentClient
from agent.tray_ui.ipc.tcp_client import TcpClient
from agent.tray_ui.main import ROOT
from agent.tray_ui.main_window import CONNECTING, MainWindow
from agent.tray_ui.mock_agent import MockAgent
from agent.tray_ui.tray_icon import TrayIcon


class FramingTests(unittest.TestCase):
    def test_fragmented_utf8_and_multiple_frames(self):
        payload = {"reason": "Nộp bài\nTin học"}
        wire = encode(payload) + encode({})
        decoder = Decoder()
        output = []
        for byte in wire:
            output.extend(decoder.feed(bytes([byte])))
        self.assertEqual(output, [payload, {}])

    def test_invalid_frames_and_size_bound(self):
        largest_frame = {"s": "a" * (MAX_FRAME - len(encode({"s": ""})))}
        self.assertEqual(list(Decoder().feed(encode(largest_frame))), [largest_frame])
        with self.assertRaises(ValueError):
            encode({"s": "a" * MAX_FRAME})
        for invalid in (b"x" * MAX_FRAME, b"[]\n", b'{"s": NaN}\n', b"\xff\n"):
            with self.subTest(head=invalid[:15]), self.assertRaises(ValueError):
                list(Decoder().feed(invalid))


class QtContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setQuitOnLastWindowClosed(False)
        cls.app.setStyleSheet((ROOT / "styles" / "theme.qss").read_text(encoding="utf-8"))

    def setUp(self):
        self.mock = None
        self.start_mock(("127.0.0.1", 0))
        self.audio = MockAudio()
        self.client = AgentClient(partial(TcpClient, self.mock.server_address), self.audio)
        self.window = MainWindow(self.client, preview_schedule=True)
        self.responses = []
        self.client.response.connect(self.record_response)
        self.client.start()
        self.addCleanup(self.finish)
        self.window.show()
        self.wait_for(lambda: self.window.groups.rowCount() == 3)

    def record_response(self, action, frame):
        if action != "get_status":
            self.responses.append((action, frame))

    def start_mock(self, address):
        self.mock = MockAgent(address)
        self.mock_thread = Thread(target=self.mock.serve_forever, daemon=True)
        self.mock_thread.start()

    def stop_mock(self):
        if self.mock is not None:
            self.mock.shutdown()
            self.mock.drop_clients()
            self.mock.server_close()
            self.mock_thread.join(timeout=1)
            self.mock = None

    def finish(self):
        self.client.close()
        self.window.countdown.close()
        self.window.deleteLater()
        self.stop_mock()
        QTest.qWait(15)

    def wait_for(self, predicate, timeout=2.5):
        until = monotonic() + timeout
        while not predicate() and monotonic() < until:
            QTest.qWait(15)
        self.assertTrue(predicate(), "Không nhận được trạng thái mong đợi")

    def send_form(self, minutes=15):
        def fill():
            dialog = self.app.activeModalWidget()
            if isinstance(dialog, ExtraTimeDialog):
                dialog.minutes.setValue(minutes)
                dialog.reason.setText("Nộp bài Tin học")
                dialog.accept()

        QTimer.singleShot(0, fill)
        QTest.mouseClick(self.window.extra, Qt.MouseButton.LeftButton)

    def test_status_requests_notifications_and_audio(self):
        self.assertTrue(self.window.connected)
        self.assertIn("02:00:00", self.window.quota.text())
        self.assertEqual(self.window.apps.rowCount(), 2)
        self.client.request("ping")
        self.wait_for(lambda: any(action == "ping" and frame["payload"]["status"] == "alive"
                                  for action, frame in self.responses))

        for minutes in (10, 5, 1):
            self.mock.console(str(minutes))
            self.wait_for(lambda: f"{minutes} phút" in self.window.audit[0][2] if self.window.audit else False)
        self.mock.console("group")
        self.wait_for(lambda: self.window.audit[0][1] == "Hết hạn mức nhóm ứng dụng")
        self.mock.console("block")
        self.wait_for(lambda: "Solitaire.exe" in self.window.audit[0][2])
        self.assertIn("Lý do", self.window.audit[0][2])
        self.mock.console("lock")
        self.wait_for(self.window.countdown.isVisible)
        self.assertIn("Hết thời gian", self.window.countdown_detail.text())
        self.assertIn("00:01:00", self.window.countdown_value.text())

        self.send_form()
        self.wait_for(lambda: "Đang chờ" in self.window.request_status.text())
        self.mock.console("yes")
        self.wait_for(lambda: "Đã duyệt" in self.window.request_status.text())
        self.send_form()
        self.wait_for(lambda: "Vui lòng chờ 60 giây" in self.window.request_status.text())
        with self.mock.lock:
            self.mock.last_request.pop("request_extra_time")
        self.send_form()
        self.wait_for(lambda: "Đang chờ" in self.window.request_status.text())
        self.mock.console("no")
        self.wait_for(lambda: "Đã từ chối" in self.window.request_status.text())

        self.window.sync.click()
        self.wait_for(lambda: "Đã cập nhật" in self.window.sync_status.text())
        self.window.sync.click()
        self.wait_for(lambda: "Vui lòng chờ 10 giây" in self.window.sync_status.text())
        with self.mock.lock:
            self.mock.last_request.pop("force_sync")
        self.mock.console("server")
        self.window.sync.click()
        self.wait_for(lambda: "chưa kết nối được" in self.window.sync_status.text())

        self.mock.console("mute")
        self.wait_for(lambda: self.audio.muted)
        self.mock.console("restore")
        self.wait_for(lambda: not self.audio.muted)
        self.mock.console("empty")
        self.wait_for(lambda: self.window.apps.rowCount() == 0)
        self.assertIn("Hiện chưa", self.window.apps_empty.text())

    def test_disconnect_and_reconnect_after_mock_restart(self):
        address = self.mock.server_address
        self.stop_mock()
        self.wait_for(lambda: self.window.connection.text() == CONNECTING)
        self.assertFalse(self.window.extra.isEnabled())
        self.assertEqual(self.window.timer.text(), "—")
        self.start_mock(address)
        self.wait_for(lambda: self.window.groups.rowCount() == 3, timeout=4.5)

    def test_hide_close_and_reopen_keep_agent_quota(self):
        if os.getenv("FAMILIO_TEST_NATIVE_TRAY") == "1":
            self.assertTrue(QSystemTrayIcon.isSystemTrayAvailable())
        tray = TrayIcon(self.window, QIcon(str(ROOT / "assets" / "familio.png")))
        self.window.tray = tray
        self.window.on_connection(True)
        if QSystemTrayIcon.isSystemTrayAvailable():
            tray.show()
            self.assertTrue(tray.isVisible())
        mock = self.mock
        self.window.close()
        self.assertFalse(self.window.isVisible())
        tray.menu.actions()[0].trigger()
        self.assertTrue(self.window.isVisible())
        self.assertIs(self.mock, mock)
        self.assertIn("01:00", self.window.quota.text())
        self.assertNotEqual(self.window.timer.text(), "—")
        tray.sync_action.trigger()
        self.wait_for(lambda: "Đã cập nhật" in self.window.sync_status.text())

    def test_hybrid_idle_report_activity_and_windows_helpers(self):
        from unittest.mock import MagicMock, patch
        from agent.tray_ui.main import _acquire_windows_lock

        idle_client = AgentClient(
            partial(TcpClient, self.mock.server_address),
            self.audio,
            idle_provider=lambda: 42.5,
        )
        idle_client.start()
        try:
            self.wait_for(lambda: self.mock.last_reported_idle_sec == 42.5, timeout=3.5)
        finally:
            idle_client.close()

        # Verify Windows lock helper uses Path cleanly (regression for missing Path import)
        lock, acquired = _acquire_windows_lock(background=True)
        if lock is not None:
            lock.unlock()
        self.assertIsInstance(acquired, bool)

        # Verify WinAudio defensive pycaw resolver handles both 20240210 & newer EndpointVolume API
        if os.name == "nt":
            from agent.tray_ui.audio import win_audio

            fake_ep = MagicMock()
            fake_ep.GetMute.return_value = 0
            wrapper_dev = MagicMock()
            wrapper_dev.EndpointVolume = fake_ep
            with patch.object(win_audio.AudioUtilities, "GetSpeakers", return_value=wrapper_dev):
                self.assertFalse(win_audio._set_mute(True))
                fake_ep.SetMute.assert_called_with(1, None)

            with patch.object(win_audio.AudioUtilities, "GetSpeakers", return_value=None):
                with self.assertRaises(RuntimeError):
                    win_audio._set_mute(True)


class LiveDashboardIpcTests(unittest.TestCase):
    """End-to-end tests of the official Figma DashboardWindow wired to LiveDashboardClient + MockAgent."""

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setQuitOnLastWindowClosed(False)
        from agent.tray_ui.components.dashboard import load_fonts
        load_fonts()
        cls.app.setStyleSheet((ROOT / "styles" / "theme.qss").read_text(encoding="utf-8"))

    def setUp(self):
        from agent.tray_ui.dashboard_window import MainWindow as DashboardWindow
        from agent.tray_ui.ipc_dashboard import LiveDashboardClient

        self.mock = MockAgent(("127.0.0.1", 0))
        self.mock_thread = Thread(target=self.mock.serve_forever, daemon=True)
        self.mock_thread.start()
        self.audio = MockAudio()
        self.ipc = AgentClient(
            partial(TcpClient, self.mock.server_address),
            self.audio,
            idle_provider=lambda: 7.0,
        )
        self.live = LiveDashboardClient(self.ipc)
        self.window = DashboardWindow(self.live)
        self.window.show()
        self.live.start()
        self.addCleanup(self.finish)
        self.wait_for(lambda: self.live.connected and self.live.quota == 7200)

    def finish(self):
        self.live.close()
        self.window.close()
        self.window.deleteLater()
        self.mock.shutdown()
        self.mock.drop_clients()
        self.mock.server_close()
        self.mock_thread.join(timeout=1)
        QTest.qWait(15)

    def wait_for(self, predicate, timeout=3.0):
        until = monotonic() + timeout
        while not predicate() and monotonic() < until:
            QTest.qWait(15)
        self.assertTrue(predicate(), "Không nhận được trạng thái mong đợi trên Dashboard IPC V2")

    def test_live_dashboard_status_sync_extra_time_alerts_and_audio(self):
        self.assertEqual(len(self.live.budgets), 3)
        self.assertEqual(self.window.home.total.text(), "2 giờ")
        self.wait_for(lambda: self.mock.last_reported_idle_sec == 7.0)

        # Force sync updates policy_version
        self.window.force_sync()
        self.wait_for(lambda: self.live.policy_version == "v12")
        self.assertEqual(self.window.pages["settings"].policy_field.text(), "v12")

        # Flexible extra-time request (20 minutes) + parent approval
        self.window.alert.open_form()
        self.window.alert.minutes.setValue(20)
        self.window.alert.reason.setText("Làm bài tập Toán")
        self.window.alert.primary.click()
        self.wait_for(lambda: self.live.request_state == "pending")
        self.mock.console("yes")
        self.wait_for(lambda: self.live.request_state == "approved")
        self.assertEqual(self.window.alert.mode, "approved")
        self.assertIn("+20 phút", self.window.alert.highlight.text())

        # App block & Website block (blocked_domain) transparent alerts
        self.mock.console("block")
        self.wait_for(lambda: self.window.alert.mode == "app_blocked")
        self.assertIn("Solitaire.exe", self.window.alert.highlight.text())

        self.mock.console("web")
        self.wait_for(lambda: self.window.alert.mode == "blocked_domain")
        self.assertIn("tiktok.com", self.window.alert.highlight.text())
        self.assertIn("Mạng xã hội", self.window.alert.body.text())

        # 60s lock countdown alert
        self.mock.console("lock")
        self.wait_for(lambda: self.window.alert.mode == "lock_countdown")
        self.assertIn("Khóa sau", self.window.alert.highlight.text())
        self.window.alert.reject()

        # Audio delegation
        self.mock.console("mute")
        self.wait_for(lambda: self.audio.muted)
        self.mock.console("restore")
        self.wait_for(lambda: not self.audio.muted)

    def test_enrollment_dialog_routes_through_ipc_valid_invalid_unreachable_and_revoked(self):
        settings = self.window.pages["settings"]
        dlg = settings.enroll_dialog
        self.assertIs(dlg._live_client, self.live)

        # 1. Server unreachable -> SERVER_UNREACHABLE error shown, dialog stays open
        self.mock.server_up = False
        dlg.server_input.setText("https://127.0.0.1:8443")
        dlg.code_input.setText("A7K9M2P4")
        dlg.submit()
        self.wait_for(lambda: dlg.primary.isEnabled())
        self.assertIn("chưa kết nối", dlg.status_label.text().lower())

        # 2. Invalid/expired code -> FORBIDDEN error shown
        self.mock.server_up = True
        dlg.code_input.setText("BAD00000")
        dlg.submit()
        self.wait_for(lambda: dlg.primary.isEnabled())
        self.assertIn("không hợp lệ", dlg.status_label.text().lower())

        # 3. Valid code -> enrolled signal emitted with device_id
        got = []
        dlg.enrolled.connect(got.append)
        dlg.code_input.setText("K8M2P9Q4")
        dlg.submit()
        self.wait_for(lambda: len(got) == 1)
        self.assertEqual(got[0]["device_id"], "mock-k8m2-p9q4")
        self.assertTrue(got[0]["enrolled"])

        # 4. Device revoked event -> handled safely without crash
        self.mock.event(
            "device_revoked",
            reason="device_revoked",
            message="Thiết bị đã bị phụ huynh thu hồi.",
        )
        self.wait_for(lambda: self.live.revoked and self.window.alert.mode == "device_revoked")
        self.assertIn("thu hồi", self.window.alert.body.text().lower())
        self.window.alert.reject()


class PipeClientSidSecurityTests(unittest.TestCase):
    def test_pipe_client_verifies_trusted_owner_sid(self):
        from unittest.mock import MagicMock, patch
        from agent.tray_ui.ipc.pipe_client import PipeClient, TRUSTED_OWNERS

        self.assertEqual(TRUSTED_OWNERS, {"S-1-5-18", "S-1-5-32-544"})

        # 1. SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) are accepted
        for trusted_sid in ("S-1-5-18", "S-1-5-32-544"):
            fake_handle = MagicMock()
            fake_sd = MagicMock()
            with (
                patch("agent.tray_ui.ipc.pipe_client.win32file.CreateFile", return_value=fake_handle),
                patch("agent.tray_ui.ipc.pipe_client.win32security.GetSecurityInfo", return_value=fake_sd),
                patch("agent.tray_ui.ipc.pipe_client.win32security.ConvertSidToStringSid", return_value=trusted_sid),
            ):
                client = PipeClient()
                self.assertIs(client.handle, fake_handle)
                client.close()
                fake_handle.Close.assert_called_once()

        # 2. Regular non-admin user SID is rejected with PermissionError and handle is closed
        untrusted_handle = MagicMock()
        fake_sd = MagicMock()
        with (
            patch("agent.tray_ui.ipc.pipe_client.win32file.CreateFile", return_value=untrusted_handle),
            patch("agent.tray_ui.ipc.pipe_client.win32security.GetSecurityInfo", return_value=fake_sd),
            patch(
                "agent.tray_ui.ipc.pipe_client.win32security.ConvertSidToStringSid",
                return_value="S-1-5-21-1234567890-1001",
            ),
        ):
            with self.assertRaises(PermissionError):
                PipeClient()
            untrusted_handle.Close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
