import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QLabel
from parent_ui.api.remote_demo import RequestStatus, CommandStatus
from parent_ui.models import ApiError
from parent_ui.resources import configure
from parent_ui.windows.main import DemoWindow


class RemoteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        configure(cls.app)

    def setUp(self):
        self.w = DemoWindow()
        self.addCleanup(self.w.deleteLater)
        self.addCleanup(self.w.close)
        self.w.show()
        for key,value in (("email","test@example.org"),("password","x")):
            self.w.login.fields[key][1].edit.setText(value)
        self.w.submit()
        self.d = self.w.dashboard
        self.r = self.d.remote

    def test_requests(self):
        before = self.w.client.get_policy(1).to_json()
        req = self.r.new_request("b")
        self.d.update_remote()
        self.assertEqual(self.d.overview.values[3][1].text(),"2 yêu cầu")
        badge = self.d.request_badge
        self.assertEqual(self.d.sidebar.buttons[5].text().strip(), "Yêu cầu thêm giờ")
        self.assertEqual(badge.text(), "2")
        self.assertEqual(badge.width(), badge.height())
        self.d.menu.choose(5)
        page = self.d.remote_pages[5]
        page.decide(req,True)
        confirm = next(b for b in page.dialog.findChildren(QPushButton) if b.text()=="Đồng ý thêm 15 phút")
        confirm.click()
        confirm.click()
        QTest.qWait(180)
        self.assertEqual(req.status,RequestStatus.APPROVED)
        self.assertEqual(self.d.overview.values[3][1].text(),"1 yêu cầu")
        self.assertEqual(badge.text(), "1")
        count = len(self.r.notifications)
        with self.assertRaises(ApiError):
            self.r.decide(req.id, False)
        self.assertEqual(len(self.r.notifications),count)
        self.r.decide(1,False,True)
        self.d.update_remote()
        self.assertTrue(badge.isHidden())
        self.assertEqual(self.r.requests[1].status,RequestStatus.REJECTED)
        self.assertEqual(len(self.r.audit),2)
        self.assertEqual(self.w.client.get_policy(1).to_json(),before)
        self.d.menu.choose(11)
        page = self.d.remote_pages[11]
        next(b for b in page.content.findChildren(QPushButton) if b.text()=="Đánh dấu đã đọc").click()
        self.assertTrue(self.r.notifications[0].read)

    def test_pending_badge_caps_without_moving_menu(self):
        badge = self.d.request_badge
        menu = self.d.sidebar.buttons[5]
        QTest.qWait(20)
        original = menu.geometry()
        for count, caption in ((0, "0"), (9, "9"), (10, "10"), (99, "99"), (100, "99+")):
            badge.set_count(count)
            QTest.qWait(10)
            self.assertEqual(badge.isHidden(), count == 0)
            self.assertEqual(menu.geometry(), original)
            if count:
                self.assertEqual(badge.text(), caption)
                self.assertEqual(menu.width()-badge.geometry().right()-1, 8)
                self.assertGreaterEqual(badge.width(), badge.fontMetrics().horizontalAdvance(caption))

    def test_offline_command(self):
        self.d.family.choose(1)
        self.d.open_device("c")
        self.r.command("c",True)
        command = self.r.commands["c"]
        self.assertEqual(command.status,CommandStatus.ACCEPTED)
        with self.assertRaises(ApiError):
            self.r.command("c",True)
        with self.assertRaises(ApiError):
            self.r.ack("c",True)
        with patch("parent_ui.api.remote_demo.time",return_value=command.accepted_at+2):
            self.d.tick()
        self.assertEqual(command.status,CommandStatus.WAITING)
        self.assertFalse(self.r.locked.get("c"))
        self.w.client.simulate_connection(2,"c",True)
        self.d.family.refresh()
        self.r.ack("c",False)
        self.assertEqual(command.status,CommandStatus.FAILED)
        self.r.command("c",True)
        self.r.ack("c",True)
        self.d.update_remote()
        self.assertTrue(self.r.locked["c"])
        self.assertTrue(any("Đã khóa" in l.text() for l in self.d.devices.findChildren(QLabel)))
        self.r.command("c",False)
        self.r.ack("c",True)
        self.assertFalse(self.r.locked["c"])

    def test_pause(self):
        before = self.w.client.get_policy(1).to_json()
        self.r.command("a",True)
        self.r.ack("a",True)
        self.r.pause("a",15)
        self.d.open_device("a")
        pause = self.r.pauses["a"]
        with patch("parent_ui.pages.remote.time",return_value=pause.expires_at-75):
            self.d.remote_pages[10].countdown()
            self.assertIn("01:15",self.d.remote_pages[10].clock_label.text())
        with patch("parent_ui.api.remote_demo.time",return_value=pause.expires_at):
            self.d.tick()
            self.d.tick()
        self.assertTrue(self.r.locked["a"])
        self.assertNotIn("a",self.r.pauses)
        self.assertEqual(self.r.audit[-1].actor,"Đồng hồ Demo")
        self.r.pause("a",30)
        self.r.end_pause("a")
        self.assertEqual([e.action for e in self.r.audit].count("END_PAUSE"),2)
        self.assertEqual(self.w.client.get_policy(1).to_json(),before)

    def test_errors_and_cleanup(self):
        page = self.d.remote_pages[5]
        self.d.menu.choose(5)
        for code in ("NETWORK","ACCESS_DENIED"):
            self.r.failure = code
            page.run(lambda:self.r.decide(1,True))
            self.assertTrue(page.notice.text())
            self.assertEqual(self.r.requests[1].status,RequestStatus.PENDING)
        self.r.failure = "SESSION_EXPIRED"
        page.load()
        self.assertIsNone(self.w.auth.state.current)
        self.assertFalse(self.d.clock.isActive())
        self.assertFalse(page.refresh_job.isActive())
