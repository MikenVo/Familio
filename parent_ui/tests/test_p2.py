import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtGui import QFontInfo
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton

from parent_ui.dialogs.devices import AddChild, Revoke
from parent_ui.models import DeviceStatus
from parent_ui.resources import configure
from parent_ui.windows.main import DemoWindow


class DevicesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        configure(cls.app)

    def start(self, mode="multiple"):
        self.w = DemoWindow(mode)
        self.addCleanup(self.w.deleteLater)
        self.addCleanup(self.w.close)
        self.w.show()
        self.w.login.fields["email"][1].edit.setText("p@example.org")
        self.w.login.fields["password"][1].edit.setText("p")
        self.w.submit()
        self.dash = self.w.dashboard
        self.page = self.dash.devices
        self.state = self.page.family
        self.dash.menu.choose(1)
        QTest.qWait(20)

    def enrollment(self):
        self.page.enroll()
        form = self.page.dialog
        form.generate.click()
        QTest.qWait(150)
        return form

    def test_empty_add_validation_selection(self):
        self.start("empty")
        self.assertIsNone(self.state.child_id)
        self.page.enroll()
        form = self.page.dialog
        self.assertIsInstance(form, AddChild)
        for name in [" ", "a"*101]:
            form.name.edit.setText(name)
            form.run(form.create)
            QTest.qWait(150)
            self.assertIn("100", form.notice.text())
            self.assertFalse(self.state.profiles)
        form.name.edit.setText(" Mai ")
        form.age.choose(1)
        form.run(form.create)
        QTest.qWait(150)
        child = self.state.profiles[0]
        self.assertEqual((child.name, child.age_group), ("Mai", "12-15"))
        self.assertEqual(self.state.by_child[child.child_id], [])
        self.assertEqual(self.dash.overview.values[0][1].text(), "0 thiết bị")

    def test_pair_and_revoke(self):
        self.start("single")
        form = self.enrollment()
        self.assertRegex(form.code.text(), "^[A-Z0-9]{4}-[A-Z0-9]{4}$")
        form.copy.click()
        self.assertEqual(self.app.clipboard().text(), form.entry.code)
        self.app.clipboard().clear()
        form.simulate.click()
        QTest.qWait(150)
        self.assertIn("thành công", form.notice.text())
        self.assertFalse(form.poll.isActive())
        self.assertFalse(form.timer.isActive())
        form.reject()
        device = self.state.by_child[1][0]
        self.page.detail(self.state.profiles[0], device)
        self.assertIn("Agent", self.page.dialog.notice.text())
        self.page.dialog.reject()
        revoke = Revoke(self.page, self.state.profiles[0], device)
        self.page.show_form(revoke)
        confirm = next(b for b in revoke.findChildren(QPushButton) if "Xác nhận" in b.text())
        confirm.click()
        confirm.click()
        QTest.qWait(150)
        self.assertEqual(self.state.by_child[1][0].connection, DeviceStatus.REVOKED)
        texts = [w.text() for w in self.dash.overview.findChildren(QLabel)]
        self.assertTrue(any("3 thiết bị" in t and "2 trực tuyến" in t for t in texts))

    def test_expiry_retry_and_cleanup(self):
        self.start()
        form = self.enrollment()
        with patch("time.time", return_value=form.entry.expires_at):
            form.tick()
        self.assertFalse(form.poll.isActive())
        self.assertTrue(form.generate.isVisible())
        old = form.entry
        form.generate.click()
        QTest.qWait(150)
        self.assertNotEqual(form.entry.code, old.code)
        form.reject()
        self.assertFalse(form.poll.isActive())
        self.assertFalse(form.timer.isActive())
        form = self.enrollment()
        self.w.expire()
        self.assertFalse(form.timer.isActive())
        self.assertFalse(form.poll.isActive())
        self.assertIsNone(self.w.auth.state.current)

    def test_failures_selection_resize(self):
        self.start()
        self.dash.overview.selector.choose(1)
        self.assertEqual(self.state.child_id, 2)
        self.assertEqual(self.state.by_child[2][0].connection, DeviceStatus.OFFLINE)
        self.state.choose(0)
        self.assertEqual(self.dash.overview.values[0][1].text(), "2 thiết bị")
        self.w.resize(390, 780)
        QTest.qWait(30)
        self.assertEqual(self.w.pages.currentWidget().horizontalScrollBar().maximum(), 0)
        self.page.mode.choose(1)
        QTest.qWait(150)
        form = self.enrollment()
        self.assertIn("kết nối", form.notice.text())
        self.assertFalse(form.timer.isActive())
        self.assertEqual(QFontInfo(form.font()).family(), "Be Vietnam Pro")
        form.reject()
        self.page.mode.choose(2)
        QTest.qWait(150)
        self.assertIn("quyền", self.page.notice.text())
        self.page.mode.choose(3)
        QTest.qWait(150)
        self.assertIsNone(self.w.auth.state.current)
