import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QFontInfo
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLineEdit

from parent_ui.api.mock_client import Scenario
from parent_ui.pages.dashboard import ENTRIES
from parent_ui.services.reports import today
from parent_ui.resources import configure, icon
from parent_ui.windows.main import DemoWindow


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        configure(cls.app)

    def setUp(self):
        self.w = DemoWindow()
        self.w.show()
        self.app.processEvents()
        self.form = self.w.login
        self.fields = {k: f.edit for k, (_, f) in self.form.fields.items()}

    def tearDown(self):
        self.w.close()
        self.w.deleteLater()
        self.app.processEvents()

    def fill(self, password="x"):
        self.fields["email"].setText("demo@example.org")
        self.fields["password"].setText(password)

    def scenario(self, mode):
        self.form.demo.popup.actions()[list(Scenario).index(mode)].trigger()

    def test_validation(self):
        self.w.submit()
        self.assertIn("đầy đủ", self.form.notice.text())
        self.fill()
        self.fields["email"].setText("a@")
        self.w.submit()
        self.assertIn("chưa hợp lệ", self.form.notice.text())

    def test_login_logout(self):
        self.fill()
        field = self.form.fields["password"][1]
        self.assertEqual(field.edit.echoMode(), QLineEdit.Password)
        field.toggle.click()
        self.assertEqual(field.edit.echoMode(), QLineEdit.Normal)
        self.form.submit.click()
        self.assertFalse(self.form.submit.isEnabled())
        QTest.qWait(450)
        self.assertIsNotNone(self.w.auth.state.current)
        self.assertFalse(field.edit.text())
        self.w.dashboard.exit_button.click()
        self.assertIsNone(self.w.auth.state.current)
        self.assertEqual(field.edit.echoMode(), QLineEdit.Password)

    def test_setup(self):
        self.form.switch.click()
        self.fill()
        self.fields["name"].setText("Lan")
        self.w.submit()
        self.assertIn("10", self.form.notice.text())
        self.fields["password"].setText("x" * 10)
        self.w.submit()
        self.assertIn("khớp", self.form.notice.text())
        self.fields["confirm"].setText("x" * 10)
        self.w.submit()
        self.assertFalse(self.form.setup)
        self.fill()
        self.w.submit()
        self.assertIn("không đúng", self.form.notice.text())
        self.fill("x" * 10)
        self.w.submit()
        self.assertEqual(self.w.auth.state.current.full_name, "Lan")

    def test_five_failures(self):
        self.fill()
        self.scenario(Scenario.INVALID)
        for i in range(4):
            self.w.submit()
            self.assertIn("không đúng", self.form.notice.text())
        self.w.submit()
        self.assertIn("15:00", self.form.countdown.text())
        self.assertFalse(self.form.submit.isEnabled())
        self.scenario(Scenario.NORMAL)
        self.w.submit()
        self.assertIsNone(self.w.auth.state.current)
        with patch("parent_ui.pages.auth.monotonic", return_value=self.form.until + 1):
            self.form.tick()
        self.assertTrue(self.form.submit.isEnabled())

    def test_mock_errors(self):
        self.fill()
        for mode, text in [(Scenario.NETWORK, "kết nối"), (Scenario.LIMIT, "phiên"),
                           (Scenario.LOCKED, "tạm khóa"), (Scenario.RATE, "quá nhiều")]:
            self.scenario(mode)
            self.w.submit()
            self.assertIn(text, self.form.notice.text())
            self.assertIsNone(self.w.auth.state.current)
        self.assertIn("00:30", self.form.countdown.text())

    def test_expiry(self):
        self.fill()
        self.scenario(Scenario.EXPIRE)
        self.w.submit()
        with patch("time.time", return_value=self.w.auth.state.current.expires_at):
            self.w.check_session()
        self.assertIsNone(self.w.auth.state.current)
        self.assertIn("hết hạn", self.form.notice.text())

    def test_layout_and_navigation(self):
        self.assertEqual(QFontInfo(self.form.title.font()).family(), "Be Vietnam Pro")
        for asset in ["parentio"] + [entry[1] for entry in ENTRIES]:
            self.assertFalse(icon(asset).pixmap(32, 32).isNull())
        self.fill()
        self.w.submit()
        dash = self.w.dashboard
        self.app.processEvents()
        for index, item in enumerate(dash.sidebar.buttons):
            item.click()
            self.assertEqual(index, dash.stack.currentIndex())
        for width in (480, 1440, 640, 1100):
            self.w.resize(width, 650)
            QTest.qWait(30)
            self.assertEqual(dash.menu.isVisible(), width < 850)
            self.assertEqual(self.w.pages.currentWidget().horizontalScrollBar().maximum(), 0)
        for menu in (dash.menu, self.form.demo):
            for index, action in enumerate(menu.popup.actions()):
                action.trigger()
                self.assertGreater(menu.sizeHint().width(), menu.fontMetrics().horizontalAdvance(menu.text()))
                if menu is dash.menu:
                    self.assertEqual(dash.stack.currentIndex(), index)

    def test_popup_and_compact_auth(self):
        self.w.resize(420, 640)
        QTest.qWait(30)
        self.assertFalse(self.form.intro.isVisible())
        self.assertTrue(self.form.small_brand.isVisible())
        widget = self.form.demo
        widget.click()
        QTest.qWait(30)
        self.assertTrue(widget.popup.isVisible())
        for action in widget.popup.actions():
            rect = widget.popup.actionGeometry(action)
            metrics = widget.popup.fontMetrics()
            self.assertGreaterEqual(rect.height(), metrics.height())
            self.assertGreaterEqual(rect.width(), metrics.horizontalAdvance(action.text()))
        widget.popup.close()
        self.form.switch.click()
        QTest.qWait(30)
        self.assertTrue(self.fields["confirm"].isVisible())
        self.assertEqual(self.w.pages.currentWidget().horizontalScrollBar().maximum(), 0)

    def test_overview(self):
        self.fill()
        self.w.submit()
        self.w.resize(1440, 1024)
        QTest.qWait(50)
        dash = self.w.dashboard
        page = dash.overview
        self.assertEqual([value.text() for _, value, _ in page.values],
                         ["2 thiết bị", "45 phút", "1 giờ 45 phút" if today().weekday() >= 5 else "1 giờ 15 phút", "1 yêu cầu"])
        self.assertEqual(page.chart.y(), page.request.y())
        self.assertEqual(len(page.bars), 7)
        page.selector.popup.actions()[1].trigger()
        self.assertEqual(page.device_list.count(), 1)
        self.assertEqual(page.values[1][1].text(), "39 phút")
        self.assertFalse(page.pending.isVisible())
        page.selector.choose(0)
        self.w.resize(390, 844)
        QTest.qWait(50)
        self.assertLess(page.devices.y(), page.request.y())
        self.assertLess(page.request.y(), page.chart.y())
        self.assertTrue(page.pending.isVisible())
        self.assertTrue(all(item.isEnabled() for item in page.decisions))
        self.assertLessEqual(page.devices.geometry().right(), page.width())
        page.navigate.emit(1)
        self.assertEqual(dash.stack.currentIndex(), 1)
