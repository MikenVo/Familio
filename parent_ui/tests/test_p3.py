import os
import unittest
from copy import deepcopy
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QCheckBox

from parent_ui.models import ApiError
from parent_ui.models.policy import Policy, validate
from parent_ui.resources import configure
from parent_ui.windows.main import DemoWindow


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        configure(cls.app)

    def setUp(self):
        self.w = DemoWindow()
        self.w.resize(1200, 850)
        self.w.show()
        self.addCleanup(self.w.deleteLater)
        self.addCleanup(self.w.close)
        self.w.login.fields["email"][1].edit.setText("p@example.org")
        self.w.login.fields["password"][1].edit.setText("p")
        self.w.submit()
        self.d = self.w.dashboard
        self.limits, self.calendar = self.d.editors
        self.d.menu.choose(2)
        self.state = self.d.policies
        self.client = self.w.client

    def save(self, page):
        with patch.object(page, "ask", return_value=True):
            page.confirm_save()
            page.confirm_save()
        QTest.qWait(150)

    def test_limits_budget_and_audit(self):
        server = self.client.policies[self.client.active_email, 1]
        server["app_control"]["extra"] = {"unmanaged": 2}
        server["app_control"]["group_budgets"][0]["apps"].append({"name":"example.exe"})
        self.state.reload(1)
        self.limits.render()
        self.limits.inputs["weekday"][0].setValue(0)
        self.limits.findChildren(QCheckBox)[-2].setChecked(False)
        self.save(self.limits)
        saved = self.client.get_policy(1)
        self.assertEqual(saved.version, 2)
        self.assertEqual(saved.data["daily_quota_min"]["weekday"], 0)
        group = saved.data["app_control"]["group_budgets"][0]
        self.assertEqual(group["daily_limit_min"], 0)
        self.assertEqual(group["apps"], [{"name":"example.exe"}])
        self.assertEqual(saved.data["app_control"]["extra"], {"unmanaged":2})
        self.assertEqual(Policy.from_json(saved.to_json()).to_json(), saved.data)
        self.assertEqual(len(self.client.policy_audit), 1)
        self.assertEqual(self.client.policy_audit[0]["old_value_json"]["policy_version"], 1)
        for invalid in (-1, True, 1.5, None):
            with self.assertRaises(ApiError):
                validate({"daily_quota_min":{"weekday":invalid, "weekend":0}})
        with self.assertRaises(ApiError):
            validate({"weekly_schedule":[[1]*47]*7})

    def test_schedule_and_partial_save(self):
        self.d.menu.choose(3)
        QTest.qWait(40)
        page = self.calendar
        grid = page.grid
        self.assertEqual(grid.rowCount()*grid.columnCount(),336)
        start, end = [grid.visualItemRect(grid.item(0, col)).center() for col in (0, 3)]
        QTest.mousePress(grid.viewport(), Qt.LeftButton, pos=start)
        QTest.mouseMove(grid.viewport(), end)
        QTest.mouseRelease(grid.viewport(), Qt.LeftButton, pos=end)
        self.assertEqual(grid.week[0][:4], [1]*4)
        page.copy_day()
        self.assertEqual(grid.week[1], grid.week[0])
        page.undo()
        self.assertNotEqual(grid.week[1], grid.week[0])
        with patch.object(page, "ask", return_value=False):
            page.fill(0, True)
        self.assertTrue(any(grid.week[0]))
        week = deepcopy(grid.week)
        self.d.menu.choose(2)
        self.limits.inputs["weekend"][1].setValue(10)
        self.save(self.limits)
        self.assertEqual(self.state.get(1).values["weekly_schedule"], week)
        self.assertNotEqual(self.client.get_policy(1).data["weekly_schedule"], week)
        self.d.menu.choose(3)
        self.save(page)
        self.assertEqual(self.client.get_policy(1).data["weekly_schedule"], week)
        self.assertEqual(self.client.get_policy(1).version, 3)

    def test_errors_and_conflict(self):
        self.limits.inputs["weekday"][1].setValue(15)
        for code in ("SAVE_FAILED", "NETWORK", "ACCESS_DENIED"):
            self.client.policy_error = code
            self.save(self.limits)
            self.assertEqual(self.state.get(1).values["daily_quota_min"]["weekday"],135)
            self.assertEqual(self.client.policy_audit, [])
        self.limits.scenario(5)
        self.save(self.limits)
        self.assertTrue(self.limits.retry.isVisible())
        self.assertEqual(self.state.get(1).saved.version, 1)
        with patch.object(self.limits, "ask", return_value=True):
            self.limits.reload()
        self.assertEqual(self.state.get(1).saved.version, 2)
        self.limits.inputs["weekday"][0].setValue(5)
        self.client.policy_error = "SESSION_EXPIRED"
        self.save(self.limits)
        self.assertIsNone(self.w.auth.state.current)

    def test_switch_and_resize(self):
        self.limits.inputs["weekday"][0].setValue(5)
        self.d.family.choose(1)
        self.assertTrue(self.d.draft_notice.isVisible())
        self.assertEqual(self.limits.child_id, 2)
        self.assertEqual(self.limits.draft.values["daily_quota_min"]["weekday"],90)
        self.d.family.choose(0)
        self.assertEqual(self.limits.inputs["weekday"][0].value(), 5)
        for index in (2,3):
            self.d.menu.choose(index)
            self.w.resize(390, 750)
            QTest.qWait(50)
            self.assertEqual(self.w.pages.currentWidget().horizontalScrollBar().maximum(), 0)
