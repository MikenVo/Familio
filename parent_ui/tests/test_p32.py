import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QCheckBox, QSpinBox

from parent_ui.components.widgets import Dropdown
from parent_ui.resources import configure
from parent_ui.windows.main import DemoWindow


class ComponentTests(unittest.TestCase):
    def test_limit_controls(self):
        app = QApplication.instance() or QApplication([])
        configure(app)
        window = DemoWindow()
        self.addCleanup(window.deleteLater)
        self.addCleanup(window.close)
        window.show()
        window.login.fields["email"][1].edit.setText("demo@example.org")
        window.login.fields["password"][1].edit.setText("x")
        window.submit()
        dash = window.dashboard
        dash.menu.choose(2)
        page = dash.editors[0]
        QTest.qWait(30)
        value = page.content.findChildren(QSpinBox)[-1]
        check = page.content.findChildren(QCheckBox)[-1]
        group = page.draft.values["app_control"]["group_budgets"][-1]
        previous = value.value()
        for y, expected in [(8, previous+1), (value.height()-8, previous)]:
            QTest.mouseClick(value, Qt.LeftButton, pos=QPoint(value.width()-12,y))
            self.assertEqual(value.value(), expected)
        value.selectAll()
        QTest.keyClicks(value, "0")
        QTest.keyClick(value, Qt.Key_Return)
        self.assertEqual(group["daily_limit_min"], 0)
        value.setValue(37)
        check.click()
        self.assertTrue(value.isHidden())
        self.assertIsNone(group["daily_limit_min"])
        check.setDisabled(True)
        check.click()
        self.assertTrue(check.isChecked())
        check.setEnabled(True)
        dash.menu.choose(3)
        dash.menu.choose(2)
        page.content.findChildren(QCheckBox)[-1].click()
        self.assertEqual(group["daily_limit_min"], 37)

        combo = page.content.findChildren(Dropdown)[0]
        combo.open_menu()
        QTest.qWait(30)
        menu = combo.popup
        self.assertFalse(menu.mask().contains(QPoint(0,0)))
        self.assertTrue(menu.mask().contains(menu.rect().center()))
        self.assertTrue(combo.screen().availableGeometry().contains(menu.geometry()))
        QTest.keyClick(menu, Qt.Key_Down)
        QTest.keyClick(menu, Qt.Key_Return)
        self.assertEqual(dash.family.child_id, 2)
