from copy import deepcopy
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication, QLineEdit, QPushButton
from PySide6.QtTest import QTest

from parent_ui.models import ApiError
from parent_ui.resources import configure
from parent_ui.services.categories import add_group, category_diff, conflicts, make_rule, put_rule
from parent_ui.windows.main import DemoWindow


class RulesTests(unittest.TestCase):
    def test_group_identity_and_deletion(self):
        groups = []
        for key in ("a","b","c"):
            group = add_group(groups,key,0)
            self.assertEqual(group, {"group_id":key,"daily_limit_min":0,"apps":[]})
        for key in (" ", " b "):
            with self.assertRaises(ValueError):
                add_group(groups,key,None)
        for i in range(3):
            after = deepcopy(groups)
            after.pop(i)
            self.assertEqual(category_diff(groups, after), ["Xóa danh mục "+groups[i]["group_id"]])
        self.assertIn("Thêm danh mục c", category_diff(groups[:2],groups)[0])

    def test_membership(self):
        groups = []
        src, dst = [add_group(groups,k,None) for k in ("first","last")]
        digest = "b"*64
        rule = make_rule("Paint.EXE",digest)
        rule.update(extra={"keep":True},aliases=["draw.exe"])
        put_rule(groups,src,rule)
        for candidate in (make_rule("","B"*64), make_rule("draw.exe",""), make_rule("paint.exe",""),
                          {**make_rule("paint.exe","a"*64),"sha256_only":True}):
            with self.assertRaisesRegex(ValueError, "first"):
                put_rule(groups,dst,candidate)
            self.assertEqual(dst["apps"],[])
        for name,h in (("paint.exe","invalid"),("/Applications/App.exe",""),("note","")):
            with self.assertRaises(ValueError):
                make_rule(name,h)
        edit = make_rule("draw.exe",digest,rule)
        put_rule(groups,src,edit,src,0)
        self.assertEqual(edit["extra"],{"keep":True})
        before = deepcopy(groups)
        put_rule(groups,dst,edit,src,0)
        self.assertEqual([g["group_id"] for g in groups],["first","last"])
        self.assertEqual(src["apps"],[])
        self.assertEqual(dst["apps"],[edit])
        self.assertIn("Chuyển draw.exe", category_diff(before,groups)[0])
        before = deepcopy(groups)
        dst["apps"].pop()
        self.assertIn("Bỏ draw.exe", category_diff(before,groups)[0])
        # An existing legacy overlap is reported without rewriting the input.
        for g in groups:
            g["apps"].append(rule.copy())
        before = deepcopy(groups)
        self.assertEqual(conflicts(groups,rule,src,0),["last"])
        self.assertEqual(before,groups)


class CategoryWindowTests(unittest.TestCase):
    def test_shared_draft(self):
        app = QApplication.instance() or QApplication([])
        configure(app)
        w = DemoWindow()
        self.addCleanup(w.deleteLater)
        self.addCleanup(w.close)
        w.show()
        w.login.fields["email"][1].edit.setText("demo@example.org")
        w.login.fields["password"][1].edit.setText("x")
        w.submit()
        dash = w.dashboard
        dash.menu.choose(4)
        page = dash.categories
        original = w.client.policies[w.client.active_email,1]
        original["app_control"].update(blocked_apps=[{"name":"blocked.exe"}],allowed_apps=[{"name":"allowed.exe"}],future=42)
        original["app_control"]["group_budgets"][0]["keep"] = "metadata"
        dash.policies.reload(1)
        page.render()
        page.group_form()
        page.dialog.findChild(QLineEdit).setText("creative")
        next(b for b in page.dialog.findChildren(QPushButton) if "Ghi vào" in b.text()).click()
        new = page.groups[-1]
        self.assertEqual(new,{"group_id":"creative","daily_limit_min":None,"apps":[]})
        page.app_form(new)
        page.dialog.findChildren(QLineEdit)[0].setText("paint.exe")
        next(b for b in page.dialog.findChildren(QPushButton) if "Ghi vào" in b.text()).click()
        dash.menu.choose(2)
        self.assertIs(dash.editors[0].draft,page.draft)
        self.assertIn("creative",dash.editors[0].diff())
        dash.family.choose(1)
        dash.menu.choose(4)
        self.assertEqual(page.groups,[])
        dash.family.choose(0)
        self.assertEqual(page.groups[-1]["apps"],[{"name":"paint.exe"}])
        page.group_form(new)
        from PySide6.QtWidgets import QCheckBox
        page.dialog.findChild(QCheckBox).click()
        next(b for b in page.dialog.findChildren(QPushButton) if "Ghi vào" in b.text()).click()
        self.assertEqual(new["daily_limit_min"],0)
        with patch.object(page,"ask",return_value=True):
            w.client.policy_error="NETWORK"
            page.confirm_save()
            QTest.qWait(150)
            self.assertFalse(w.client.policy_audit)
            self.assertEqual(page.groups[-1],new)
            w.client.policy_error=None
            page.confirm_save()
            QTest.qWait(150)
        self.assertEqual(len(w.client.policy_audit),1)
        saved = w.client.get_policy(1).data
        self.assertEqual(saved["policy_version"],2)
        self.assertEqual(saved["dns_control"],original["dns_control"])
        self.assertEqual(saved["app_control"],{**original["app_control"],"group_budgets":[*original["app_control"]["group_budgets"],new]})
        self.assertEqual(w.client.get_policy(2).version,1)
        w.resize(390,800)
        QTest.qWait(40)
        self.assertEqual(w.pages.currentWidget().horizontalScrollBar().maximum(),0)
