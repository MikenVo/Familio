import os
import unittest
from datetime import timedelta

os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from PySide6.QtWidgets import QApplication, QPlainTextEdit, QLineEdit, QPushButton
from PySide6.QtTest import QTest
from parent_ui.components.usage_chart import UsageChart
from parent_ui.models import ApiError
from parent_ui.resources import configure
from parent_ui.services.reports import UsageSample, changes, filtered, sanitized, today, weekly
from parent_ui.windows.main import DemoWindow


class InsightsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        configure(cls.app)

    def setUp(self):
        self.w = DemoWindow()
        self.addCleanup(self.w.deleteLater)
        self.addCleanup(self.w.close)
        self.w.show()
        self.w.client.setup("Lan","demo@example.org","original-demo")
        self.login("demo@example.org","original-demo")
        self.client = self.w.client

    def login(self,email,password):
        self.w.login.fields["email"][1].edit.setText(email)
        self.w.login.fields["password"][1].edit.setText(password)
        self.w.submit()
        self.d = self.w.dashboard

    def test_reports(self):
        full = self.client.usage(1,True)
        self.assertEqual(len(full.measured),7)
        self.assertIn(0,full.measured)
        self.assertFalse(self.client.usage(2,True).measured)
        weekday = today().weekday()
        current = self.client.usage(1)
        self.assertEqual(current.days[weekday],45)
        self.assertEqual(self.client.usage(1,device_id="b").days[weekday],15)
        self.assertEqual(self.d.overview.rows[0].report,current)
        self.assertIn("creative-lab",full.groups)
        policy = self.client.get_policy(1)
        self.client.update_policy(1,{"app_control":{"group_budgets":[]}},policy.version)
        self.assertEqual(self.client.usage(1,True).groups,full.groups)
        monday = today()-timedelta(days=weekday)
        samples = [UsageSample(monday+timedelta(days=i),"a",1,0,(),()) for i in range(7)]
        self.assertEqual(weekly(samples,1).measured,[0]*7)
        self.d.menu.choose(6)
        page = self.d.insights[6]
        page.set_filter("previous",True)
        self.w.resize(430,750)
        QTest.qWait(40)
        chart = page.content.findChild(UsageChart)
        self.assertEqual(len(chart.bars),7)
        self.assertIn("0 giờ 0 phút",chart.bars[0].toolTip())
        self.assertEqual(self.w.pages.currentWidget().horizontalScrollBar().maximum(),0)
        self.d.family.choose(1)
        self.assertIn("Chưa có dữ liệu",page.content.findChild(UsageChart).bars[0].toolTip())

    def test_audit(self):
        p = self.client.get_policy(1)
        config = p.data["app_control"]
        config["group_budgets"].append({"group_id":"creative","daily_limit_min":5,"apps":[]})
        self.client.update_policy(1,{"app_control":config},p.version)
        self.client.revoke("a")
        events = self.client.audit_events(1)
        self.assertEqual(events[0].action,"REVOKE_DEVICE")
        event = filtered(events,"chính sách",action="UPDATE_POLICY")[0]
        self.assertTrue(any("creative" in line for line in changes(event.old_value,event.new_value)))
        self.assertFalse(self.client.audit_events(2))
        self.assertFalse(filtered(events,actor="unknown"))
        redacted = sanitized({"nested":[{"access_token":"DO_NOT_SHOW","sessionId":"DO_NOT_SHOW"}],
                              "value":'{"password":"DO_NOT_SHOW"}'})
        self.assertNotIn("DO_NOT_SHOW",str(redacted))
        self.assertIn("Thêm key",changes({},{"key":None}))
        self.d.menu.choose(7)
        page = self.d.insights[7]
        page.detail(event)
        self.assertTrue(page.dialog.findChild(QPlainTextEdit).isReadOnly())
        page.dialog.reject()
        self.w.logout()
        self.login("other@example.org","x")
        self.assertFalse(self.client.audit_events(1))

    def test_account_notifications_and_cleanup(self):
        badge = self.d.request_badge.text()
        self.client.simulate_connection(1,"a",False)
        self.client.simulate_connection(1,"a",False)
        self.assertEqual(sum(n.category=="device" for n in self.d.remote.notifications),1)
        self.d.menu.choose(9)
        page = self.d.insights[9]
        page.password()
        form = page.dialog
        fields = form.findChildren(QLineEdit)
        def enter(current,new,confirm):
            for f,value in zip(fields,(current,new,confirm)):
                f.setText(value)
            next(b for b in form.findChildren(QPushButton) if b.text()=="Lưu mật khẩu").click()
            QTest.qWait(150)
        enter("original-demo","short","short")
        self.assertTrue(form.isVisible())
        enter("original-demo","new-password","mismatch")
        self.assertTrue(form.isVisible())
        enter("original-demo","new-password","new-password")
        self.assertIsNone(page.dialog)
        self.assertEqual(self.d.request_badge.text(),badge)
        self.assertEqual(self.d.remote.notifications[0].category,"security")
        self.w.logout()
        self.login("demo@example.org","new-password")
        self.assertIsNotNone(self.d)
        self.d.menu.choose(9)
        self.d.insights[9].password()
        self.w.expire()
        self.assertIsNone(self.w.auth.state.current)
        self.assertIsNone(self.d.insights[9].dialog)
        self.assertFalse(self.w.clock.isActive())

    def test_audit_pagination_and_security_badge(self):
        for i in range(12):
            self.client.record_activity(1,"DEMO_EVENT",f"device-{i}",None,i)
        self.d.menu.choose(7)
        page = self.d.insights[7]
        page.turn(1)
        rows = [b for b in page.content.findChildren(QPushButton) if b.text()=="Chi tiết"]
        self.assertEqual(len(rows),2)
        page.set_filter("query","device-11")
        rows = [b for b in page.content.findChildren(QPushButton) if b.text()=="Chi tiết"]
        self.assertEqual(len(rows),1)
        self.d.remote.decide(1, False)
        self.client.security_event(self.client.active_email,"Thiết bị mới · Demo")
        self.d.update_remote()
        self.assertTrue(self.d.request_badge.isHidden())
        self.assertEqual(self.d.overview.alert.text(),"Thiết bị mới · Demo")
        self.d.family.choose(1)
        self.assertEqual(self.d.overview.recent.text(),"Chưa có hoạt động")

    def test_error_and_lock(self):
        self.d.menu.choose(6)
        page = self.d.insights[6]
        page.set_filter("error_mode","ACCESS_DENIED")
        self.assertIsNone(page.content.findChild(UsageChart))
        page.set_filter("error_mode","NETWORK")
        page.set_filter("error_mode","SESSION_EXPIRED")
        self.assertIsNone(self.w.auth.state.current)
        for _ in range(5):
            with self.assertRaises(ApiError):
                self.client.login("demo@example.org","wrong")
        with self.assertRaisesRegex(ApiError,"ACCOUNT_LOCKED"):
            self.client.login("demo@example.org","new")
        self.assertTrue(any("Tạm khóa" in n.text for n in self.client.messages["demo@example.org"]))
