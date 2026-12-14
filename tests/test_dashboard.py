from datetime import datetime
import unittest

from PySide6.QtCore import Qt, QTimer, SIGNAL
from PySide6.QtTest import QTest
from unittest.mock import patch

from PySide6.QtGui import QFontInfo
from PySide6.QtWidgets import QApplication, QLineEdit, QPushButton, QSystemTrayIcon

from agent.tray_ui.components.dashboard import Picture, brand_icon, load_fonts
from agent.tray_ui.dashboard_window import MainWindow
from agent.tray_ui.main import ROOT
from agent.tray_ui.mock_dashboard import DashboardSample, MockAgentClient
from agent.tray_ui.tray_icon import DashboardTray


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        load_fonts()
        cls.app.setStyleSheet((ROOT / "styles/theme.qss").read_text(encoding="utf-8"))

    def setUp(self):
        self.now = datetime(2025, 5, 12, 15, 45)
        self.window = MainWindow(DashboardSample(), now=lambda: self.now)
        self.window.show()
        self.app.processEvents()
        self.home = self.window.home

    def tearDown(self):
        if self.window.tray:
            self.window.tray.hide()
        self.window.close()
        self.window.deleteLater()

    def test_layout(self):
        self.assertEqual(self.window.size().toTuple(), (960, 680))
        self.assertEqual(self.home.clock.parent().geometry().getRect(), (32, 112, 400, 312))
        nav = self.window.findChildren(QPushButton, "nav")
        self.assertEqual([button.text() for button in nav if button.isEnabled()], ["Trang chủ", "Hoạt động của em", "Lịch sử dụng", "Ngân sách thời gian", "Thông báo", "Nhật ký thay đổi", "Cài đặt"])
        self.assertEqual(self.home.clock.value.text(), "1:15")
        self.assertEqual(self.home.left.text(), "1 giờ 15 phút")
        self.assertEqual(self.home.bar.value(), 2700)

    def test_resize_preserves_canvas(self):
        area = self.window.viewport
        for width, height in ((740, 510), (1150, 800), (960, 680)):
            self.window.resize(width, height)
            self.app.processEvents()
            self.assertEqual(area.widget().size().toTuple(), (960, 680))
            for bar, extent, available in (
                (area.horizontalScrollBar(), 960, area.viewport().width()),
                (area.verticalScrollBar(), 680, area.viewport().height()),
            ):
                self.assertEqual(bar.maximum(), max(0, extent - available))
            self.assertEqual(area.widget().x(), max(0, (area.viewport().width() - 960) // 2))

    def test_svg_bounds_and_render(self):
        pictures = [p for p in self.window.findChildren(Picture) if p.isVisible()]
        self.assertEqual(len(pictures), 12)
        for widget in pictures:
            with self.subTest(asset=widget.objectName()):
                for svg, bounds in widget.layers:
                    self.assertTrue(svg.isValid())
                    self.assertTrue(widget.rect().toRectF().contains(bounds))
                    self.assertAlmostEqual(bounds.width() / bounds.height(),
                                           svg.viewBoxF().width() / svg.viewBoxF().height(), places=2)
                image = widget.grab().toImage()
                self.assertAlmostEqual(image.width(), widget.width() * widget.devicePixelRatioF(), delta=1)
                colors = [image.pixelColor(x, y) for x in range(image.width()) for y in range(image.height())]
                self.assertTrue(any(c.alpha() and c.saturation() > 45 for c in colors))
                if widget.objectName() in ("home", "activity", "bell", "calendar", "time", "history", "settings"):
                    # A cropped SVG fills the entire icon slot at high DPI.
                    for x in (0, image.width() - 1):
                        self.assertFalse(any(image.pixelColor(x, y).saturation() > 40
                                             for y in range(image.height())))

    def test_font_and_vietnamese(self):
        font = self.home.clock.value.font()
        self.assertEqual(QFontInfo(font).family(), "Be Vietnam Pro")
        self.assertIn("Segoe UI", font.families())
        metrics = self.home.clock.value.fontMetrics()
        self.assertTrue(all(metrics.inFont(c) for c in "Đồng hồ đếm ngược"))

    def test_late_tick_and_expiry(self):
        clock = self.window.client
        for elapsed, display in ((1, "1:15"), (60, "1:14"), (3900, "0:10"), (4499, "0:01"), (4600, "0:00")):
            with patch("agent.tray_ui.mock_dashboard.monotonic", return_value=clock.started + elapsed):
                clock.tick()
            self.assertEqual(self.home.clock.value.text(), display)
            self.assertEqual(self.home.bar.value() + clock.remaining, clock.quota)
            self.assertEqual(self.home.bar.maximum(), clock.quota)
            if elapsed == 60:
                self.assertEqual(self.home.used.text(), "46 phút")
                self.assertEqual(self.home.left.text(), "1 giờ 14 phút")
        self.assertEqual(clock.remaining, 0)  # Calendar ticks continue after quota expiry.
        self.assertEqual(self.home.bar.value(), 7200)
        self.assertEqual(self.home.left.text(), "0 phút")

    def test_close_and_restore(self):
        tray = self.window.tray = DashboardTray(self.window, brand_icon())
        if QSystemTrayIcon.isSystemTrayAvailable():
            tray.show()
        with patch.object(tray, "isVisible", return_value=True):
            self.assertFalse(self.window.close())
            self.assertFalse(self.window.isVisible())
            tray.menu.actions()[2].trigger()
            self.assertTrue(self.window.isVisible())
        tray.hide()
        self.assertTrue(self.window.close())

    def test_tray_routes_and_timer_lifecycle(self):
        w = self.window
        tray = w.tray = DashboardTray(w, brand_icon())
        actions = {a.text(): a for a in tray.menu.actions()}
        receivers = w.client.receivers(SIGNAL("changed(int)"))
        with patch.object(tray, "isVisible", return_value=True):
            for title, page in (("Thông báo", "bell"), ("Cài đặt", "settings"),
                                ("Xem thời gian còn lại", "home")):
                w.show_denied()
                w.close()
                self.assertFalse(w.toast_timer.isActive())
                self.assertTrue(w.client.timer.isActive())
                actions[title].trigger()
                self.assertTrue(w.isVisible())
                self.assertIs(w.stack.currentWidget(), w.pages[page])
        self.assertTrue(w.close())
        self.assertFalse(w.client.timer.isActive())
        w.show()
        self.assertEqual([t for t in w.findChildren(QTimer) if t.isActive() and not t.isSingleShot()],
                         [w.client.timer])
        self.assertEqual(w.client.receivers(SIGNAL("changed(int)")), receivers)

    def test_sidebar_selected_icons(self):
        w = self.window
        for page in w.pages:
            w.navigate(page)
            key = "time" if page in ("quota", "budget") else page
            for asset, (idle, active) in w.sidebar.icons.items():
                self.assertEqual(active.isVisible(), key == asset)
                self.assertEqual(idle.isVisible(), key != asset)
                if active.isVisible():
                    image = active.grab().toImage()
                    self.assertTrue(any(image.pixelColor(x, y).name() == "#6366f1"
                                        for x in range(image.width()) for y in range(image.height())), asset)

    def test_small_usage_sample(self):
        client = MockAgentClient(DashboardSample(used=60, quota=8100), self.window, now=lambda: self.now)
        self.assertEqual(sum(app.seconds for app in client.applications()), client.used)
        self.assertEqual(client.changes[0].after, "2 giờ 15 phút / ngày")

    def test_notices_keep_row_identity_and_read_target(self):
        w = self.window
        w.navigate("bell")
        page = w.pages["bell"]
        original = page.rows[0][0]
        w.client.set_state("offline")
        for _ in range(2):
            w.client.add_notice(w.client.notices[-1])
        w.client.set_state("ready")
        self.assertIs(original, page.rows[2][0])
        original.click()
        self.assertEqual(w.client.unread, {0, 1, 3})

    def test_navigation_and_protection(self):
        w = self.window
        w.sidebar.buttons["calendar"].click()
        self.assertIs(w.stack.currentWidget(), w.pages["calendar"])
        QTest.mouseClick(w.pages["calendar"].grid, Qt.LeftButton)
        self.assertTrue(w.toast.isVisible())
        self.assertEqual(w.toast.text(), "Em không có quyền chỉnh sửa")
        self.assertEqual(w.toast_timer.interval(), 2500)
        sidebar = w.sidebar
        bell = sidebar.buttons["bell"]

        def top():
            return bell.mapTo(sidebar, bell.rect().topLeft()).y()

        initial = top()
        sidebar.buttons["time"].click()
        self.app.processEvents()
        self.assertTrue(sidebar.submenu.isVisible())
        self.assertEqual(top(), initial + 82)
        self.assertEqual(sidebar.width(), 224)
        sidebar.buttons["time"].click()
        self.app.processEvents()
        self.assertFalse(sidebar.submenu.isVisible())
        self.assertEqual(top(), initial)
        sidebar.buttons["time"].click()
        sidebar.children_by_page["quota"].click()
        self.assertIs(w.stack.currentWidget(), w.pages["quota"])
        sidebar.children_by_page["budget"].click()
        self.assertTrue(sidebar.submenu.isVisible())
        self.assertTrue(sidebar.children_by_page["budget"].isChecked())
        self.assertIs(w.stack.currentWidget(), w.pages["budget"])
        self.assertFalse(w.toast.isVisible())
        QTest.mouseClick(w.pages["budget"].rows[0][3], Qt.LeftButton)
        self.assertTrue(w.toast.isVisible())
        w.sidebar.buttons["home"].click()
        self.assertFalse(sidebar.submenu.isVisible())
        QTest.mouseClick(w.home.budget, Qt.LeftButton)
        self.assertTrue(sidebar.submenu.isVisible())
        self.assertTrue(sidebar.children_by_page["quota"].isChecked())
        self.assertIs(w.stack.currentWidget(), w.pages["quota"])
        QTest.mouseClick(w.pages["quota"].week, Qt.LeftButton)
        self.assertTrue(w.toast.isVisible())

    def test_shared_limits(self):
        w = self.window
        c = w.client
        quota = w.pages["quota"]
        rows = w.pages["budget"].rows
        self.assertEqual(rows[0][1].text(), "Sắp hết")
        self.assertEqual(rows[1][0].property("status"), "normal")
        with patch("agent.tray_ui.mock_dashboard.monotonic", return_value=c.started + 300):
            c.tick()
        self.assertEqual(rows[0][1].text(), "Đã hết")
        self.assertEqual(rows[0][3].value(), 1800)
        self.assertEqual(rows[1][3].value(), 900)
        self.assertEqual(quota.bar.value(), 3000)
        self.assertEqual(quota.bar.value(), self.home.bar.value())
        self.assertEqual(quota.values[2].text(), self.home.left.text())
        self.assertEqual(quota.values[2].text(), "1 giờ 10 phút")
        self.assertEqual(c.quota, 7200)

    def test_week_and_rollover(self):
        w = self.window
        page = w.pages["calendar"]
        self.assertEqual(len(page.grid.cells), 7)
        self.assertTrue(all(len(row) == 48 for row in page.grid.cells))
        self.assertFalse(page.grid.cells[0][29])
        self.assertTrue(page.grid.cells[0][30])
        self.assertFalse(page.grid.cells[0][34])
        self.assertEqual(page.following.text(), "Hôm nay, 19:00 – 20:00")
        self.now = datetime(2025, 5, 16, 20, 0)
        w.client.tick()
        self.assertEqual(page.following.text(), "Thứ Bảy 17/5, 09:00 – 11:00")
        self.now = datetime(2025, 5, 17)
        w.client.tick()
        self.assertEqual(self.home.bar.maximum(), 10800)
        self.assertEqual(self.home.bar.value(), 0)
        self.assertEqual(w.pages["quota"].values[0].text(), "3 giờ")
        self.now = datetime(2025, 5, 18, 21)
        w.client.tick()
        self.assertEqual(page.following.text(), "Thứ Hai 19/5, 15:00 – 17:00")

    def test_activity_breakdown_and_reset(self):
        w = self.window
        w.sidebar.buttons["activity"].click()
        page = w.pages["activity"]
        self.assertIs(w.stack.currentWidget(), page)
        self.assertEqual(page.chart.totals, {"Học tập": 1500, "Video": 900, "Trò chơi": 300})
        self.assertEqual(page.total.text(), "45 phút")
        with patch("agent.tray_ui.mock_dashboard.monotonic", return_value=w.client.started + 600):
            w.client.tick()
        self.assertEqual(sum(page.chart.totals.values()), w.client.used)
        self.assertEqual(page.total.text(), self.home.used.text())
        self.now = datetime(2025, 5, 13)
        w.client.tick()
        self.assertTrue(page.placeholder.isVisible())
        self.assertIn("chưa có hoạt động", page.message.text())

    def test_read_notices(self):
        w = self.window
        w.sidebar.buttons["bell"].click()
        page = w.pages["bell"]
        self.assertEqual(w.sidebar.badge.text(), "2")
        QTest.mouseClick(page.rows[0][0], Qt.LeftButton)
        self.assertEqual(w.sidebar.badge.text(), "1")
        self.assertFalse(page.rows[0][2].isVisible())
        w.navigate("home")
        w.navigate("bell")
        self.assertEqual(page.count.text(), "1 chưa đọc")
        page.all_read.click()
        self.assertTrue(w.sidebar.badge.isHidden())
        self.assertFalse(page.all_read.isEnabled())
        self.assertEqual(w.client.unread_count, 0)

    def test_history_filter_details_and_protection(self):
        w = self.window
        w.sidebar.buttons["history"].click()
        page = w.pages["history"]
        records = w.client.changes
        page.search.setText("tro choi")
        self.assertEqual([c for c, row, _ in page.rows if row.isVisible()], [records[-1]])
        page.kind.setCurrentIndex(1)
        self.assertTrue(page.no_match.isVisible())
        page.kind.setCurrentIndex(0)
        page.search.clear()
        page.day.setCurrentIndex(page.day.findData(records[-1].when.date().isoformat()))
        self.assertEqual([c for c, row, _ in page.rows if row.isVisible()], [records[-1]])
        page.rows[-1][1].click()
        self.assertTrue(page.details.isVisible())
        self.assertEqual(page.fields[0].text(), records[-1].ip)
        self.assertEqual(page.fields[2].text(), records[-1].after)
        page.details.click()
        self.assertTrue(w.toast.isVisible())
        w.toast.hide()
        page.rows[-1][1].setFocus()
        QTest.keyClick(page.rows[-1][1], Qt.Key_Delete)
        self.assertTrue(w.toast.isVisible())
        self.assertEqual(records, w.client.changes)

    def test_record_states(self):
        w = self.window
        for key in ("activity", "bell", "history"):
            w.navigate(key)
            page = w.pages[key]
            for state in ("loading", "empty", "offline", "error"):
                w.client.set_state(state)
                self.assertTrue(page.placeholder.isVisible())
                self.assertFalse(page.content.isVisible())
                self.assertEqual(page.retry.isVisible(), state in ("offline", "error"))
            page.retry.click()
            self.assertTrue(page.content.isVisible())

    def test_request_cancel_offline_retry_and_reject(self):
        w = self.window
        c, alert = w.client, w.alert
        w.home.extra.click()
        self.assertEqual(alert.mode, "form")
        alert.reason.setText("Bài tập")
        alert.secondary.click()
        self.assertFalse(alert.isVisible())
        self.assertEqual(c.request_state, "idle")
        c.set_state("offline")
        w.home.extra.click()
        alert.reason.setText("Làm bài tập")
        alert.primary.click()
        self.assertEqual(alert.mode, "error")
        c.set_state("ready")
        alert.primary.click()
        self.assertEqual(alert.reason.text(), "Làm bài tập")
        alert.primary.click()
        self.assertEqual(alert.mode, "pending")
        self.assertFalse(w.home.extra.isEnabled())
        c.request_extra("Gửi trùng")
        self.assertEqual(c.reason, "Làm bài tập")
        c.resolve_request("rejected")
        self.assertEqual(c.quota, 7200)
        self.assertEqual(alert.mode, "rejected")
        self.assertTrue(w.home.extra.isEnabled())
        self.assertIn("từ chối", c.notices[0].title)

    def test_approval_updates_all_views_once(self):
        w = self.window
        c = w.client
        c.demo_result = "approved"
        with patch("agent.tray_ui.mock_dashboard.monotonic", return_value=c.started):
            w.home.extra.click()
            w.alert.reason.setText("Con cần nộp bài")
            w.alert.primary.click()
        w.alert.primary.click()
        self.assertFalse(w.home.extra.isEnabled())
        with patch("agent.tray_ui.mock_dashboard.monotonic", return_value=c.started + 3):
            c.tick()
        self.assertEqual(w.alert.mode, "approved")
        self.assertEqual(c.quota, 8100)
        self.assertEqual(c.remaining, 5397)
        self.assertEqual(w.home.clock.value.text(), "1:30")
        self.assertEqual(w.home.total.text(), "2 giờ 15 phút")
        for bar in (w.home.bar, w.pages["quota"].bar):
            self.assertEqual(bar.maximum(), 8100)
            self.assertEqual(bar.value(), 2703)
        self.assertEqual(w.sidebar.badge.text(), "3")
        notices = w.pages["bell"]
        self.assertEqual(len(notices.rows), len(c.notices))
        self.assertEqual(notices.rows[0][0].accessibleName(), c.notices[0].title)
        c.resolve_request("approved")
        self.assertEqual(c.quota, 8100)
        self.assertEqual(c.unread_count, 3)
        self.now = datetime(2025, 5, 13)
        c.tick()
        self.assertEqual(c.quota, 7200)
        self.assertEqual(c.request_state, "idle")

    def test_warning_crossings_while_hidden(self):
        w = self.window
        w.hide()
        c = w.client
        events = []
        c.warning.connect(events.append)
        for elapsed, threshold in ((3900, 600), (4201, 300), (4440, 60), (4510, 0)):
            with patch("agent.tray_ui.mock_dashboard.monotonic", return_value=c.started + elapsed):
                c.tick()
                self.assertFalse(w.isVisible())
                popup = w.warning_popup
                self.assertTrue(popup.isVisible())
                self.assertEqual(popup.threshold, threshold)
                self.assertFalse(w.alert.isVisible())
                popup.ack.click()
                c.tick()
                self.assertFalse(popup.isVisible())
        self.assertEqual(events, [600, 300, 60, 0])
        w.alert.open_form()
        w.alert.primary.click()
        c.resolve_request("approved")
        self.assertEqual(c.remaining, 900)
        with patch("agent.tray_ui.mock_dashboard.monotonic", return_value=c.started + 300):
            c.tick()
        self.assertEqual(events, [600, 300, 60, 0, 600])

    def test_restrictions_and_pending_warning(self):
        w = self.window
        c = w.client
        for state in ("outside", "emergency", "break"):
            c.simulate_restriction(state)
            self.assertEqual(w.alert.mode, state)
            w.alert.reject()
            c.tick()
            self.assertFalse(w.alert.isVisible())
        c.simulate_restriction(None)
        c.simulate_remaining(600)
        w.warning_popup.extra.click()
        self.assertEqual(w.alert.mode, "form")
        w.alert.primary.click()
        c.simulate_remaining(300)
        self.assertFalse(w.warning_popup.extra.isEnabled())
        self.assertEqual(c.request_state, "pending")
        self.assertEqual(c.quota, 7200)

    def test_delayed_warning_and_schedule_transition(self):
        w = self.window
        c = w.client
        events = []
        c.warning.connect(events.append)
        with patch("agent.tray_ui.mock_dashboard.monotonic", return_value=c.started + 4460):
            c.tick()
            self.assertEqual(events, [60])
            self.now = datetime(2025, 5, 12, 17)
            c.tick()
            self.assertEqual(w.alert.mode, "outside")
            self.now = datetime(2025, 5, 12, 19)
            c.tick()
            self.assertFalse(w.alert.isVisible())
            self.assertEqual(events, [60])

    def test_warning_desktop_geometry_timeout_and_notifications(self):
        w = self.window
        w.hide()
        popup = w.warning_popup
        self.assertTrue(popup.isWindow())
        self.assertIsNone(popup.parent())
        for flag in (Qt.FramelessWindowHint, Qt.WindowStaysOnTopHint, Qt.WindowDoesNotAcceptFocus):
            self.assertTrue(popup.windowFlags() & flag)
        self.assertTrue(popup.testAttribute(Qt.WA_ShowWithoutActivating))
        self.assertEqual(popup.size().toTuple(), (360, 180))
        count = w.client.unread_count
        for seconds, timeout in ((600, 8000), (300, 12000), (60, 0), (0, 0)):
            w.client.simulate_remaining(seconds)
            self.app.processEvents()
            area = popup.screen().availableGeometry()
            # Qt's default 800 px offscreen display can be narrower than the
            # fixed popup at 300%. In that case it anchors at the left edge.
            if area.width() >= popup.width() + 16:
                self.assertEqual(popup.geometry().right(), area.right() - 16)
            else:
                self.assertEqual(popup.geometry().left(), area.left())
            self.assertEqual(popup.geometry().bottom(), area.bottom() - 16)
            self.assertTrue(popup.isVisible())
            self.assertTrue(w.isHidden())
            self.assertEqual(popup.dismiss.isActive(), bool(timeout))
            if timeout:
                self.assertEqual(popup.dismiss.interval(), timeout)
            count += 1
            w.client.warning.emit(seconds)
            self.assertEqual(w.client.unread_count, count)
            self.assertEqual(w.pages["bell"].rows[0][0].accessibleName(), popup.title.text())
        popup.close_button.click()
        self.assertFalse(popup.isVisible())
        w.client.warning.emit(0)
        self.assertFalse(popup.isVisible())

    def test_popup_does_not_replace_draft(self):
        w = self.window
        w.home.extra.click()
        w.alert.reason.setText("Đang soạn")
        w.client.simulate_remaining(60)
        self.assertTrue(w.warning_popup.isVisible())
        self.assertEqual(w.alert.mode, "form")
        self.assertEqual(w.alert.reason.text(), "Đang soạn")
        w.client.request_extra("Đang soạn")
        w.client.resolve_request("approved")
        self.assertFalse(w.warning_popup.isVisible())

    def test_settings_and_offline(self):
        w = self.window
        w.sidebar.buttons["settings"].click()
        page = w.pages["settings"]
        self.assertIs(w.stack.currentWidget(), page)
        self.assertIn("Đã kết nối", page.connection.text())
        last = page.last_sync.text()
        page.authenticate.click()
        dialog = page.dialog
        dialog.password.setText("x" * 11)
        w.client.set_state("offline")
        self.assertIn("Mất kết nối", page.connection.text())
        self.assertEqual(dialog.password.text(), "")
        self.assertEqual(w.client.parent_access.state, "offline")
        dialog.primary.click()
        self.assertEqual(w.client.parent_access.attempts_left, 5)
        w.client.set_state("ready")
        self.assertNotEqual(last, page.last_sync.text())
        dialog.primary.click()
        self.assertEqual(w.client.parent_access.state, "prompt")
        dialog.toggle.click()
        self.assertEqual(dialog.password.echoMode(), QLineEdit.EchoMode.Normal)
        dialog.toggle.click()
        self.assertEqual(dialog.password.echoMode(), QLineEdit.EchoMode.Password)
        dialog.password.setText("x" * 11)
        dialog.secondary.click()
        self.assertEqual(dialog.password.text(), "")
        self.assertFalse(dialog.isVisible())

    def test_parent_lockout_shared_between_dialogs(self):
        w = self.window
        w.navigate("settings")
        page = w.pages["settings"]
        access = w.client.parent_access
        dialog = page.dialog
        with patch("agent.tray_ui.mock_parent_access.monotonic", return_value=100):
            page.authenticate.click()
            for left in range(4, -1, -1):
                if left == 2:
                    dialog.reject()
                    page.uninstall.click()
                dialog.password.setText("z" * 13)
                dialog.primary.click()
                self.assertFalse(dialog.password.text())
                self.assertFalse(dialog.password.isUndoAvailable())
                self.assertEqual(access.attempts_left, left)
                if left:
                    self.assertEqual(access.state, "wrong")
                    self.assertIn(f"{left} lần", dialog.hint.text())
            self.assertEqual(access.state, "locked")
            self.assertEqual(dialog.countdown.text(), "15:00")
            dialog.reject()
            page.authenticate.click()
            self.assertEqual(access.state, "locked")
            self.assertFalse(dialog.password.isVisible())
            access.submit("z" * 13)
            self.assertEqual(access.deadline, 1000)
        for t, text in ((101, "14:59"), (999.8, "00:01")):
            with patch("agent.tray_ui.mock_parent_access.monotonic", return_value=t):
                w.client.timer.timeout.emit()
                self.assertEqual(dialog.countdown.text(), text)
        with patch("agent.tray_ui.mock_parent_access.monotonic", return_value=1000):
            w.client.timer.timeout.emit()
        self.assertEqual(access.attempts_left, 5)
        self.assertEqual(access.state, "prompt")
        self.assertTrue(dialog.password.isVisible())
        dialog.reject()

    def test_uninstall_requires_fresh_authentication(self):
        from hashlib import sha256
        from secrets import token_hex

        w = self.window
        w.navigate("settings")
        page = w.pages["settings"]
        dialog = page.dialog
        access = w.client.parent_access
        events = []
        access.uninstall_event.connect(events.append)
        key = token_hex(10)
        with patch("agent.tray_ui.mock_parent_access._TEST_VECTOR", sha256(key.encode()).hexdigest()):
            page.authenticate.click()
            dialog.password.setText(key)
            dialog.primary.click()
            self.assertEqual(access.state, "authenticated")
            self.assertFalse(dialog.password.text())
            access.confirm_uninstall()
            self.assertEqual(events, [])
            dialog.primary.click()
            page.uninstall.click()
            self.assertEqual(access.state, "prompt")
            access.confirm_uninstall()
            self.assertEqual(events, [])
            dialog.password.setText(key)
            dialog.primary.click()
            self.assertEqual(access.state, "confirm")
            dialog.secondary.click()
            self.assertEqual(events, ["cancelled"])
            dialog.primary.click()
            page.uninstall.click()
            dialog.password.setText(key)
            dialog.primary.click()
            access.fail_uninstall = True
            dialog.primary.click()
            self.assertEqual(access.state, "failure")
            dialog.primary.click()
            self.assertEqual(access.state, "prompt")
            access.fail_uninstall = False
            dialog.password.setText(key)
            dialog.primary.click()
            dialog.primary.click()
            self.assertEqual(access.state, "success")
            access.confirm_uninstall()
            self.assertEqual(events, ["cancelled", "failure", "success"])
            self.assertTrue(w.isVisible())
            self.assertNotIn(key, vars(access).values())
            dialog.reject()

    def test_mock_parent_access_blocked_in_frozen_build(self):
        access = self.window.client.parent_access
        with patch("sys.frozen", True, create=True):
            access.begin("uninstall")
            self.assertNotEqual(access.state, "prompt")
            access.submit("x" * 10)
            self.assertNotEqual(access.state, "confirm")

    def test_disconnect_invalidates_confirmation_and_hiding_clears_input(self):
        from hashlib import sha256
        from secrets import token_hex

        w = self.window
        w.navigate("settings")
        page = w.pages["settings"]
        dialog = page.dialog
        access = w.client.parent_access
        events = []
        access.uninstall_event.connect(events.append)
        key = token_hex(10)
        with patch("agent.tray_ui.mock_parent_access._TEST_VECTOR", sha256(key.encode()).hexdigest()):
            page.uninstall.click()
            dialog.password.setText(key)
            QTest.keyClick(dialog.password, Qt.Key_Return)
            self.assertEqual(access.state, "confirm")
            w.client.set_state("offline")
            w.client.set_state("ready")
            access.confirm_uninstall()
            self.assertEqual(events, [])
            dialog.primary.click()
            self.assertEqual(access.state, "prompt")
            dialog.password.setText(key)
            dialog.toggle.click()
            w.hide()
            self.assertFalse(dialog.isVisible())
            self.assertFalse(dialog.password.text())
            self.assertEqual(dialog.password.echoMode(), QLineEdit.EchoMode.Password)
            self.assertEqual(access.state, "idle")

    def test_enrollment_dialog_validation_and_submit(self):
        from agent.tray_ui.dialogs.enrollment import EnrollmentDialog, normalize_enroll_code

        self.assertEqual(normalize_enroll_code("a7k9m2p4"), "A7K9-M2P4")
        called = []
        dlg = EnrollmentDialog(
            self.window,
            is_demo=False,
            enroll_handler=lambda url, code: (called.append((url, code)) or {"device_id": "12-uuid", "child_id": 3}),
            default_server="https://192.168.1.10:8443",
        )
        dlg.show()
        # Short code -> rejected with inline message
        dlg.code_input.setText("AB12")
        dlg.primary.click()
        self.assertEqual(called, [])
        self.assertIn("8 ký tự", dlg.status_label.text())

        # Valid code -> auto-formatted and submitted
        dlg.code_input.setText("a7k9m2p4")
        self.assertEqual(dlg.code_input.text(), "A7K9-M2P4")
        enrolled_results = []
        dlg.enrolled.connect(enrolled_results.append)
        dlg.primary.click()
        self.assertEqual(called, [("https://192.168.1.10:8443", "A7K9-M2P4")])
        self.assertEqual(len(enrolled_results), 1)
        self.assertEqual(enrolled_results[0]["device_id"], "12-uuid")

    def test_web_block_app_block_lock_countdown_and_unlimited_budget(self):
        from agent.tray_ui.mock_dashboard import Budget

        w = self.window
        c = w.client
        c.simulate_blocked_domain("tiktok.com", "social_media")
        self.assertEqual(w.alert.mode, "blocked_domain")
        self.assertIn("tiktok.com", w.alert.highlight.text())
        self.assertIn("tiktok.com", c.notices[0].title)
        w.alert.reject()

        c.simulate_app_blocked("game_x.exe", "blacklist")
        self.assertEqual(w.alert.mode, "app_blocked")
        self.assertIn("game_x.exe", w.alert.highlight.text())
        w.alert.reject()

        c.simulate_lock_countdown(grace_sec=60, reason="quota_exceeded")
        self.assertEqual(w.alert.mode, "lock_countdown")
        self.assertIn("Khóa sau", w.alert.highlight.text())
        w.alert.reject()

        # Verify BudgetPage renders unlimited (total=None) groups cleanly
        c.budgets = (Budget("Học tập", "study", None, 600), Budget("Trò chơi", "game", 1800, 300))
        w.pages["budget"].refresh()
        self.assertEqual(w.pages["budget"].rows[0][1].text(), "Không giới hạn")
        self.assertEqual(w.pages["budget"].rows[0][2][0].text(), "Không giới hạn")
