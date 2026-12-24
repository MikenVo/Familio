from PySide6.QtCore import QTimer, Signal, Qt
from PySide6.QtWidgets import QApplication, QHBoxLayout, QStackedWidget, QVBoxLayout, QWidget

from parent_ui.api.remote_demo import Notification, RequestStatus
from parent_ui.api.ws_client import ParentWsClient
from parent_ui.components.toast import ParentToast
from parent_ui.components.widgets import Card, Dropdown, PendingBadge, Sidebar, button, label

from parent_ui.pages.overview import Overview
from parent_ui.pages.insights import Insights
from parent_ui.pages.categories import CategoryPage
from parent_ui.pages.devices import Devices
from parent_ui.pages.remote import RemotePage
from parent_ui.pages.policy import PolicyPage
from parent_ui.state.policy import PolicyState
from parent_ui.services.overview import summary
from parent_ui.models import ApiError, DeviceStatus

ENTRIES = [
    ("Tổng quan", "home_idle"), ("Quản lý thiết bị", "activity"),
    ("Thời gian sử dụng", "time"), ("Lịch sử dụng", "calendar"),
    ("Ứng dụng và website", "game"), ("Yêu cầu thêm giờ", "bell"),
    ("Báo cáo thống kê", "study"), ("Nhật ký kiểm toán", "history"),
    ("Sự kiện bảo mật", "lock"), ("Cài đặt", "settings"),
    ("Điều khiển thiết bị", "lock"), ("Thông báo", "bell"),
]


class Dashboard(QWidget):
    logout = Signal()
    tray_notify = Signal(str, str)

    def __init__(self, session, family):
        super().__init__(objectName="workspace")
        self.setAttribute(Qt.WA_StyledBackground)
        self.setMinimumWidth(1)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.sidebar = Sidebar(ENTRIES, session)
        self.request_badge = PendingBadge(self.sidebar.buttons[5])
        self.security_badge = PendingBadge(self.sidebar.buttons[8])
        self.notice_badge = PendingBadge(self.sidebar.buttons[11])
        layout.addWidget(self.sidebar)
        content = self.content = QVBoxLayout()
        content.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(content, 1)
        top = QHBoxLayout()
        self._is_live = bool(getattr(family.client, "is_live", False))
        self.heading = label("KHÔNG GIAN PHỤ HUYNH" if self._is_live else "KHÔNG GIAN PHỤ HUYNH   ·   DEMO")
        self.heading.setWordWrap(False)
        top.addWidget(self.heading)
        top.addStretch()
        self.role = label("Phụ huynh", "role")
        top.addWidget(self.role)
        self.exit_button = button("Đăng xuất")
        self.exit_button.clicked.connect(self.logout.emit)
        top.addWidget(self.exit_button)
        content.addLayout(top)
        self.menu = Dropdown([name for name, _ in ENTRIES])
        content.addWidget(self.menu)
        self.draft_notice = label("", "caption")
        self.draft_notice.hide()
        content.addWidget(self.draft_notice)
        self.stack = QStackedWidget(objectName="workspace")
        content.addWidget(self.stack, 1)
        self.family = family
        self.session = session
        self.policies = PolicyState(family.client)
        self.last_child = family.child_id
        self.remote = family.client.remote_demo()
        self.devices = Devices(family, self.remote)
        self.remote_pages = {i: RemotePage(family,self.remote,ENTRIES[i][0]) for i in (5,10,11)}
        for page in self.remote_pages.values():
            page.changed.connect(self.update_remote)
            page.expired.connect(self.devices.expired.emit)
            family.selected.connect(page.render)
            family.changed.connect(page.render)
        self.devices.control.connect(self.open_device)
        self.overview = None
        self.build_overview()
        self.stack.addWidget(self.devices)
        family.changed.connect(self.build_overview)
        family.changed.connect(self.refresh_badges)
        family.selected.connect(self.sync_selection)
        self.editors = [PolicyPage(family, self.policies, schedule, self.devices.expired.emit, self.policy_saved)
                        for schedule in (False, True)]
        for editor in self.editors:
            self.stack.addWidget(editor)
        family.changed.connect(self.warn_switch)
        family.selected.connect(self.warn_switch)
        self.categories = CategoryPage(family, self.policies, self.devices.expired.emit, self.policy_saved)
        self.stack.addWidget(self.categories)
        self.insights = {i:Insights(self,i) for i in (6,7,8,9)}
        family.selected.connect(self.refresh_insights)
        family.changed.connect(self.refresh_insights)
        for i,(title, _) in enumerate(ENTRIES[5:],start=5):
            if i in self.insights:
                self.stack.addWidget(self.insights[i])
                continue
            if i in self.remote_pages:
                self.stack.addWidget(self.remote_pages[i])
                continue
            page = QWidget(objectName="page")
            body = QVBoxLayout(page)
            body.addWidget(label(title, "title"))
            body.addWidget(Card("Chưa triển khai", "Trang này sẽ được bổ sung sau P1."))
            body.addStretch()
            self.stack.addWidget(page)
        self.sidebar.selected.connect(self.menu.choose)
        self.menu.selected.connect(self.navigate)
        self.refresh_badges()
        self.clock = QTimer(self,interval=500)
        self.clock.timeout.connect(self.tick)
        self.clock.start()
        self.toast = ParentToast(self)
        self.toast.activated.connect(self._open_from_toast)
        self._ws_connected = False
        self.ws_client = None
        self.fallback_poll = QTimer(self, interval=7000)
        self.fallback_poll.timeout.connect(self._poll_fallback)
        if self._is_live and hasattr(family.client, "session_cookie"):
            self.ws_client = ParentWsClient(
                family.client.base_url,
                family.client.session_cookie,
                ca_cert=getattr(family.client, "ca_cert", None),
                parent=self,
            )
            self.ws_client.connected_changed.connect(self._on_ws_connection)
            self.ws_client.event_received.connect(self._on_ws_event)
            self.ws_client.session_expired.connect(self.devices.expired.emit)
            self.ws_client.start()
            self.fallback_poll.start()
        self.navigate(0)

    def build_overview(self):
        index = self.stack.currentIndex()
        if self.overview:
            self.stack.removeWidget(self.overview)
            self.overview.deleteLater()
        rows = list(summary(self.family, self.policies, self.remote))
        if rows:
            page = Overview(self.session, rows)
            page.control.connect(self.quick_control)
            page.decision.connect(self.remote_pages[5].decide)
            page.navigate.connect(self.menu.choose)
            page.selector.selected.connect(self.family.choose)
            page.selector.choose(next((i for i, p in enumerate(self.family.profiles) if p.child_id == self.family.child_id), 0))
        else:
            page = QWidget(objectName="page")
            empty_layout = QVBoxLayout(page)
            empty_layout.setContentsMargins(0, 12, 0, 0)
            empty_layout.setSpacing(14)
            empty_layout.addWidget(label("Chào mừng bạn đến với Familio!", "title"))
            empty_layout.addWidget(
                Card(
                    "Chưa có hồ sơ trẻ nào",
                    "Bấm \"Thêm thiết bị\" bên dưới để đặt tên bé và sinh ngay mã ghép đôi 8 ký tự cho máy tính của con.",
                )
            )
            empty_layout.addStretch()
        self.overview = page
        devices = [d for group in self.family.by_child.values() for d in group]
        if hasattr(self.remote, "sync_devices_pause"):
            self.remote.sync_devices_pause(devices)
        online = sum(d.connection == DeviceStatus.ONLINE for d in devices)
        offline = sum(d.connection == DeviceStatus.OFFLINE for d in devices)
        stats = label(f"{len(rows)} hồ sơ trẻ   ·   {len(devices)} thiết bị   ·   {online} trực tuyến   ·   {offline} ngoại tuyến")
        page.layout().insertWidget(2 if rows else 2, stats)
        if rows:
            recent = sorted(devices, key=lambda d: d.last_heartbeat_at or 0, reverse=True)[:3]
            names = {p.child_id: p.name for p in self.family.profiles}
            items = [f"{d.device_name} · {names.get(d.child_id, '')} · {d.heartbeat} · {self.remote.description(d.device_id)}" for d in recent]
            page.layout().insertWidget(page.layout().count()-1, Card("Thiết bị gần đây", "\n".join(items) or "Chưa có thiết bị"))
            history = sorted(self.remote.requests.values(), key=lambda r: r.created_at, reverse=True)[:3]
            def _req_line(r):
                reason_part = f" · {r.reason}" if (r.reason or "").strip() else ""
                return f"{names.get(r.child_id, r.child_id)} · +{r.minutes} phút · {r.status.value}{reason_part}"
            page.layout().insertWidget(page.layout().count()-1, Card("Yêu cầu gần đây", "\n".join(
                _req_line(r) for r in history) or "Chưa có yêu cầu"))
            active = [f"{d.device_name} · {names.get(d.child_id, '')} · {self.remote.description(d.device_id)}" for d in devices
                      if self.remote.locked.get(d.device_id) or d.device_id in self.remote.pauses]
            if active:
                page.layout().insertWidget(page.layout().count()-1, Card("Thiết bị đang khóa hoặc tạm nghỉ", "\n".join(active)))
        quick = button("Thêm thiết bị", "outline" if rows else "primary")
        quick.clicked.connect(self.devices.enroll)
        page.layout().insertWidget(3 if rows else 3, quick)
        self.stack.insertWidget(0, page)
        self.stack.setCurrentIndex(max(0,index))
        if rows:
            page.reflow(self.width() < 1040)

    def sync_selection(self, index):
        if isinstance(self.overview, Overview):
            self.overview.selector.choose(index)

    def warn_switch(self, *_):
        old = self.policies.drafts.get(self.last_child)
        if self.family.child_id != self.last_child:
            dirty = bool(old and old.values != old.saved.data)
            self.draft_notice.setVisible(dirty)
            self.draft_notice.setText("Bản nháp chưa lưu của hồ sơ trước đã được giữ lại.")
            self.last_child = self.family.child_id

    def policy_saved(self):
        self.build_overview()
        self.categories.render()
        for editor in self.editors:
            editor.render()

    def quick_control(self, title):
        self.menu.choose(10)
        widget = self.remote_pages[10].quick_buttons.get(title)
        if widget and widget.isEnabled():
            widget.setFocus()
            widget.click()

    def open_device(self, key):
        self.remote.selected[self.family.child_id] = key
        self.menu.choose(10)

    def tick(self):
        if self.remote.tick():
            self.update_remote()
        self.remote_pages[10].countdown()

    def refresh_badges(self):
        pending = sum(r.status == RequestStatus.PENDING for r in self.remote.requests.values())
        unread_all = sum(not n.read for n in self.remote.notifications)
        unread_sec = sum(not n.read and n.category == "security" for n in self.remote.notifications)
        self.request_badge.set_count(pending)
        self.security_badge.set_count(unread_sec)
        self.notice_badge.set_count(unread_all)

    def _open_from_toast(self, index: int):
        win = self.window()
        if win is not None:
            win.showNormal()
            win.raise_()
            win.activateWindow()
        self.menu.choose(index)

    def _on_ws_connection(self, connected: bool):
        self._ws_connected = bool(connected)
        if connected:
            self.fallback_poll.stop()
        elif self._is_live and not self.fallback_poll.isActive():
            self.fallback_poll.start()

    def _poll_fallback(self):
        if not self._is_live or self._ws_connected:
            return
        try:
            self.family.refresh(self.family.child_id)
            if self.family.child_id is not None:
                self.remote.for_child(self.family.child_id)
            self.update_remote()
        except ApiError as err:
            if err.code == "SESSION_EXPIRED":
                self.devices.expired.emit()
        except Exception:
            pass

    def _on_ws_event(self, ev: dict):
        if not isinstance(ev, dict):
            return
        ev_type = str(ev.get("event") or "")
        category = str(ev.get("category") or "activity")
        title = str(ev.get("title") or "Thông báo từ thiết bị")
        message = str(ev.get("message") or ev_type)
        ts = float(ev.get("ts") or 0) or __import__("time").time()
        device_id = ev.get("device_id")

        note_cat = "security" if category == "security" or ev_type in ("clock_tamper", "uninstall_requested", "security_alert") else category
        self.remote.notifications.insert(0, Notification(f"{title} — {message}", ts, category=note_cat))
        if len(self.remote.notifications) > 200:
            del self.remote.notifications[200:]

        target_index = 5 if ev_type == "unlock_request" else (8 if note_cat == "security" else 11)
        self.toast.show_notification(title, message, category=note_cat, target_index=target_index)
        QApplication.beep()
        self.tray_notify.emit(title, message)

        try:
            if ev_type in (
                "device_enrolled",
                "device_online",
                "device_offline",
                "device_updated",
                "device_paused",
                "device_resumed",
                "child_created",
                "child_updated",
                "child_deleted",
                "locked",
                "unlocked",
            ):
                self.family.refresh(self.family.child_id)
            if ev_type == "unlock_request" and self.family.child_id is not None:
                self.remote.for_child(self.family.child_id)
            if ev_type == "command_ack" and device_id and hasattr(self.remote, "refresh_device_commands"):
                self.remote.refresh_device_commands(str(device_id))
            self.update_remote()
            self.refresh_insights()
        except ApiError as err:
            if err.code == "SESSION_EXPIRED":
                self.devices.expired.emit()
        except Exception:
            self.refresh_badges()

    def update_remote(self):
        self.refresh_badges()
        self.build_overview()
        self.devices.render()
        for page in self.remote_pages.values():
            page.render()

    def refresh_insights(self, *_):
        page = self.insights.get(self.stack.currentIndex())
        if page:
            page.render()

    def shutdown(self):
        self.fallback_poll.stop()
        if self.ws_client is not None:
            self.ws_client.stop()
        if hasattr(self, "toast") and self.toast is not None:
            self.toast.close()
        for page in self.insights.values():
            if page.dialog:
                page.dialog.reject()
        self.clock.stop()
        self.categories.job.stop()
        if self.categories.dialog:
            self.categories.dialog.reject()
        for page in self.remote_pages.values():
            page.shutdown()

    def navigate(self, index):
        if index in self.insights:
            self.insights[index].render()
        if index in self.remote_pages:
            self.remote_pages[index].render()
        if index == 4:
            self.categories.render()
        if index in (2, 3):
            self.editors[index-2].render()
        self.stack.setCurrentIndex(index)
        self.sidebar.buttons[index].setChecked(True)

    def resizeEvent(self, event):
        wide = event.size().width() >= 850
        if isinstance(self.overview, Overview):
            self.overview.reflow(event.size().width() < 1040)
        if self._is_live:
            self.heading.setText("KHÔNG GIAN PHỤ HUYNH" if wide else "Parentio")
        else:
            self.heading.setText("KHÔNG GIAN PHỤ HUYNH   ·   DEMO" if wide else "Parentio   ·   DEMO")
        self.role.setVisible(wide)
        margin = 30 if wide else 16
        self.content.setContentsMargins(margin, 20, margin, 20)
        self.sidebar.setVisible(wide)
        self.menu.setVisible(not wide)
        super().resizeEvent(event)
