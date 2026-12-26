import logging

from PySide6.QtCore import QTimer, Signal, Qt

logger = logging.getLogger(__name__)
from PySide6.QtWidgets import QApplication, QFrame, QHBoxLayout, QStackedWidget, QVBoxLayout, QWidget

from parent_ui.api.remote_demo import Notification, RequestStatus
from parent_ui.api.ws_client import ParentWsClient
from parent_ui.components.toast import ParentToast
from parent_ui.components.widgets import Card, Dropdown, PendingBadge, Sidebar, button, label
from parent_ui.dialogs.devices import friendly_error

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
    ("Tổng quan", "home_idle"),
    ("Lịch", "calendar"),
    ("Lọc", "game"),
    ("Yêu cầu", "bell"),
    ("Báo cáo", "study"),
    ("Thông báo", "bell"),
    ("Cài đặt", "settings"),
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
        self.request_badge = PendingBadge(self.sidebar.buttons[3])
        self.notice_badge = PendingBadge(self.sidebar.buttons[5])
        layout.addWidget(self.sidebar)
        content = self.content = QVBoxLayout()
        content.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(content, 1)
        top = QHBoxLayout()
        self._is_live = bool(getattr(family.client, "is_live", False))
        self.heading = label("FAMILIO" if self._is_live else "FAMILIO · DEMO")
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

        # Stack index 0: Overview (inserted dynamically by build_overview)
        self.overview = None
        # Stack index 1: Lịch (unified Hạn mức + Lịch tuần)
        self.schedule_page = PolicyPage(family, self.policies, True, self.devices.expired.emit, self.policy_saved)
        self.editors = [self.schedule_page]
        # Stack index 2: Lọc (Trang web | Ứng dụng)
        self.categories = CategoryPage(family, self.policies, self.devices.expired.emit, self.policy_saved)
        # Stack index 3: Yêu cầu (Xin thêm giờ + Nhiệm vụ thưởng giờ 2 chiều)
        # Stack index 5: Thông báo (friendly notifications only)
        self.remote_pages = {
            3: RemotePage(family, self.remote, "Yêu cầu"),
            5: RemotePage(family, self.remote, "Thông báo"),
        }
        for page in self.remote_pages.values():
            page.changed.connect(self.update_remote)
            page.expired.connect(self.devices.expired.emit)
            family.selected.connect(page.render)
            family.changed.connect(page.render)

        # Stack index 4: Báo cáo (with Xuất ▾ dropdown & friendly change history)
        self.report_page = Insights(self, 4)
        # Stack index 6: Cài đặt (Hồ sơ bé + Thiết bị + Quyền riêng tư + Đổi mật khẩu & Đăng xuất)
        self.account_page = Insights(self, 9)
        self.insights = {4: self.report_page, 6: self.account_page}

        self.settings_container = QWidget(objectName="page")
        settings_layout = QVBoxLayout(self.settings_container)
        settings_layout.setContentsMargins(0, 0, 0, 0)
        settings_layout.setSpacing(14)
        settings_layout.addWidget(label("Cài đặt", "title"))
        settings_layout.addWidget(self.devices)
        settings_layout.addWidget(self.account_page)
        settings_layout.addStretch()

        self.devices.control.connect(self.open_device)

        # Build stack in exact index order 0..6
        self.build_overview()                           # 0
        self.stack.addWidget(self.schedule_page)        # 1
        self.stack.addWidget(self.categories)           # 2
        self.stack.addWidget(self.remote_pages[3])      # 3
        self.stack.addWidget(self.report_page)          # 4
        self.stack.addWidget(self.remote_pages[5])      # 5
        self.stack.addWidget(self.settings_container)   # 6

        family.changed.connect(self.build_overview)
        family.changed.connect(self.refresh_badges)
        family.selected.connect(self.sync_selection)
        family.changed.connect(self.warn_switch)
        family.selected.connect(self.warn_switch)
        family.selected.connect(self.refresh_insights)
        family.changed.connect(self.refresh_insights)

        self.sidebar.selected.connect(self.menu.choose)
        self.menu.selected.connect(self.navigate)
        self.refresh_badges()
        self.clock = QTimer(self, interval=500)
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

    def _overview_pause_and_emergency(self, page_layout, child_devices):
        active_devs = [d for d in child_devices if d.connection != DeviceStatus.REVOKED]
        if not active_devs:
            return
        target = active_devs[0]
        dev_id = target.device_id
        paused = dev_id in self.remote.pauses

        # 1) Tạm nghỉ (placed ABOVE emergency controls)
        pause_card = QFrame(objectName="card")
        pl = QVBoxLayout(pause_card)
        pl.setContentsMargins(17, 14, 17, 14)
        pl.setSpacing(6)
        pl.addWidget(label("Tạm nghỉ kiểm soát", "section"))
        pl.addWidget(
            label(
                f"{target.device_name} · {self.remote.description(dev_id)}"
                if paused
                else "Tạm dừng đếm giờ, khóa máy và bộ lọc trong 2 giờ.",
                "note",
            )
        )
        pause_btn = button("Kết thúc tạm nghỉ ngay" if paused else "Tạm nghỉ 2 giờ", "outline" if paused else "primary")
        def _toggle_pause():
            try:
                if paused:
                    self.remote.end_pause(dev_id)
                else:
                    self.remote.pause(dev_id, 120)
                self.update_remote()
            except ApiError as err:
                if err.code == "SESSION_EXPIRED":
                    self.devices.expired.emit()
                else:
                    self.toast.show_notification(
                        "Chưa thể thay đổi tạm nghỉ",
                        friendly_error(err.code),
                        category="security",
                        target_index=0,
                    )
        pause_btn.clicked.connect(_toggle_pause)
        pl.addWidget(pause_btn)
        page_layout.insertWidget(page_layout.count() - 1, pause_card)

        # 2) Điều khiển khẩn cấp (pushed to the VERY BOTTOM)
        emerg_card = QFrame(objectName="card")
        el = QVBoxLayout(emerg_card)
        el.setContentsMargins(17, 14, 17, 14)
        el.setSpacing(6)
        el.addWidget(label("Điều khiển khẩn cấp", "section"))
        el.addWidget(label("Khóa nhanh, mở khóa hoặc cộng thêm 15 phút ngay lập tức.", "note"))
        btn_row = QHBoxLayout()
        el.addLayout(btn_row)

        def _run_emerg(fn):
            try:
                fn()
                self.update_remote()
            except ApiError as err:
                if err.code == "SESSION_EXPIRED":
                    self.devices.expired.emit()
                else:
                    self.toast.show_notification(
                        "Chưa thể gửi lệnh điều khiển",
                        friendly_error(err.code),
                        category="security",
                        target_index=0,
                    )

        lock_btn = button("Khóa ngay", "danger")
        lock_btn.clicked.connect(lambda: _run_emerg(lambda: self.remote.command(dev_id, True)))
        unlock_btn = button("Mở khóa", "accept")
        unlock_btn.clicked.connect(lambda: _run_emerg(lambda: self.remote.command(dev_id, False)))
        btn_row.addWidget(lock_btn)
        btn_row.addWidget(unlock_btn)
        if hasattr(self.remote, "send_extra_command"):
            add_btn = button("+15 phút", "outline")
            add_btn.clicked.connect(lambda: _run_emerg(lambda: self.remote.send_extra_command(dev_id, "ADD_TIME", {"minutes": 15})))
            btn_row.addWidget(add_btn)
        page_layout.insertWidget(page_layout.count() - 1, emerg_card)

    def build_overview(self):
        index = self.stack.currentIndex()
        if self.overview:
            self.stack.removeWidget(self.overview)
            self.overview.deleteLater()
        rows = list(summary(self.family, self.policies, self.remote))
        if rows:
            page = Overview(self.session, rows)
            page.control.connect(self.quick_control)
            page.decision.connect(self.remote_pages[3].decide)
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
        quick = button("+ Thêm thiết bị", "outline" if rows else "primary")
        quick.clicked.connect(self.devices.enroll)
        page.layout().insertWidget(2, quick)

        if rows and self.family.child_id is not None:
            # Compact Reward Tasks summary card -> jumps to Yêu cầu (index 3)
            tasks = []
            if hasattr(self.family.client, "list_tasks"):
                try:
                    tasks = self.family.client.list_tasks(self.family.child_id)
                except ApiError:
                    tasks = []
            child_done_cnt = sum(1 for t in tasks if t.status == "CHILD_DONE")
            pending_cnt = sum(1 for t in tasks if t.status == "PENDING")
            parts = []
            if child_done_cnt:
                parts.append(f"{child_done_cnt} việc con vừa báo xong")
            if pending_cnt:
                parts.append(f"{pending_cnt} việc đang làm")
            task_summary = " · ".join(parts) if parts else "Chưa có nhiệm vụ đang chờ."
            task_card = QFrame(objectName="card")
            tl = QHBoxLayout(task_card)
            tl.setContentsMargins(17, 12, 17, 12)
            tcol = QVBoxLayout()
            tcol.addWidget(label("Nhiệm vụ thưởng giờ", "section"))
            tcol.addWidget(label(task_summary, "note"))
            tl.addLayout(tcol, 1)
            jump_btn = button("Xem chi tiết →", "primary" if child_done_cnt else "outline")
            jump_btn.clicked.connect(lambda: self.menu.choose(3))
            tl.addWidget(jump_btn)
            page.layout().insertWidget(page.layout().count() - 1, task_card)

            # Tạm nghỉ (ABOVE) + Điều khiển khẩn cấp (VERY BOTTOM)
            child_devs = self.family.by_child.get(self.family.child_id, [])
            self._overview_pause_and_emergency(page.layout(), child_devs)

        self.stack.insertWidget(0, page)
        self.stack.setCurrentIndex(max(0, index))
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

    def quick_control(self, _title):
        self.menu.choose(0)

    def open_device(self, key):
        self.remote.selected[self.family.child_id] = key
        self.menu.choose(0)

    def tick(self):
        if self.remote.tick():
            self.update_remote()

    def refresh_badges(self):
        pending_reqs = sum(r.status == RequestStatus.PENDING for r in self.remote.requests.values())
        child_done_tasks = 0
        if self.family.child_id is not None and hasattr(self.family.client, "list_tasks"):
            try:
                child_done_tasks = sum(1 for t in self.family.client.list_tasks(self.family.child_id) if t.status == "CHILD_DONE")
            except ApiError:
                child_done_tasks = 0
        unread_all = sum(not n.read for n in self.remote.notifications)
        self.request_badge.set_count(pending_reqs + child_done_tasks)
        self.notice_badge.set_count(unread_all)

    def _open_from_toast(self, index: int):
        win = self.window()
        if win is not None:
            win.showNormal()
            win.raise_()
            win.activateWindow()
        if 0 <= index < len(ENTRIES):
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
        except Exception as exc:
            logger.warning("Lỗi cập nhật nền trên Parentio: %s", exc)

    def _on_ws_event(self, ev: dict):
        if not isinstance(ev, dict):
            return
        ev_type = str(ev.get("event") or "")
        data = ev.get("data") if isinstance(ev.get("data"), dict) else {}

        # Suppress silent background sync ACKs and observed app refreshes from parent notifications
        if (
            data.get("silent") is True
            or ev_type in ("device_apps_updated", "quota_updated", "device_status_updated")
            or (ev_type == "command_ack" and str(data.get("command_type") or "").upper() in ("SYNC_POLICY", "REFRESH_APPS", "REFRESH_STATUS", "REWARD_TASK_CREATED"))
        ):
            if ev_type == "device_apps_updated" and self.stack.currentIndex() == 2:
                self.categories.render()
            elif ev_type in ("quota_updated", "device_status_updated"):
                try:
                    if self._is_live:
                        self.family.refresh(self.family.child_id)
                    else:
                        self.build_overview()
                        self.devices.render()
                        self.refresh_insights()
                except ApiError as err:
                    if err.code == "SESSION_EXPIRED":
                        self.devices.expired.emit()
                except Exception as exc:
                    logger.warning("Lỗi làm mới số liệu nền trên Parentio: %s", exc)
            return

        category = str(ev.get("category") or "activity")
        title = str(ev.get("title") or "Thông báo mới")
        message = str(ev.get("message") or "")
        for raw_token in ("workstation|", "lock_remaining_sec=", "reason="):
            if raw_token in message:
                import re as _re
                message = _re.sub(r"\s*\([^)]*(?:workstation\||reason=|lock_remaining_sec=)[^)]*\)", "", message, flags=_re.I).strip()
        ts = float(ev.get("ts") or 0) or __import__("time").time()
        device_id = ev.get("device_id")

        note_cat = "security" if category == "security" or ev_type in ("clock_tamper", "uninstall_requested", "security_alert") else category
        note_text = f"{title} — {message}" if message else title
        self.remote.notifications.insert(0, Notification(note_text, ts, category=note_cat))
        if len(self.remote.notifications) > 200:
            del self.remote.notifications[200:]

        target_index = 3 if ev_type in ("unlock_request", "reward_task_child_done") else (4 if ev_type == "app_launched" else 5)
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
            if ev_type in ("unlock_request", "reward_task_child_done") and self.family.child_id is not None:
                self.remote.for_child(self.family.child_id)
            if ev_type == "command_ack" and device_id and hasattr(self.remote, "refresh_device_commands"):
                self.remote.refresh_device_commands(str(device_id))
            self.update_remote()
            self.refresh_insights()
        except ApiError as err:
            if err.code == "SESSION_EXPIRED":
                self.devices.expired.emit()
        except Exception as exc:
            logger.warning("Lỗi xử lý sự kiện thời gian thực trên Parentio: %s", exc)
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
            self.toast.deleteLater()
            self.toast = None
        for page in self.insights.values():
            page.shutdown()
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
        if index == 2:
            self.categories.render()
        if index == 1:
            self.schedule_page.render()
        if index == 6:
            self.devices.render()
            self.account_page.render()
        self.stack.setCurrentIndex(index)
        self.sidebar.buttons[index].setChecked(True)

    def resizeEvent(self, event):
        wide = event.size().width() >= 850
        if isinstance(self.overview, Overview):
            self.overview.reflow(event.size().width() < 1040)
        self.heading.setText("FAMILIO" if self._is_live else "FAMILIO · DEMO")
        self.role.setVisible(wide)
        margin = 30 if wide else 16
        self.content.setContentsMargins(margin, 20, margin, 20)
        self.sidebar.setVisible(wide)
        self.menu.setVisible(not wide)
        super().resizeEvent(event)
