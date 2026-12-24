from PySide6.QtCore import QTimer, Signal
from PySide6.QtGui import QIcon
from parent_ui.resources import ROOT
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QVBoxLayout, QWidget

from parent_ui.components.widgets import Dropdown, button, label
from parent_ui.dialogs.devices import (
    AddChild,
    DeleteChild,
    Enrollment,
    ERRORS,
    Form,
    RenameChild,
    RenameDevice,
    Revoke,
)
from parent_ui.models import ApiError, DeviceStatus


def details(device):
    def flag(value):
        return "Chưa có dữ liệu" if value is None else ("Bật" if value else "Tắt")
    return (f"{device.os_version}   ·   Agent {device.agent_version}\n"
            f"{device.connection.value}   ·   Heartbeat {device.heartbeat}\n"
            f"Đã sử dụng {device.quota_used_sec//60} phút\n"
            f"Tray UI: {flag(device.tray_ui_alive)}   ·   Fail-open: {flag(device.fail_open_active)}")


class Devices(QWidget):
    expired = Signal()
    control = Signal(str)

    def __init__(self, family, remote):
        super().__init__(objectName="page")
        self.family = family
        self.remote = remote
        self.dialog = None
        self.compact = True
        body = QVBoxLayout(self)
        body.addWidget(label("Quản lý thiết bị", "title"))
        body.addWidget(label("Theo dõi kết nối và chính sách trên thiết bị của các con."))
        self.notice = label("")
        body.addWidget(self.notice)
        self.panel = QVBoxLayout()
        body.addLayout(self.panel)
        self.mode = Dropdown(["Demo · Bình thường", "Demo · Lỗi mạng", "Demo · Từ chối quyền", "Demo · Hết phiên"])
        self.mode.selected.connect(self.scenario)
        body.addWidget(self.mode)
        if getattr(family.client, "is_live", False):
            self.mode.hide()
        body.addStretch()
        self.job = QTimer(self, singleShot=True, interval=100)
        self.job.timeout.connect(self.load)
        family.changed.connect(self.render)
        family.selected.connect(self.render)
        self.render()

    def scenario(self, index):
        self.family.client.device_error = [None, "NETWORK", "ACCESS_DENIED", "SESSION_EXPIRED"][index]
        self.refresh()

    def handle_error(self, error):
        self.notice.setText(ERRORS.get(error.code, error.code))
        if error.code == "SESSION_EXPIRED":
            self.expired.emit()

    def refresh(self):
        self.notice.setText("Đang tải danh sách…")
        self.job.start()

    def load(self):
        try:
            self.family.refresh()
            self.notice.setText("Đã làm mới danh sách.")
        except ApiError as error:
            self.handle_error(error)

    def show_form(self, form):
        self.dialog = form
        form.finished.connect(lambda: setattr(self, "dialog", None))
        form.finished.connect(form.deleteLater)
        form.open()

    def enroll(self):
        self.show_form(Enrollment(self))

    def render(self, *_):
        while self.panel.count():
            widget = self.panel.takeAt(0).widget()
            widget.hide()
            widget.deleteLater()
        container = QWidget()
        self.panel.addWidget(container)
        body = QVBoxLayout(container)
        body.setContentsMargins(0, 0, 0, 0)
        def action(text, callback, layout=body, style="outline"):
            item = button(text, style)
            item.clicked.connect(callback)
            layout.addWidget(item)
            return item
        toolbar = QHBoxLayout()
        body.addLayout(toolbar)
        action("Thêm thiết bị", self.enroll, toolbar, style="primary")
        action("Thêm hồ sơ trẻ", lambda: self.show_form(AddChild(self)), toolbar)
        action("Làm mới", self.refresh, toolbar)
        if not self.family.profiles:
            empty_card = QFrame(objectName="card")
            ec_layout = QVBoxLayout(empty_card)
            ec_layout.setContentsMargins(20, 20, 20, 20)
            ec_layout.addWidget(label("Chưa có hồ sơ trẻ nào", "section"))
            ec_layout.addWidget(label("Hãy bấm \"Thêm thiết bị\" để nhập tên bé và tạo ngay mã ghép đôi 8 ký tự cho máy tính của con."))
            body.addWidget(empty_card)
            return
        body.addWidget(label("Hồ sơ đang quản lý", "field"))
        profiles = self.family.profiles
        idx = next((i for i, p in enumerate(profiles) if p.child_id == self.family.child_id), 0)
        options = [f"{p.name} · {len(self.family.by_child.get(p.child_id, []))} thiết bị" for p in profiles]
        profile_row = QHBoxLayout()
        picker = Dropdown(options, text_width=235)
        picker.choose(idx)
        picker.setIcon(QIcon(str(ROOT / "assets/avatar.png")))
        picker.selected.connect(self.family.choose)
        profile_row.addWidget(picker)
        profile = profiles[idx]
        devices = self.family.by_child.get(profile.child_id, [])
        active_cnt = sum(1 for d in devices if d.connection != DeviceStatus.REVOKED)
        action("Đổi tên bé", lambda: self.show_form(RenameChild(self, profile)), profile_row)
        action("Xóa hồ sơ", lambda: self.show_form(DeleteChild(self, profile, active_cnt)), profile_row, style="danger")
        body.addLayout(profile_row)
        if not devices:
            body.addWidget(label(f"Hồ sơ {profile.name} chưa có thiết bị nào."))
        if devices and not self.compact:
            table = QFrame(objectName="card")
            grid = QGridLayout(table)
            grid.setContentsMargins(16, 16, 16, 16)
            grid.setSpacing(12)
            for col, title in enumerate(("Thiết bị", "Hệ điều hành", "Trạng thái", "Heartbeat", "Thao tác")):
                grid.addWidget(label(title, "field"), 0, col)
            for row, device in enumerate(devices, start=1):
                host_note = f"\n({device.hostname})" if getattr(device, "hostname", "") and device.hostname != device.device_name else ""
                for col, text in enumerate((device.device_name + host_note, device.os_version,
                                            device.connection.value + " · " + self.remote.description(device.device_id), device.heartbeat)):
                    grid.addWidget(label(text), row, col)
                actions = QHBoxLayout()
                grid.addLayout(actions, row, 4)
                self.device_actions(actions, profile, device)
            body.addWidget(table)
            return
        for device in devices:
            card = QFrame(objectName="card")
            content = QVBoxLayout(card)
            content.addWidget(label(device.device_name, "section"))
            host_line = f"Tên máy gốc: {device.hostname}\n" if getattr(device, "hostname", "") and device.hostname != device.device_name else ""
            content.addWidget(label(host_line + details(device)+"\n"+self.remote.description(device.device_id)))
            controls = QHBoxLayout()
            content.addLayout(controls)
            self.device_actions(controls, profile, device)
            body.addWidget(card)

    def device_actions(self, controls, profile, device):
        show = button("Chi tiết")
        show.clicked.connect(lambda: self.detail(profile, device))
        controls.addWidget(show)
        rename = button("Đổi tên")
        rename.setEnabled(device.connection != DeviceStatus.REVOKED)
        rename.clicked.connect(lambda: self.show_form(RenameDevice(self, device)))
        controls.addWidget(rename)
        revoke = button("Thu hồi")
        revoke.setEnabled(device.connection != DeviceStatus.REVOKED)
        revoke.clicked.connect(lambda: self.show_form(Revoke(self, profile, device)))
        controls.addWidget(revoke)

    def resizeEvent(self, event):
        compact = event.size().width() < 800
        if compact != self.compact:
            self.compact = compact
            self.render()
        super().resizeEvent(event)

    def detail(self, profile, device):
        form = Form(self, device.device_name)
        form.notice.setText(f"{profile.name}\n{details(device)}")
        form.notice.setText(form.notice.text()+"\n"+self.remote.description(device.device_id))
        def controls():
            form.accept()
            self.control.emit(device.device_id)
        form.control("Điều khiển thiết bị", controls)
        form.control("Đóng", form.accept)
        self.show_form(form)

    def shutdown(self):
        self.job.stop()
        if self.dialog:
            self.dialog.reject()
