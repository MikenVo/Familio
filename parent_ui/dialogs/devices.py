import time
from math import ceil

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QLineEdit

from parent_ui.components.widgets import Dropdown, Input, button, label
from parent_ui.components.dialog import ParentioDialog
from parent_ui.models import ApiError

ERRORS = {
    "NETWORK": "Không thể kết nối lúc này. Vui lòng thử lại sau.",
    "ACCESS_DENIED": "Bạn không có quyền thực hiện thao tác này.",
    "INVALID_PROFILE": "Tên bé phải từ 1 đến 100 ký tự.",
    "INVALID_CHILD_NAME": "Tên bé phải từ 1 đến 100 ký tự.",
    "CHILD_HAS_ACTIVE_DEVICES": "Hồ sơ đang còn thiết bị hoạt động.",
    "CODE_EXPIRED": "Mã đã hết hạn hoặc đã được sử dụng.",
    "SESSION_EXPIRED": "Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.",
    "INVALID_CREDENTIALS": "Thông tin đăng nhập hoặc mật khẩu hiện tại không đúng.",
    "INVALID_NEW_PASSWORD": "Mật khẩu mới chưa hợp lệ (cần ít nhất 10 ký tự và khác mật khẩu cũ).",
    "PASSWORD_UNCHANGED": "Mật khẩu mới phải khác mật khẩu hiện tại.",
    "PASSWORD_TOO_SHORT": "Mật khẩu mới cần ít nhất 10 ký tự.",
    "INVALID_QUOTA": "Hạn mức thời gian không hợp lệ. Vui lòng nhập từ 0 đến 1440 phút.",
    "INVALID_SCHEDULE": "Khung giờ sử dụng không hợp lệ. Vui lòng kiểm tra lại.",
    "INVALID_POLICY": "Quy tắc sử dụng chưa hợp lệ. Vui lòng kiểm tra lại.",
    "VALIDATION_ERROR": "Thông tin nhập chưa hợp lệ. Vui lòng kiểm tra lại.",
    "INVALID_REQUEST": "Yêu cầu chưa hợp lệ. Vui lòng kiểm tra lại thông tin.",
    "RATE_LIMIT": "Bạn thao tác quá nhanh. Vui lòng chờ một lát rồi thử lại.",
    "ACCOUNT_LOCKED": "Tài khoản tạm khóa do nhập sai nhiều lần. Vui lòng thử lại sau.",
    "VERSION_CONFLICT": "Cài đặt vừa thay đổi từ thiết bị khác. Vui lòng tải lại.",
    "CONFLICT": "Dữ liệu vừa được cập nhật. Vui lòng làm mới và thử lại.",
    "ALREADY_DONE": "Yêu cầu này đã được xử lý trước đó.",
    "ALREADY_INITIALIZED": "Hệ thống đã có tài khoản phụ huynh. Vui lòng đăng nhập.",
    "NOT_FOUND": "Không tìm thấy dữ liệu yêu cầu.",
    "SAVE_FAILED": "Không thể lưu thay đổi lúc này. Vui lòng thử lại.",
    "OFFLINE": "Thiết bị đang ngoại tuyến.",
    "IN_PROGRESS": "Đang có thao tác chờ xử lý.",
    "NO_COMMAND": "Chưa có lệnh chờ xác nhận.",
}


def friendly_error(code: str, default: str = "Không thể thực hiện thao tác lúc này. Vui lòng thử lại.") -> str:
    return ERRORS.get(str(code or ""), default)


class Form(ParentioDialog):
    def __init__(self, page, title, kind="info"):
        super().__init__(page, title, kind)
        self.page = page
        self.family = page.family
        self.client = self.family.client
        self.notice = label("", "muted")
        self.body.addWidget(self.notice)
        self.job = QTimer(self, singleShot=True, interval=100)
        self.job.timeout.connect(self.execute)
        self.finished.connect(self.job.stop)
        self.action = None

    def control(self, text, callback, style="outline"):
        item = button(text, style)
        self.body.addWidget(item)
        item.clicked.connect(callback)
        return item

    def run(self, action):
        if self.job.isActive():
            return
        self.action = action
        self.notice.setText("Đang xử lý…")
        self.setEnabled(False)
        self.job.start()

    def execute(self):
        self.setEnabled(True)
        try:
            self.action()
        except ApiError as error:
            self.set_kind("error")
            self.notice.setText(friendly_error(error.code))
            self.page.handle_error(error)

    def done_ok(self, text, preferred=None):
        self.family.refresh(preferred)
        self.page.notice.setText(text)
        self.accept()


class AddChild(Form):
    def __init__(self, page):
        super().__init__(page, "Thêm hồ sơ trẻ")
        self.body.addWidget(label("Tên bé là gì?", "field"))
        self.name = Input("Ví dụ: Bé An, Bống, Bin…")
        self.body.addWidget(self.name)
        self.control("Thêm hồ sơ", lambda: self.run(self.create), "primary")
        self.control("Hủy", self.reject)

    def create(self):
        name = self.name.edit.text().strip()
        if not 1 <= len(name) <= 100:
            raise ApiError("INVALID_PROFILE")
        child = self.client.create_child(name, "6-11")
        self.done_ok(f"Đã thêm hồ sơ {child.name}.", child.child_id)


class RenameChild(Form):
    def __init__(self, page, profile):
        super().__init__(page, "Đổi tên hồ sơ trẻ")
        self.profile = profile
        self.body.addWidget(label("Tên hiển thị mới của bé", "field"))
        self.name = Input("Nhập tên mới cho bé")
        self.name.edit.setText(profile.name)
        self.body.addWidget(self.name)
        self.control("Lưu tên mới", lambda: self.run(self.save), "primary")
        self.control("Hủy", self.reject)

    def save(self):
        name = self.name.edit.text().strip()
        if not 1 <= len(name) <= 100:
            raise ApiError("INVALID_PROFILE")
        updated = self.client.update_child(self.profile.child_id, name)
        self.done_ok(f"Đã đổi tên hồ sơ thành {updated.name}.", updated.child_id)


class DeleteChild(Form):
    def __init__(self, page, profile, active_count: int):
        super().__init__(page, "Xóa hồ sơ trẻ?", "warning")
        self.profile = profile
        if active_count > 0:
            self.notice.setText(
                f"Cảnh báo: Hồ sơ \"{profile.name}\" đang còn {active_count} thiết bị hoạt động. "
                "Xóa hồ sơ sẽ thu hồi thiết bị và xóa toàn bộ dữ liệu liên quan."
            )
        else:
            self.notice.setText(
                f"Bạn chắc chắn muốn xóa hồ sơ \"{profile.name}\" và toàn bộ dữ liệu liên quan?"
            )
        self.control("Hủy", self.reject)
        self.control(
            "Xóa & thu hồi thiết bị" if active_count > 0 else "Xác nhận xóa hồ sơ",
            lambda: self.run(self.delete),
            "danger",
        )

    def delete(self):
        self.client.delete_child(self.profile.child_id, force=True)
        self.done_ok(f"Đã xóa hồ sơ {self.profile.name}.")


class RenameDevice(Form):
    def __init__(self, page, device):
        super().__init__(page, "Đổi tên thiết bị")
        self.device = device
        self.body.addWidget(label("Tên gợi nhớ cho thiết bị", "field"))
        self.name = Input("Ví dụ: Laptop học tập, Máy bàn phòng khách")
        self.name.edit.setText(device.device_name)
        self.body.addWidget(self.name)
        if getattr(device, "hostname", ""):
            self.body.addWidget(label(f"Tên máy tính gốc: {device.hostname} (để trống để khôi phục)", "note"))
        self.control("Lưu tên thiết bị", lambda: self.run(self.save), "primary")
        self.control("Hủy", self.reject)

    def save(self):
        new_name = self.name.edit.text().strip()
        res = self.client.rename_device(self.device.device_id, new_name)
        eff = res.get("display_name") if isinstance(res, dict) else (new_name or self.device.device_name)
        self.done_ok(f"Đã đổi tên thiết bị thành {eff}.", self.device.child_id)


class Revoke(Form):
    def __init__(self, page, profile, device):
        super().__init__(page, "Hủy liên kết thiết bị?", "warning")
        self.device = device
        self.notice.setText(f"{device.device_name} của {profile.name} sẽ ngừng nhận chính sách Familio.")
        self.control("Hủy", self.reject)
        self.control("Xác nhận thu hồi", lambda: self.run(self.revoke), "danger")

    def revoke(self):
        self.client.revoke(self.device.device_id)
        self.done_ok("Đã thu hồi thiết bị.")


class Enrollment(Form):
    def __init__(self, page):
        super().__init__(page, "Thêm thiết bị")
        self.profiles = list(self.family.profiles)
        self.creating_new = len(self.profiles) == 0
        self.child_id = self.family.child_id if self.profiles else None
        self.baseline = set()

        self.picker_label = label("Chọn hồ sơ trẻ hoặc tạo mới")
        self.body.addWidget(self.picker_label)
        options = [p.name for p in self.profiles] + ["+ Tạo hồ sơ trẻ mới…"]
        self.picker = Dropdown(options, text_width=235)
        self.picker.selected.connect(self.pick)
        if self.profiles:
            default_idx = next((i for i, p in enumerate(self.profiles) if p.child_id == self.family.child_id), 0)
            self.picker.choose(default_idx)
        else:
            self.picker.choose(0)
            self.picker_label.hide()
            self.picker.hide()
        self.body.addWidget(self.picker)

        self.new_name_label = label("Tên bé là gì?", "field")
        self.new_name = Input("Ví dụ: Bé An, Bống, Bin…")
        self.body.addWidget(self.new_name_label)
        self.body.addWidget(self.new_name)

        self.device_name_label = label("Tên gợi nhớ cho thiết bị (tùy chọn)", "field")
        self.device_name = Input("Ví dụ: Laptop học tập, Máy bàn phòng khách")
        self.body.addWidget(self.device_name_label)
        self.body.addWidget(self.device_name)

        self._sync_new_child_fields()

        self.code = QLineEdit(readOnly=True)
        self.code.setAccessibleName("Mã ghép đôi")
        self.code.setObjectName("pairCode")
        self.body.addWidget(self.code)
        self.clock = label("")
        self.body.addWidget(self.clock)
        self.copy = self.control("Sao chép mã", lambda: QApplication.clipboard().setText(self.code.text()))
        self.generate = self.control("Tạo mã ghép đôi", lambda: self.run(self.issue), "primary")
        self.simulate = self.control("Demo · Giả lập máy trẻ nhập mã", lambda: self.run(self.pair))
        self.refresh = self.control("Kiểm tra kết nối", self.check)
        self.control("Đóng", self.reject)
        self.timer = QTimer(self, interval=250)
        self.poll = QTimer(self, interval=2000)
        self.timer.timeout.connect(self.tick)
        self.poll.timeout.connect(self.check)
        self.finished.connect(self.stop)
        self.entry = None
        self.stop()

    def _sync_new_child_fields(self):
        show_new = self.creating_new or len(self.profiles) == 0
        self.new_name_label.setVisible(show_new)
        self.new_name.setVisible(show_new)

    def pick(self, index):
        if index < len(self.profiles):
            self.creating_new = False
            self.child_id = self.profiles[index].child_id
        else:
            self.creating_new = True
            self.child_id = None
        self._sync_new_child_fields()

    def stop(self):
        self.timer.stop()
        self.poll.stop()
        self.refresh.hide()
        self.copy.hide()
        self.simulate.hide()
        self.code.clear()
        self.code.hide()

    def issue(self):
        disp_name = self.device_name.edit.text().strip() or None
        if self.creating_new or self.child_id is None:
            child_name = self.new_name.edit.text().strip()
            if not 1 <= len(child_name) <= 100:
                raise ApiError("INVALID_PROFILE")
            self.baseline = set()
            if hasattr(self.client, "create_enroll_code_flexible"):
                self.entry = self.client.create_enroll_code_flexible(
                    child_name=child_name,
                    device_display_name=disp_name,
                )
            else:
                child = self.client.create_child(child_name, "6-11")
                self.entry = self.client.enroll_code(child.child_id)
            self.child_id = self.entry.child_id
            if hasattr(self.family, "refresh"):
                self.family.refresh(self.child_id)
        else:
            self.baseline = {d.device_id for d in self.client.devices(self.child_id)}
            if hasattr(self.client, "create_enroll_code_flexible"):
                self.entry = self.client.create_enroll_code_flexible(
                    child_id=self.child_id,
                    device_display_name=disp_name,
                )
            else:
                self.entry = self.client.enroll_code(self.child_id)

        self.picker.setEnabled(False)
        self.new_name.setEnabled(False)
        self.device_name.setEnabled(False)
        self.code.setText(self.entry.code)
        self.code.show()
        self.refresh.show()
        self.copy.show()
        if not getattr(self.client, "is_live", False):
            self.simulate.show()
        self.generate.hide()
        self.notice.setText("Nhập mã trên máy trẻ. Đang chờ kết nối…")
        self.timer.start()
        self.poll.start()
        self.tick()

    def tick(self):
        remaining = ceil(self.entry.expires_at-time.time())
        if remaining <= 0:
            self.stop()
            self.clock.clear()
            self.notice.setText("Mã ghép đôi đã hết hạn.")
            self.generate.setText("Yêu cầu mã mới")
            self.generate.show()
            self.picker.setEnabled(True)
            self.new_name.setEnabled(True)
            self.device_name.setEnabled(True)
        else:
            self.clock.setText(f"Mã hết hạn sau {remaining//60:02}:{remaining%60:02}")

    def pair(self):
        self.client.simulate_pair(self.entry.code)
        self.check()

    def check(self):
        try:
            devices = self.client.devices(self.child_id)
            if any(d.device_id not in self.baseline for d in devices):
                self.family.refresh(self.child_id)
                self.stop()
                self.clock.clear()
                self.picker_label.hide()
                self.picker.hide()
                self.new_name_label.hide()
                self.new_name.hide()
                self.device_name_label.hide()
                self.device_name.hide()
                self.set_kind("success")
                self.notice.setText("Ghép đôi thành công.")
                self.page.notice.setText("Đã kết nối thiết bị mới.")
        except ApiError as error:
            self.set_kind("error")
            self.notice.setText(friendly_error(error.code))
            self.page.handle_error(error)
