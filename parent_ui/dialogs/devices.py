import time
from math import ceil

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QLineEdit

from parent_ui.components.widgets import Dropdown, Input, button, label
from parent_ui.components.dialog import ParentioDialog
from parent_ui.models import ApiError

ERRORS = {
    "NETWORK": "Lỗi kết nối. Vui lòng thử lại.",
    "ACCESS_DENIED": "Bạn không có quyền thực hiện thao tác này.",
    "INVALID_PROFILE": "Tên phải từ 1 đến 100 ký tự. Hãy kiểm tra nhóm tuổi.",
    "CODE_EXPIRED": "Mã đã hết hạn hoặc đã được sử dụng.",
    "SESSION_EXPIRED": "Phiên đã hết hạn.",
}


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
            self.notice.setText(ERRORS.get(error.code, error.code))
            self.page.handle_error(error)

    def done_ok(self, text, preferred=None):
        self.family.refresh(preferred)
        self.page.notice.setText(text)
        self.accept()


class AddChild(Form):
    def __init__(self, page):
        super().__init__(page, "Thêm hồ sơ trẻ")
        self.body.addWidget(label("Họ và tên", "field"))
        self.name = Input("Tên của trẻ")
        self.body.addWidget(self.name)
        self.body.addWidget(label("Nhóm tuổi", "field"))
        self.age = Dropdown(["6–11", "12–15", "16–18"])
        self.group = "6-11"
        self.age.selected.connect(self.select_age)
        self.body.addWidget(self.age)
        self.control("Thêm hồ sơ", lambda: self.run(self.create), "primary")
        self.control("Hủy", self.reject)

    def select_age(self, index):
        self.group = ("6-11", "12-15", "16-18")[index]

    def create(self):
        name = self.name.edit.text().strip()
        if not 1 <= len(name) <= 100:
            raise ApiError("INVALID_PROFILE")
        child = self.client.create_child(name, self.group)
        self.done_ok("Đã thêm hồ sơ trẻ.", child.child_id)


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
        self.picker_label = label("Chọn hồ sơ trẻ để tạo mã ghép đôi.")
        self.body.addWidget(self.picker_label)
        self.picker = Dropdown([p.name for p in self.family.profiles], text_width=235)
        self.profiles = list(self.family.profiles)
        self.picker.selected.connect(self.pick)
        self.picker.choose(next(i for i,p in enumerate(self.profiles) if p.child_id == self.family.child_id))
        self.body.addWidget(self.picker)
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

    def pick(self, index):
        self.child_id = self.profiles[index].child_id

    def stop(self):
        self.timer.stop()
        self.poll.stop()
        self.refresh.hide()
        self.copy.hide()
        self.simulate.hide()
        self.code.clear()
        self.code.hide()

    def issue(self):
        self.baseline = {d.device_id for d in self.client.devices(self.child_id)}
        self.entry = self.client.enroll_code(self.child_id)
        self.picker.setEnabled(False)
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
                self.set_kind("success")
                self.notice.setText("Ghép đôi thành công.")
                self.page.notice.setText("Đã kết nối thiết bị mới.")
        except ApiError as error:
            self.set_kind("error")
            self.notice.setText(ERRORS.get(error.code, error.code))
            self.page.handle_error(error)
