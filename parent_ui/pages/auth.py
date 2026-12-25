from math import ceil
from time import monotonic

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import QHBoxLayout, QVBoxLayout, QWidget

from parent_ui.components.widgets import Dropdown, Input, brand, button, label


MESSAGES = {
    "REQUIRED": "Vui lòng nhập đầy đủ thông tin.",
    "EMAIL": "Địa chỉ email chưa hợp lệ.",
    "SHORT": "Mật khẩu cần ít nhất 10 ký tự.",
    "MISMATCH": "Mật khẩu xác nhận chưa khớp.",
    "INVALID_CREDENTIALS": "Email hoặc mật khẩu không đúng.",
    "NETWORK": "Không thể kết nối lúc này. Vui lòng thử lại sau.",
    "SESSION_LIMIT": "Đã đạt giới hạn phiên đăng nhập trên các thiết bị.",
    "ACCOUNT_LOCKED": "Tài khoản tạm khóa sau 5 lần đăng nhập sai.",
    "RATE_LIMIT": "Bạn đã gửi quá nhiều yêu cầu.",
    "SESSION_EXPIRED": "Phiên đã hết hạn. Vui lòng đăng nhập lại.",
    "ALREADY_INITIALIZED": "Hệ thống đã có tài khoản phụ huynh. Vui lòng đăng nhập.",
    "INVALID_EMAIL": "Địa chỉ email chưa hợp lệ.",
    "INVALID_DISPLAY_NAME": "Vui lòng nhập tên hiển thị của phụ huynh.",
    "PASSWORD_TOO_SHORT": "Mật khẩu cần ít nhất 10 ký tự.",
}


class AuthPage(QWidget):
    submitted = Signal()

    def __init__(self, scenarios, *, live=False, server_url=""):
        super().__init__(objectName="white")
        self.live = live
        self.server_url = server_url
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        self.intro = QWidget(objectName="intro")
        left = QVBoxLayout(self.intro)
        left.setContentsMargins(48, 48, 40, 48)
        left.addWidget(brand())
        left.addStretch(2)
        self.hero = label("Đồng hành cùng con\ntrong thế giới số.", "hero")
        left.addWidget(self.hero)
        left.addWidget(label("Một không gian an toàn để gia đình cùng xây dựng thói quen sử dụng thiết bị lành mạnh."))
        for title, note in [
            ("Theo dõi cân bằng", "Nắm rõ thời gian sử dụng mỗi ngày."),
            ("Kết nối cùng con", "Lắng nghe và phản hồi các yêu cầu."),
            ("Chủ động bảo vệ", "Quản lý thiết bị và nhận cảnh báo bảo mật."),
        ]:
            left.addSpacing(10)
            left.addWidget(label("✓  " + title, "caption"))
            left.addWidget(label(note))
        left.addStretch(3)
        row.addWidget(self.intro, 35)
        right = QWidget()
        center = QHBoxLayout(right)
        center.setContentsMargins(20, 24, 20, 24)
        box = QWidget()
        box.setMaximumWidth(440)
        center.addWidget(box)
        row.addWidget(right, 65)
        form = QVBoxLayout(box)
        form.setContentsMargins(0, 0, 0, 0)
        form.setSpacing(8)
        form.addStretch()
        self.small_brand = brand()
        form.addWidget(self.small_brand)
        self.title = label("", "title")
        self.subtitle = label("")
        self.notice = label("", "error")
        for widget in (self.title, self.subtitle, self.notice):
            form.addWidget(widget)
        self.fields = {}
        for key, caption, hint in [
            ("name", "Họ và tên", "Nguyễn Thị Lan"),
            ("email", "Email", "ten@example.com"),
            ("password", "Mật khẩu", "Nhập mật khẩu"),
            ("confirm", "Xác nhận mật khẩu", "Nhập lại mật khẩu"),
        ]:
            title = label(caption, "field")
            field = Input(hint, key in ("password", "confirm"))
            field.edit.setAccessibleName(caption)
            field.edit.returnPressed.connect(self.request)
            self.fields[key] = (title, field)
            form.addWidget(title)
            form.addWidget(field)
            if key == "password":
                self.rule = label("Ít nhất 10 ký tự")
                form.addWidget(self.rule)
        self.timer = QTimer(self, interval=250)
        self.timer.timeout.connect(self.tick)
        self.until = 0
        self.countdown = label("", "field")
        self.submit = button("", "primary")
        self.submit.clicked.connect(self.request)
        self.switch = button("")
        self.switch.clicked.connect(lambda: self.set_setup(not self.setup))
        self.demo = Dropdown(scenarios or ["Mặc định"])
        self.demo_label = label("DEMO  ·  Chọn kịch bản, chỉ nhập dữ liệu giả", "caption")
        self.server_badge = label(f"Đang kết nối · {server_url}" if server_url else "", "caption")
        for widget in (self.countdown, self.submit, self.switch, self.demo_label, self.demo, self.server_badge):
            form.addWidget(widget)
        if self.live:
            self.switch.hide()
            self.demo_label.hide()
            self.demo.hide()
        else:
            self.server_badge.hide()
        form.addStretch()
        self.set_setup(False)

    def resizeEvent(self, event):
        wide = event.size().width() >= 1000
        self.hero.setStyleSheet("font-size: 25px;" if event.size().width() < 1190 else "")
        self.intro.setVisible(wide)
        self.small_brand.setVisible(not wide)
        super().resizeEvent(event)

    def set_setup(self, setup):
        self.setup = setup
        if self.live and setup:
            self.title.setText("Thiết lập tài khoản phụ huynh lần đầu")
            self.subtitle.setText("Hệ thống đang trống hoàn toàn. Tạo tài khoản phụ huynh duy nhất để bắt đầu.")
        elif setup:
            self.title.setText("Thiết lập tài khoản phụ huynh")
            self.subtitle.setText("Tạo tài khoản thử trong phiên Demo.")
        else:
            self.title.setText("Chào mừng trở lại")
            self.subtitle.setText("Đăng nhập để theo dõi và đồng hành cùng con.")
        self.switch.setText("Đã có tài khoản? Đăng nhập" if setup else "Chưa có tài khoản? Thiết lập ngay")
        for key in ("name", "confirm"):
            for widget in self.fields[key]:
                widget.setVisible(setup)
        self.rule.setVisible(setup)
        if not self.live:
            self.demo.setVisible(not setup)
            self.demo_label.setVisible(not setup)
        else:
            self.demo.hide()
            self.demo_label.hide()
            self.switch.hide()
        self.clear_secrets()
        self.notice.hide()
        self.busy(False)
        self.tick()

    def clear_secrets(self):
        for key in ("password", "confirm"):
            field = self.fields[key][1]
            field.edit.clear()
            field.toggle.setChecked(False)

    def busy(self, active):
        if active:
            self.submit.setText("Đang xử lý…")
        elif self.setup and self.live:
            self.submit.setText("Tạo tài khoản & Bắt đầu")
        elif self.setup:
            self.submit.setText("Tạo tài khoản")
        else:
            self.submit.setText("Đăng nhập")
        for widget in (self.submit, self.switch, self.demo, *(f for _, f in self.fields.values())):
            widget.setEnabled(not active)

    def request(self):
        if self.submit.isEnabled():
            self.notice.hide()
            self.busy(True)
            self.submitted.emit()

    def message(self, text, success=False):
        self.notice.setObjectName("success" if success else "error")
        self.notice.style().polish(self.notice)
        self.notice.setText(text)
        self.notice.show()

    def error(self, err):
        self.message(MESSAGES.get(err.code, "Không thể thực hiện thao tác."))
        if err.retry_after:
            self.until = monotonic() + err.retry_after
            self.timer.start()
            self.tick()

    def tick(self):
        remaining = max(0, ceil(self.until - monotonic()))
        self.countdown.setVisible(bool(remaining) and not self.setup)
        self.submit.setEnabled(self.setup or not remaining)
        if remaining:
            self.countdown.setText(f"Thời gian còn lại   {remaining // 60:02}:{remaining % 60:02}")
        elif self.timer.isActive():
            self.timer.stop()
            self.notice.hide()
