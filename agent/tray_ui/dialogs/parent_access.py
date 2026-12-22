"""Parent-facing prompts in the child dashboard's local preview."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QFrame, QLineEdit, QPushButton

from ..resources import stylesheet
from ..components.dashboard import label


class ParentAccessDialog(QDialog):
    def __init__(self, access, parent):
        super().__init__(parent, Qt.Dialog | Qt.FramelessWindowHint)
        self.access = access
        self.setWindowModality(Qt.WindowModal)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setFixedSize(460, 390)
        self.setStyleSheet(stylesheet("child_alert.qss"))
        panel = QFrame(self)
        panel.setObjectName("childAlert")
        panel.setGeometry(self.rect())
        label(panel, "Familio", "brand", 29, 29, 200, 25)
        close = QPushButton("×", panel)
        close.setObjectName("close")
        close.setAccessibleName("Đóng")
        close.setGeometry(403, 27, 30, 30)
        close.clicked.connect(self.reject)
        label(panel, "", "divider", 29, 68, 402, 1)
        self.tag = label(panel, "", "tag", 29, 83, 120, 26, True)
        self.title = label(panel, "", "title", 29, 119, 402, 34)
        self.body = label(panel, "", "body", 29, 161, 402, 45)
        self.body.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.body.setWordWrap(True)
        self.password = QLineEdit(panel)
        self.password.setAccessibleName("Mật khẩu phụ huynh")
        self.password.setPlaceholderText(
            "Nhập mật khẩu phụ huynh" if getattr(access, "is_live", False) else "Mật khẩu thử nghiệm"
        )
        self.password.setGeometry(29, 193, 402, 43)
        self.password.setTextMargins(0, 0, 51, 0)
        self.password.setInputMethodHints(Qt.ImhSensitiveData | Qt.ImhNoPredictiveText)
        self.toggle = QPushButton("Hiện", panel)
        self.toggle.setObjectName("visibility")
        self.toggle.setGeometry(370, 197, 55, 35)
        self.toggle.clicked.connect(self.toggle_visibility)
        self.hint = label(panel, "", "hint", 29, 246, 402, 20)
        self.countdown = label(panel, "", "highlight", 29, 193, 402, 42)
        self.secondary = QPushButton(panel)
        self.primary = QPushButton(panel)
        self.primary.setObjectName("primary")
        for item in (self.toggle, self.secondary, self.primary, close):
            item.setAutoDefault(False)
            item.setCursor(Qt.PointingHandCursor)
        self.password.returnPressed.connect(self.submit)
        self.primary.clicked.connect(self.submit)
        self.secondary.clicked.connect(self.cancel)
        self.reset_field()
        self.access.updated.connect(self.render)

    def reset_field(self):
        # Replacing the text also clears QLineEdit's undo/redo history.
        self.password.setEchoMode(QLineEdit.Password)
        self.password.setText("")
        self.toggle.setText("Hiện")

    def toggle_visibility(self):
        masked = self.password.echoMode() == QLineEdit.Password
        self.password.setEchoMode(QLineEdit.Normal if masked else QLineEdit.Password)
        self.toggle.setText("Ẩn" if masked else "Hiện")

    def start(self, purpose):
        if self.isVisible():
            return
        self.access.begin(purpose)
        self.open()

    def submit(self):
        state = self.access.state
        if state in ("prompt", "wrong"):
            self.access.submit(self.password.text())
        elif state == "confirm":
            self.access.confirm_uninstall()
        elif state in ("offline", "failure"):
            self.access.begin(self.access.purpose)
        else:
            self.accept()

    def cancel(self):
        if self.access.state == "confirm":
            self.access.cancel()
        else:
            self.reject()

    def done(self, result):
        self.reset_field()
        if self.access.state == "confirm":
            self.access.cancel()
        self.access.finish()
        super().done(result)

    def render(self):
        self.reset_field()
        access = self.access
        state = access.state
        is_live = bool(getattr(access, "is_live", False))
        custom_msg = str(getattr(access, "last_message", "") or "").strip()
        form = state in ("prompt", "wrong")
        locked = state == "locked"
        uninstall = access.purpose == "uninstall"
        tone, secondary, primary, y = "default", "", "Đóng", 218
        if state == "verifying":
            tag, title, tone = "ĐANG XÁC THỰC", "Đang kiểm tra mật khẩu…", "default"
            body = custom_msg or "Đang xác thực mật khẩu phụ huynh với máy chủ."
            primary = "Đóng"
        elif form:
            tag = "MẬT KHẨU"
            title = "Xác thực để gỡ cài đặt" if uninstall else "Xác thực phụ huynh"
            body = (
                "Vui lòng nhập mật khẩu tài khoản phụ huynh để tiếp tục."
                if is_live
                else "Vui lòng nhập mật khẩu thử nghiệm của phụ huynh."
            )
            secondary, primary, y = "Hủy", "Tiếp tục" if uninstall else "Xác nhận", 277
            if state == "wrong":
                title, tone, primary = "Mật khẩu chưa đúng", "danger", "Thử lại"
                body = custom_msg or "Vui lòng kiểm tra lại mật khẩu."
            self.hint.setText(f"Mật khẩu có ít nhất {access.minimum} ký tự. Còn {access.attempts_left} lần thử.")
        elif locked:
            tag, title, tone = "VUI LÒNG CHỜ", "Tạm khóa xác thực", "warning"
            body = custom_msg or "Đã nhập sai 5 lần. Vui lòng thử lại sau thời gian bên dưới."
            minutes, seconds = divmod(access.seconds_left, 60)
            self.countdown.setText(f"{minutes:02}:{seconds:02}")
            primary, y = "Quay lại", 249
        elif state == "authenticated":
            tag, title, tone = "ĐÃ XÁC THỰC", "Xác thực thành công", "success"
            body = (
                custom_msg or "Đã xác thực tài khoản phụ huynh thành công và ghi nhật ký bảo mật."
                if is_live
                else "Đã xác thực phụ huynh trong bản mô phỏng. Các cài đặt bảo vệ vẫn được giữ nguyên."
            )
        elif state == "confirm":
            tag, title, tone = "XÁC NHẬN", "Gỡ cài đặt Familio?", "warning"
            body = (
                "Nếu xác nhận gỡ cài đặt, sự kiện sẽ được gửi ngay tới phụ huynh và cấu hình mạng DNS sẽ được khôi phục an toàn."
                if is_live
                else "Nếu gỡ thật, thiết bị sẽ không còn được Familio quản lý, áp dụng hạn mức và lịch sử dụng. Đây chỉ là mô phỏng."
            )
            secondary, primary, y = "Hủy", "Gỡ cài đặt", 227
        elif state == "success":
            tag, title, tone = "HOÀN TẤT", ("Đã xác thực gỡ cài đặt" if is_live else "Đã mô phỏng gỡ cài đặt"), "success"
            body = (
                custom_msg or "Đã xác thực gỡ cài đặt, ghi nhật ký máy chủ và khôi phục cấu hình mạng."
                if is_live
                else "Mô phỏng thành công. Familio vẫn được cài đặt trên thiết bị này."
            )
        elif state == "cancelled":
            tag, title = "ĐÃ HỦY", "Đã hủy gỡ cài đặt"
            body = "Familio vẫn được giữ nguyên trên thiết bị."
        elif state == "failure":
            tag, title, tone = "CÓ LỖI XẢY RA", "Chưa thể gỡ cài đặt", "danger"
            body = (
                custom_msg or "Không thể hoàn tất yêu cầu gỡ cài đặt. Vui lòng thử lại."
                if is_live
                else "Mô phỏng gỡ cài đặt thất bại. Vui lòng xác thực lại nếu muốn thử lại."
            )
            secondary, primary = "Đóng", "Thử lại"
        elif state == "offline":
            tag, title, tone = "MẤT KẾT NỐI", "Chưa thể xác thực", "danger"
            body = custom_msg or "Không thể kết nối Agent. Vui lòng kiểm tra kết nối rồi thử lại."
            secondary, primary = "Hủy", "Thử lại"
        else:
            return
        self.setWindowTitle(title)
        self.title.setText(title)
        self.body.setText(body)
        self.tag.setText(tag)
        self.tag.setFixedWidth(self.tag.fontMetrics().horizontalAdvance(tag) + 24)
        self.tag.setProperty("tone", tone)
        self.primary.setProperty("destructive", state == "confirm")
        for item in (self.tag, self.primary):
            item.style().unpolish(item)
            item.style().polish(item)
            item.update()
        for item in (self.password, self.toggle, self.hint):
            item.setVisible(form)
        self.countdown.setVisible(locked)
        self.secondary.setVisible(bool(secondary))
        self.secondary.setText(secondary)
        self.secondary.setGeometry(29, y, 197, 41)
        self.primary.setText(primary)
        self.primary.setGeometry(236 if secondary else 29, y, 195 if secondary else 402, 39)
        self.primary.setEnabled(state != "verifying")
        if form:
            self.password.setFocus()
        elif state == "confirm":
            self.secondary.setFocus()
