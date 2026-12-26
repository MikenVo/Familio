"""Parent-facing prompts in the child dashboard's local preview."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QFrame, QLineEdit, QPushButton

from ..resources import current_theme, stylesheet
from ..components.dashboard import label


class ParentAccessDialog(QDialog):
    def __init__(self, access, parent):
        super().__init__(parent, Qt.Dialog | Qt.FramelessWindowHint)
        self.access = access
        self.setWindowModality(Qt.WindowModal)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setFixedSize(460, 426)
        self.apply_theme(current_theme())
        panel = QFrame(self)
        panel.setObjectName("childAlert")
        panel.setGeometry(self.rect())
        label(panel, "Familio", "brand", 29, 25, 200, 25)
        close = QPushButton("×", panel)
        close.setObjectName("close")
        close.setAccessibleName("Đóng")
        close.setGeometry(403, 23, 30, 30)
        close.clicked.connect(self.reject)
        label(panel, "", "divider", 29, 62, 402, 1)
        self.tag = label(panel, "", "tag", 29, 76, 120, 26, True)
        self.title = label(panel, "", "title", 29, 110, 402, 34)
        self.body = label(panel, "", "body", 29, 152, 402, 68)
        self.body.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.body.setWordWrap(True)
        self.password = QLineEdit(panel)
        self.password.setAccessibleName("Mật khẩu phụ huynh")
        self.password.setPlaceholderText(
            "Nhập mật khẩu phụ huynh" if getattr(access, "is_live", False) else "Mật khẩu thử nghiệm"
        )
        self.password.setGeometry(29, 232, 402, 43)
        self.password.setTextMargins(0, 0, 51, 0)
        self.password.setInputMethodHints(Qt.ImhSensitiveData | Qt.ImhNoPredictiveText)
        self.toggle = QPushButton("Hiện", panel)
        self.toggle.setObjectName("visibility")
        self.toggle.setGeometry(370, 236, 55, 35)
        self.toggle.clicked.connect(self.toggle_visibility)
        self.hint = label(panel, "", "hint", 29, 283, 402, 34)
        self.hint.setWordWrap(True)
        self.hint.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.countdown = label(panel, "", "highlight", 29, 232, 402, 44)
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

    def apply_theme(self, mode: str | None = None):
        self.setStyleSheet(stylesheet("child_alert.qss", mode))

    def start(self, purpose):
        if self.isVisible():
            return
        self.apply_theme(current_theme())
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
        quit_mode = access.purpose == "quit"
        tone, secondary, primary, y = "default", "", "Đóng", 240
        if state == "verifying":
            tag, title, tone = "ĐANG XÁC THỰC", "Đang kiểm tra mật khẩu…", "default"
            body = custom_msg or "Đang kiểm tra mật khẩu của bố mẹ…"
            primary = "Đóng"
        elif form:
            tag = "MẬT KHẨU"
            title = (
                "Xác thực để gỡ cài đặt"
                if uninstall
                else ("Xác thực để thoát Familio" if quit_mode else "Xác thực bố mẹ")
            )
            if quit_mode:
                body = (
                    "Vui lòng nhập mật khẩu của bố mẹ để thoát ứng dụng khay hệ thống."
                    if is_live
                    else "Vui lòng nhập mật khẩu thử nghiệm để thoát ứng dụng."
                )
            else:
                body = (
                    "Vui lòng nhập mật khẩu của bố mẹ để tiếp tục."
                    if is_live
                    else "Vui lòng nhập mật khẩu thử nghiệm."
                )
            secondary = "Hủy"
            primary = "Tiếp tục" if uninstall else ("Xác nhận thoát" if quit_mode else "Xác nhận")
            y = 330
            if state == "wrong":
                title, tone, primary = "Mật khẩu chưa đúng", "danger", "Thử lại"
                body = custom_msg or "Vui lòng kiểm tra lại mật khẩu."
            self.hint.setText(f"Mật khẩu có ít nhất {access.minimum} ký tự. Còn {access.attempts_left} lần thử.")
        elif locked:
            tag, title, tone = "VUI LÒNG CHỜ", "Tạm khóa xác thực", "warning"
            body = custom_msg or "Đã nhập sai 5 lần. Vui lòng thử lại sau thời gian bên dưới."
            minutes, seconds = divmod(access.seconds_left, 60)
            self.countdown.setText(f"{minutes:02}:{seconds:02}")
            primary, y = "Quay lại", 294
        elif state == "authenticated":
            tag, title, tone = "ĐÃ XÁC THỰC", "Xác thực thành công", "success"
            body = (
                custom_msg or "Đã xác thực thành công."
                if is_live
                else "Đã xác thực trong chế độ xem thử. Các cài đặt bảo vệ vẫn được giữ nguyên."
            )
        elif state == "confirm":
            tag, title, tone = "XÁC NHẬN", "Gỡ cài đặt Familio?", "warning"
            body = (
                "Nếu xác nhận gỡ cài đặt, thông báo sẽ được gửi tới bố mẹ và cài đặt mạng sẽ được khôi phục về mặc định."
                if is_live
                else "Nếu gỡ thật, thiết bị sẽ không còn được Familio quản lý. Đây chỉ là chế độ xem thử."
            )
            secondary, primary, y = "Hủy", "Gỡ cài đặt", 240
        elif state == "success":
            tag, title, tone = "HOÀN TẤT", ("Đã xác nhận gỡ cài đặt" if is_live else "Đã mô phỏng gỡ cài đặt"), "success"
            body = (
                custom_msg or "Đã xác nhận gỡ cài đặt và khôi phục cài đặt mạng."
                if is_live
                else "Thao tác hoàn tất. Familio vẫn được cài đặt trên thiết bị này."
            )
        elif state == "cancelled":
            tag, title = "ĐÃ HỦY", "Đã hủy gỡ cài đặt"
            body = "Familio vẫn được giữ nguyên trên thiết bị."
        elif state == "failure":
            tag, title, tone = "CÓ LỖI XẢY RA", "Chưa thể gỡ cài đặt", "danger"
            body = (
                custom_msg or "Không thể hoàn tất yêu cầu lúc này. Vui lòng thử lại sau."
                if is_live
                else "Không thể hoàn tất thao tác. Vui lòng thử lại."
            )
            secondary, primary = "Đóng", "Thử lại"
        elif state == "offline":
            tag, title, tone = "TẠM NGẮT KẾT NỐI", "Chưa thể xác thực", "danger"
            body = custom_msg or "Không thể kết nối lúc này. Vui lòng thử lại sau."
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
        self.secondary.setGeometry(29, y, 197, 40)
        self.primary.setText(primary)
        self.primary.setGeometry(236 if secondary else 29, y, 195 if secondary else 402, 40)
        self.primary.setEnabled(state != "verifying")
        if form:
            self.password.setFocus()
        elif state == "confirm":
            self.secondary.setFocus()
