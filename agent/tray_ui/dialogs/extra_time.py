from PySide6.QtWidgets import QDialog, QDialogButtonBox, QFormLayout, QLineEdit, QSpinBox


class ExtraTimeDialog(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Xin thêm giờ")
        self.setMinimumWidth(365)
        self.minutes = QSpinBox()
        self.minutes.setRange(5, 120)
        self.minutes.setValue(15)
        self.reason = QLineEdit()
        self.reason.setMaxLength(200)
        self.reason.setPlaceholderText("Tối đa 200 ký tự")
        buttons = QDialogButtonBox()
        buttons.addButton("Gửi yêu cầu", QDialogButtonBox.ButtonRole.AcceptRole)
        buttons.addButton("Hủy", QDialogButtonBox.ButtonRole.RejectRole)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QFormLayout(self)
        layout.addRow("Số phút", self.minutes)
        layout.addRow("Lý do", self.reason)
        layout.addRow(buttons)

    def request_payload(self):
        return {"requested_minutes": self.minutes.value(), "reason": self.reason.text().strip()}
