from PySide6.QtCore import Qt
from PySide6.QtWidgets import QPushButton, QWidget

from ..components.dashboard import label
from ..dialogs.enrollment import EnrollmentDialog
from ..dialogs.parent_access import ParentAccessDialog
from ..resources import stylesheet
from .records import card


class SettingsPage(QWidget):
    def __init__(self, client):
        super().__init__()
        self.setObjectName("settingsPage")
        self.setFixedSize(736, 680)
        self.setStyleSheet(stylesheet("settings.qss"))
        self.client = client
        self.dialog = ParentAccessDialog(client.parent_access, self)
        self.enroll_dialog = EnrollmentDialog(
            self,
            is_demo=not getattr(client, "is_live", False),
            live_client=client if getattr(client, "is_live", False) else None,
        )
        self.enroll_dialog.enrolled.connect(self._on_enrolled)

        label(self, "Cài đặt", "welcome", 32, 27, 610, 34)
        label(self, "Thông tin thiết bị và các chức năng quản lý của gia đình.", "subtitle", 32, 61, 648, 22)

        device = card(self, "Thông tin thiết bị", 32, 112, 672, 248)
        sample = client.sample
        values = (("Tên thiết bị", sample.device), ("Hệ điều hành", sample.system),
                  ("Phiên bản Familio", sample.version), ("Kết nối Agent", ""),
                  ("Đồng bộ gần nhất", ""), ("Phiên bản chính sách", getattr(client, "policy_version", sample.policy_version)))
        fields = []
        for index, (title, value) in enumerate(values):
            x = 24 + 326 * (index % 2)
            y = 55 + 62 * (index // 2)
            label(device, title, "detail", x, y, 294, 20)
            fields.append(label(device, value, "rowTitle", x, y + 20, 294, 24))
        self.device_field = fields[0]
        self.connection, self.last_sync, self.policy_field = fields[3:6]

        self.sync_button = QPushButton("Đồng bộ ngay", device)
        self.sync_button.setObjectName("authenticate")
        self.sync_button.setCursor(Qt.PointingHandCursor)
        self.sync_button.setGeometry(526, 12, 122, 32)
        self.sync_button.clicked.connect(self._trigger_sync)

        client.state_changed.connect(self.refresh)
        if hasattr(client, "sync_status_changed"):
            client.sync_status_changed.connect(self._on_sync_status)
        self.refresh()

        manage = card(self, "Quản lý được bảo vệ", 32, 378, 672, 238)
        label(manage, "Những thay đổi này cần mật khẩu hoặc mã ghép đôi từ phụ huynh.", "detail", 24, 42, 620, 20)
        label(manage, "Ghép đôi thiết bị", "rowTitle", 24, 72, 400, 22)
        label(manage, "Kích hoạt thiết bị với mã ghép đôi 8 ký tự từ phụ huynh.", "detail", 24, 93, 435, 20)
        label(manage, "Cài đặt quản lý", "rowTitle", 24, 128, 400, 22)
        label(manage, "Xác thực để truy cập các tùy chọn bảo vệ thiết bị.", "detail", 24, 149, 435, 20)
        label(manage, "Gỡ cài đặt Familio", "rowTitle", 24, 182, 400, 22)
        label(manage, "Cần xác thực phụ huynh trước khi tiếp tục.", "detail", 24, 203, 435, 20)

        self.enroll = QPushButton("Ghép đôi thiết bị", manage)
        self.enroll.setObjectName("authenticate")
        self.enroll.setCursor(Qt.PointingHandCursor)
        self.enroll.setGeometry(478, 72, 170, 38)
        self.enroll.clicked.connect(self.open_enrollment)

        self.authenticate = QPushButton("Xác thực phụ huynh", manage)
        self.authenticate.setObjectName("authenticate")
        self.authenticate.setCursor(Qt.PointingHandCursor)
        self.authenticate.setGeometry(478, 126, 170, 38)
        self.authenticate.clicked.connect(lambda: self.dialog.start("manage"))

        self.uninstall = QPushButton("Gỡ cài đặt Familio", manage)
        self.uninstall.setObjectName("uninstall")
        self.uninstall.setCursor(Qt.PointingHandCursor)
        self.uninstall.setGeometry(478, 180, 170, 38)
        self.uninstall.clicked.connect(lambda: self.dialog.start("uninstall"))

        footer_text = (
            "Đang kết nối trực tiếp tới dịch vụ bảo vệ Familio Agent (Hợp đồng IPC V2)."
            if getattr(client, "is_live", False)
            else "Bản mô phỏng · Chỉ dùng mật khẩu thử nghiệm. Thiết bị không bị thay đổi."
        )
        self.footer = label(self, footer_text, "summary", 32, 628, 660, 22)

    def _trigger_sync(self):
        if hasattr(self.client, "force_sync"):
            self.client.force_sync()

    def _on_sync_status(self, message: str):
        self.footer.setText(message)

    def _on_enrolled(self, result):
        dev_id = result.get("device_id", "—") if isinstance(result, dict) else "—"
        self.footer.setText(f"Đã ghép đôi thiết bị thành công ({dev_id}).")

    def open_enrollment(self):
        self.enroll_dialog.open()

    def refresh(self):
        connected = self.client.connected
        unpaired = bool(getattr(self.client, "is_live", False) and not getattr(self.client, "paired", True))
        self.device_field.setText(
            str(getattr(self.client, "device_display_name", "") or self.client.sample.device)
        )
        self.connection.setText("●  Đã kết nối" if connected else "●  Mất kết nối")
        self.connection.setStyleSheet("color: #15803d;" if connected else "color: #c2410c;")
        self.last_sync.setText("Chưa ghép đôi" if unpaired else self.client.last_sync.strftime("%d/%m/%Y · %H:%M:%S"))
        self.policy_field.setText(
            "—" if unpaired else getattr(self.client, "policy_version", self.client.sample.policy_version)
        )
        self.sync_button.setEnabled(connected and not unpaired)

    def hideEvent(self, event):
        if self.dialog.isVisible():
            self.dialog.reject()
        if self.enroll_dialog.isVisible():
            self.enroll_dialog.reject()
        super().hideEvent(event)
