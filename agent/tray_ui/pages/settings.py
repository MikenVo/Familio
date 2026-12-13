from PySide6.QtWidgets import QPushButton, QWidget

from ..resources import stylesheet
from ..components.dashboard import label
from ..dialogs.parent_access import ParentAccessDialog
from .records import card


class SettingsPage(QWidget):
    def __init__(self, client):
        super().__init__()
        self.setObjectName("settingsPage")
        self.setFixedSize(736, 680)
        self.setStyleSheet(stylesheet("settings.qss"))
        self.client = client
        self.dialog = ParentAccessDialog(client.parent_access, self)
        label(self, "Cài đặt", "welcome", 32, 27, 610, 34)
        label(self, "Thông tin thiết bị và các chức năng quản lý của gia đình.", "subtitle", 32, 61, 648, 22)
        device = card(self, "Thông tin thiết bị", 32, 112, 672, 248)
        sample = client.sample
        values = (("Tên thiết bị", sample.device), ("Hệ điều hành", sample.system),
                  ("Phiên bản Familio", sample.version), ("Kết nối Agent", ""),
                  ("Đồng bộ gần nhất", ""), ("Phiên bản chính sách", sample.policy_version))
        fields = []
        for index, (title, value) in enumerate(values):
            x = 24 + 326 * (index % 2)
            y = 55 + 62 * (index // 2)
            label(device, title, "detail", x, y, 294, 20)
            fields.append(label(device, value, "rowTitle", x, y + 20, 294, 24))
        self.connection, self.last_sync = fields[3:5]
        client.state_changed.connect(self.refresh)
        self.refresh()

        manage = card(self, "Quản lý được bảo vệ", 32, 378, 672, 235)
        label(manage, "Những thay đổi này cần mật khẩu phụ huynh.", "detail", 24, 45, 620, 22)
        label(manage, "Cài đặt quản lý", "rowTitle", 24, 87, 400, 22)
        label(manage, "Xác thực để truy cập các tùy chọn bảo vệ thiết bị.", "detail", 24, 108, 435, 22)
        label(manage, "Gỡ cài đặt Familio", "rowTitle", 24, 156, 400, 22)
        label(manage, "Cần xác thực phụ huynh trước khi tiếp tục.", "detail", 24, 177, 435, 22)
        self.authenticate = QPushButton("Xác thực phụ huynh", manage)
        self.authenticate.setObjectName("authenticate")
        self.authenticate.setGeometry(478, 85, 170, 40)
        self.authenticate.clicked.connect(lambda: self.dialog.start("manage"))
        self.uninstall = QPushButton("Gỡ cài đặt Familio", manage)
        self.uninstall.setObjectName("uninstall")
        self.uninstall.setGeometry(478, 155, 170, 40)
        self.uninstall.clicked.connect(lambda: self.dialog.start("uninstall"))
        label(self, "Bản mô phỏng · Chỉ dùng mật khẩu thử nghiệm. Thiết bị không bị thay đổi.",
              "summary", 32, 628, 660, 22)

    def refresh(self):
        connected = self.client.connected
        self.connection.setText("●  Đã kết nối" if connected else "●  Mất kết nối")
        self.connection.setStyleSheet("color: #15803d;" if connected else "color: #c2410c;")
        self.last_sync.setText(self.client.last_sync.strftime("%d/%m/%Y · %H:%M:%S"))

    def hideEvent(self, event):
        if self.dialog.isVisible():
            self.dialog.reject()
        super().hideEvent(event)
