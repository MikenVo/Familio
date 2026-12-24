from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ..components.dashboard import Card
from ..dialogs.enrollment import EnrollmentDialog
from ..dialogs.parent_access import ParentAccessDialog
from ..resources import current_theme, stylesheet


def _lbl(text: str, role: str) -> QLabel:
    w = QLabel(text)
    w.setTextFormat(Qt.PlainText)
    w.setObjectName(role)
    w.setWordWrap(True)
    return w


class SettingsPage(QWidget):
    theme_changed = Signal(str)

    def __init__(self, client):
        super().__init__()
        self.setObjectName("settingsPage")
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.apply_theme(current_theme())
        self.client = client
        self.dialog = ParentAccessDialog(client.parent_access, self)
        self.enroll_dialog = EnrollmentDialog(
            self,
            is_demo=not getattr(client, "is_live", False),
            live_client=client if getattr(client, "is_live", False) else None,
        )
        self.enroll_dialog.enrolled.connect(self._on_enrolled)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(32, 24, 32, 24)
        outer.setSpacing(16)

        outer.addWidget(_lbl("Cài đặt", "welcome"))
        outer.addWidget(_lbl("Thông tin thiết bị, giao diện và quản lý gia đình.", "subtitle"))

        # Card 1: Thông tin thiết bị
        dev_card = Card("", 500, 190)
        d_lay = QVBoxLayout(dev_card)
        d_lay.setContentsMargins(24, 18, 24, 18)
        d_lay.setSpacing(12)
        d_head = QHBoxLayout()
        d_head.addWidget(_lbl("Thông tin thiết bị", "heading"), 1)
        self.sync_button = QPushButton("Đồng bộ ngay")
        self.sync_button.setObjectName("authenticate")
        self.sync_button.setFixedSize(128, 34)
        self.sync_button.setCursor(Qt.PointingHandCursor)
        self.sync_button.clicked.connect(self._trigger_sync)
        d_head.addWidget(self.sync_button)
        d_lay.addLayout(d_head)

        sample = client.sample
        values = (
            ("Tên thiết bị", sample.device),
            ("Hệ điều hành", sample.system),
            ("Phiên bản Familio", sample.version),
            ("Kết nối dịch vụ", ""),
            ("Đồng bộ gần nhất", ""),
            ("Phiên bản chính sách", getattr(client, "policy_version", sample.policy_version)),
        )
        info_grid = QGridLayout()
        info_grid.setHorizontalSpacing(24)
        info_grid.setVerticalSpacing(12)
        fields = []
        for idx, (title, value) in enumerate(values):
            cell = QVBoxLayout()
            cell.setSpacing(2)
            cell.addWidget(_lbl(title, "detail"))
            val_lbl = _lbl(value, "rowTitle")
            cell.addWidget(val_lbl)
            info_grid.addLayout(cell, idx // 2, idx % 2)
            fields.append(val_lbl)
        d_lay.addLayout(info_grid)
        outer.addWidget(dev_card)

        self.device_field = fields[0]
        self.os_field = fields[1]
        self.connection, self.last_sync, self.policy_field = fields[3:6]

        # Card 2: Giao diện Sáng / Tối
        theme_card = Card("", 500, 92)
        th_lay = QHBoxLayout(theme_card)
        th_lay.setContentsMargins(24, 16, 24, 16)
        th_lay.setSpacing(12)
        th_text = QVBoxLayout()
        th_text.setSpacing(2)
        th_text.addWidget(_lbl("Giao diện", "heading"))
        th_text.addWidget(_lbl("Chọn chế độ Sáng hoặc Tối dễ nhìn cho mắt.", "detail"))
        th_lay.addLayout(th_text, 1)

        self.light_btn = QPushButton("☀ Sáng")
        self.light_btn.setObjectName("themeBtn")
        self.light_btn.setCursor(Qt.PointingHandCursor)
        self.light_btn.setFixedHeight(34)
        self.light_btn.clicked.connect(lambda: self._select_theme("light"))
        self.dark_btn = QPushButton("🌙 Tối")
        self.dark_btn.setObjectName("themeBtn")
        self.dark_btn.setCursor(Qt.PointingHandCursor)
        self.dark_btn.setFixedHeight(34)
        self.dark_btn.clicked.connect(lambda: self._select_theme("dark"))
        th_lay.addWidget(self.light_btn)
        th_lay.addWidget(self.dark_btn)
        outer.addWidget(theme_card)
        self._sync_theme_buttons(current_theme())

        # Card 3: Quản lý được bảo vệ
        manage_card = Card("", 500, 210)
        m_lay = QVBoxLayout(manage_card)
        m_lay.setContentsMargins(24, 18, 24, 18)
        m_lay.setSpacing(12)
        m_lay.addWidget(_lbl("Quản lý được bảo vệ", "heading"))
        m_lay.addWidget(_lbl("Những thay đổi này cần mật khẩu hoặc mã ghép đôi từ phụ huynh.", "detail"))

        def _add_manage_row(title_txt: str, desc_txt: str, btn_txt: str, obj_name: str, slot):
            row = QHBoxLayout()
            row.setSpacing(12)
            col = QVBoxLayout()
            col.setSpacing(2)
            col.addWidget(_lbl(title_txt, "rowTitle"))
            col.addWidget(_lbl(desc_txt, "detail"))
            row.addLayout(col, 1)
            btn = QPushButton(btn_txt)
            btn.setObjectName(obj_name)
            btn.setFixedSize(172, 36)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(slot)
            row.addWidget(btn)
            m_lay.addLayout(row)
            return btn

        self.enroll = _add_manage_row(
            "Ghép đôi thiết bị",
            "Kích hoạt thiết bị với mã ghép đôi 8 ký tự từ phụ huynh.",
            "Ghép đôi thiết bị",
            "authenticate",
            self.open_enrollment,
        )
        self.authenticate = _add_manage_row(
            "Cài đặt quản lý",
            "Xác thực để truy cập các tùy chọn bảo vệ thiết bị.",
            "Xác thực phụ huynh",
            "authenticate",
            lambda: self.dialog.start("manage"),
        )
        self.uninstall = _add_manage_row(
            "Gỡ cài đặt Familio",
            "Cần xác thực phụ huynh trước khi tiếp tục.",
            "Gỡ cài đặt Familio",
            "uninstall",
            lambda: self.dialog.start("uninstall"),
        )
        outer.addWidget(manage_card)

        footer_text = (
            "Đang kết nối tới dịch vụ bảo vệ Familio."
            if getattr(client, "is_live", False)
            else "Chế độ mô phỏng cục bộ."
        )
        self.footer = _lbl(footer_text, "summary")
        outer.addWidget(self.footer)
        outer.addStretch(1)

        client.state_changed.connect(self.refresh)
        if hasattr(client, "sync_status_changed"):
            client.sync_status_changed.connect(self._on_sync_status)
        self.refresh()

    def _select_theme(self, mode: str) -> None:
        self._sync_theme_buttons(mode)
        self.theme_changed.emit(mode)

    def _sync_theme_buttons(self, mode: str) -> None:
        is_dark = str(mode).strip().lower() == "dark"
        self.light_btn.setProperty("active", not is_dark)
        self.dark_btn.setProperty("active", is_dark)
        for btn in (self.light_btn, self.dark_btn):
            btn.style().unpolish(btn)
            btn.style().polish(btn)
            btn.update()

    def apply_theme(self, mode: str) -> None:
        self.setStyleSheet(stylesheet("settings.qss", mode))
        if hasattr(self, "light_btn"):
            self._sync_theme_buttons(mode)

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
        self.os_field.setText(str(self.client.sample.system))
        self.connection.setText("●  Đã kết nối" if connected else "●  Mất kết nối")
        self.connection.setStyleSheet("color: #22c55e;" if connected else "color: #f97316;")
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
