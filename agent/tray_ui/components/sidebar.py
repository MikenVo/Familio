from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QFrame, QPushButton, QVBoxLayout, QWidget

from .dashboard import Picture, label


class BudgetToggle(QPushButton):
    def paintEvent(self, event):
        super().paintEvent(event)
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.Antialiasing)
            color = "#6366f1" if self.property("active") else "#64748b"
            painter.setPen(QPen(QColor(color), 1.5, Qt.SolidLine, Qt.RoundCap))
            painter.translate(self.width() - 14, self.height() / 2)
            if self.isChecked():
                painter.rotate(180)
            painter.drawLine(-4, -2, 0, 2)
            painter.drawLine(0, 2, 4, -2)


class Sidebar(QFrame):
    navigate = Signal(str)

    def __init__(self, client):
        super().__init__()
        self.setObjectName("sidebar")
        self.setFixedSize(224, 680)
        Picture(self, "brandIcon", 24, 24, 32)
        label(self, "Familio", "logo", 64, 24, 140, 32)
        label(self, "KHÔNG GIAN CỦA EM", "caption", 24, 84, 184, 20)
        entries = (
            ("home", "Trang chủ"), ("activity", "Hoạt động của em"),
            ("calendar", "Lịch sử dụng"), ("time", "Ngân sách thời gian"),
            ("bell", "Thông báo"), ("history", "Nhật ký thay đổi"),
            ("settings", "Cài đặt"),
        )
        self.buttons = {}
        self.icons = {}
        self.client = client
        nav = QWidget(self)
        nav.setGeometry(16, 112, 192, 458)
        rows = QVBoxLayout(nav)
        rows.setContentsMargins(0, 0, 0, 0)
        rows.setSpacing(4)
        active_assets = {"home": "home", "calendar": "calendar_active", "time": "time_active"}
        for asset, title in entries:
            row = QWidget()
            row.setFixedSize(192, 40)
            rows.addWidget(row)
            button = BudgetToggle(title, row) if asset == "time" else QPushButton(title, row)
            button.setObjectName("nav")
            button.setGeometry(row.rect())
            button.setCheckable(True)
            self.buttons[asset] = button
            if asset == "bell":
                self.badge = label(row, "", "today", 156, 9, 26, 22, True)
                self.badge.setAttribute(Qt.WA_TransparentForMouseEvents)
                client.notices_changed.connect(self.update_badge)
                client.state_changed.connect(self.update_badge)
                self.update_badge()
            if asset == "time":
                self._add_submenu(rows)
                button.toggled.connect(self.submenu.setVisible)
            else:
                button.clicked.connect(lambda checked, key=asset: self.navigate.emit(key))
            idle = Picture(row, "home_idle" if asset == "home" else asset, 16, 11, 18)
            active = Picture(row, active_assets.get(asset, asset), 16, 11, 18,
                             selected=asset not in active_assets)
            self.icons[asset] = idle, active
        rows.addStretch()
        self.select("home")
        label(self, "", "divider", 24, 586, 176, 1)
        label(self, "Một ngày thật cân bằng ✨", "unit", 24, 604, 195, 20)
        label(self, "Familio luôn ở cùng em", "footnote", 24, 625, 190, 18)

    def update_badge(self):
        count = self.client.unread_count
        self.badge.setText(str(count))
        self.badge.setVisible(count > 0)
        self.buttons["bell"].setAccessibleName(f"Thông báo, {count} chưa đọc")

    def _add_submenu(self, rows):
        self.submenu = QWidget()
        self.submenu.setFixedSize(192, 78)
        rows.addWidget(self.submenu)
        label(self.submenu, "", "divider", 24, 4, 1, 70)
        self.children_by_page = {}
        for index, (page, title) in enumerate((("quota", "Hạn mức hằng ngày"),
                                               ("budget", "Theo danh mục"))):
            button = QPushButton(title, self.submenu)
            button.setObjectName("subNav")
            button.setGeometry(32, index * 40, 160, 38)
            button.setCheckable(True)
            button.clicked.connect(lambda checked, key=page: self.navigate.emit(key))
            self.children_by_page[page] = button
        self.submenu.hide()

    def select(self, page):
        in_budget = page in self.children_by_page
        key = "time" if in_budget else page
        for asset, button in self.buttons.items():
            button.setChecked(asset == key)
        for child, button in self.children_by_page.items():
            button.setChecked(child == page)
        # The chevron follows expansion, while the highlight follows navigation.
        toggle = self.buttons["time"]
        toggle.setProperty("active", in_budget)
        toggle.style().unpolish(toggle)
        toggle.style().polish(toggle)
        toggle.update()
        for asset, (idle, active) in self.icons.items():
            idle.setVisible(asset != key)
            active.setVisible(asset == key)
