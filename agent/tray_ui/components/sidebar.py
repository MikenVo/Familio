from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget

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
        self.setFixedWidth(224)
        self.setMinimumHeight(560)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Expanding)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 22, 16, 20)
        outer.setSpacing(10)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(8, 0, 8, 8)
        brand_row.setSpacing(10)
        brand_row.addWidget(Picture(self, "brandIcon", 0, 0, 32))
        logo = QLabel("Familio")
        logo.setObjectName("logo")
        brand_row.addWidget(logo, 1)
        outer.addLayout(brand_row)

        cap = QLabel("KHÔNG GIAN CỦA EM")
        cap.setObjectName("caption")
        cap.setContentsMargins(8, 6, 8, 4)
        outer.addWidget(cap)

        entries = (
            ("home", "Trang chủ"), ("activity", "Hoạt động của em"),
            ("calendar", "Lịch sử dụng"), ("time", "Ngân sách thời gian"),
            ("bell", "Thông báo"), ("history", "Lịch sử thay đổi"),
            ("settings", "Cài đặt"),
        )
        self.buttons = {}
        self.icons = {}
        self.client = client

        rows = QVBoxLayout()
        rows.setContentsMargins(0, 0, 0, 0)
        rows.setSpacing(4)
        active_assets = {"home": "home", "calendar": "calendar_active", "time": "time_active"}
        for asset, title in entries:
            row = QWidget()
            row.setFixedSize(192, 40)
            rows.addWidget(row)
            btn = BudgetToggle(title, row) if asset == "time" else QPushButton(title, row)
            btn.setObjectName("nav")
            btn.setGeometry(row.rect())
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            self.buttons[asset] = btn
            if asset == "bell":
                self.badge = label(row, "", "today", 156, 9, 26, 22, True)
                self.badge.setAttribute(Qt.WA_TransparentForMouseEvents)
                client.notices_changed.connect(self.update_badge)
                client.state_changed.connect(self.update_badge)
                self.update_badge()
            if asset == "time":
                self._add_submenu(rows)
                btn.toggled.connect(self.submenu.setVisible)
            else:
                btn.clicked.connect(lambda checked, key=asset: self.navigate.emit(key))
            idle = Picture(row, "home_idle" if asset == "home" else asset, 16, 11, 18)
            active = Picture(row, active_assets.get(asset, asset), 16, 11, 18,
                             selected=asset not in active_assets)
            self.icons[asset] = idle, active
        outer.addLayout(rows)
        outer.addStretch(1)
        self.select("home")

        div = QFrame()
        div.setObjectName("divider")
        div.setFixedHeight(1)
        outer.addWidget(div)

        f1 = QLabel("Một ngày thật cân bằng ✨")
        f1.setObjectName("unit")
        f1.setContentsMargins(8, 4, 8, 0)
        f2 = QLabel("Familio luôn ở cùng em")
        f2.setObjectName("footnote")
        f2.setContentsMargins(8, 0, 8, 0)
        outer.addWidget(f1)
        outer.addWidget(f2)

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
            btn = QPushButton(title, self.submenu)
            btn.setObjectName("subNav")
            btn.setGeometry(32, index * 40, 160, 38)
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda checked, key=page: self.navigate.emit(key))
            self.children_by_page[page] = btn
        self.submenu.hide()

    def select(self, page):
        in_budget = page in self.children_by_page
        key = "time" if in_budget else page
        for asset, btn in self.buttons.items():
            btn.setChecked(asset == key)
        for child, btn in self.children_by_page.items():
            btn.setChecked(child == page)
        toggle = self.buttons["time"]
        toggle.setProperty("active", in_budget)
        toggle.style().unpolish(toggle)
        toggle.style().polish(toggle)
        toggle.update()
        for asset, (idle, active) in self.icons.items():
            idle.setVisible(asset != key)
            active.setVisible(asset == key)
