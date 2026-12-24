"""Read-only quota and category views for the child dashboard."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QProgressBar, QPushButton, QWidget

from ..components.dashboard import Card, Picture, label
from ..formatting import duration


def progress(parent, y):
    bar = QProgressBar(parent)
    bar.setGeometry(24, y, 624, 8)
    bar.setTextVisible(False)
    return bar


class ReadOnlyPage(QWidget):
    denied = Signal()

    def __init__(self, client, title, subtitle, locked=True):
        super().__init__()
        self.client = client
        self.setFixedSize(736, 680)
        label(self, title, "welcome", 32, 27, 564, 34)
        label(self, subtitle, "subtitle", 32, 61, 600, 22)
        self.badge(self, 626 if locked else 636, 34, locked)

    def badge(self, parent, x, y, locked=True):
        button = QPushButton("     Chỉ xem" if locked else "Chỉ xem", parent)
        button.setObjectName("readOnly")
        button.setGeometry(x, y, 78 if locked else 60, 25)
        button.clicked.connect(self.denied.emit)
        if locked:
            Picture(button, "lock", 10, 6, 12)

    def card(self, x, y, width, height, title=""):
        card = Card(title, width, height)
        card.setParent(self)
        card.move(x, y)
        card.pressed.connect(self.denied.emit)
        return card


class QuotaPage(ReadOnlyPage):
    def __init__(self, client):
        super().__init__(client, "Hạn mức hằng ngày", "Theo dõi thời gian được dùng của em hôm nay.")
        self.values = []
        for i, (name, hint) in enumerate((
            ("TỔNG HẠN MỨC", "Thời gian được dùng"),
            ("ĐÃ SỬ DỤNG", ""), ("CÒN LẠI", "Hãy dùng thật cân bằng"),
        )):
            card = self.card(32 + i * 232, 112, 208, 122)
            label(card, name, "smallBold", 20, 14, 175, 20)
            self.values.append(label(card, "", "quotaLeft" if i == 2 else "total", 20, 40, 184, 34))
            hint_label = label(card, hint, "summary", 20, 78, 180, 20)
            if i == 1:
                self.percent = hint_label
        today = self.card(32, 250, 672, 148, "Tiến độ hôm nay")
        self.ratio = label(today, "", "ratio", 392, 18, 224, 22)
        self.ratio.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.bar = progress(today, 62)
        self.used = label(today, "", "detail", 24, 79, 276, 20)
        self.left = label(today, "", "detail", 496, 79, 170, 20)
        label(today, "Hạn mức được phụ huynh thiết lập và chỉ có thể xem.", "detail", 24, 112, 620, 20)
        self.week = self.card(32, 414, 672, 190, "Hạn mức trong tuần")
        self.badge(self.week, 574, 16)
        self.week_labels = []
        for y, title, days, seconds in (
            (55, "Ngày trong tuần", "Thứ Hai – Thứ Sáu", client.sample.quota),
            (124, "Cuối tuần", "Thứ Bảy – Chủ Nhật", client.sample.weekend),
        ):
            label(self.week, "", "divider", 24, y, 624, 1)
            label(self.week, title, "rowTitle", 24, y + 14, 270, 22)
            label(self.week, days, "detail", 24, y + 37, 270, 20)
            self.week_labels.append(label(self.week, duration(seconds) + " / ngày", "heading", 506, y + 24, 162, 22))
        client.changed.connect(self.refresh)
        client.state_changed.connect(self.refresh)
        self.refresh()

    def refresh(self):
        c = self.client
        unpaired = bool(getattr(c, "is_live", False) and not getattr(c, "paired", True))
        if unpaired or (getattr(c, "is_live", False) and c.quota <= 0 and not getattr(c, "has_policy", False)):
            for field in self.values:
                field.setText("--")
            self.percent.setText("Chưa có hạn mức")
            self.ratio.setText("-- / --")
            self.bar.setRange(0, 1)
            self.bar.setValue(0)
            self.used.setText("Chưa có dữ liệu")
            self.left.setText("Chưa thiết lập")
            if len(self.week_labels) == 2:
                self.week_labels[0].setText("Chưa thiết lập")
                self.week_labels[1].setText("Chưa thiết lập")
            return
        total, used, left = duration(c.quota), duration(c.used), duration(c.remaining_minutes * 60)
        for field, value in zip(self.values, (total, used, left)):
            field.setText(value)
        self.percent.setText(f"{100 * c.used / max(1, c.quota):.1f}% hạn mức".replace(".", ","))
        self.ratio.setText(f"{used} / {total}")
        self.bar.setRange(0, max(1, c.quota))
        self.bar.setValue(c.used)
        self.used.setText(f"Đã dùng {used}")
        self.left.setText(f"Còn {left}")
        wd_sec = getattr(c, "weekday_quota_sec", 0) or c.sample.quota
        we_sec = getattr(c, "weekend_quota_sec", 0) or c.sample.weekend
        if len(self.week_labels) == 2:
            self.week_labels[0].setText(duration(wd_sec) + " / ngày" if wd_sec else "Chưa thiết lập")
            self.week_labels[1].setText(duration(we_sec) + " / ngày" if we_sec else "Chưa thiết lập")


class BudgetPage(ReadOnlyPage):
    def __init__(self, client):
        super().__init__(client, "Ngân sách thời gian",
                         "Hạn mức riêng cho các ứng dụng và danh mục của em.", False)
        self.rows = []
        self._row_keys = None
        self.empty_hint = label(
            self,
            "Chưa có hạn mức danh mục nào được thiết lập.",
            "subtitle",
            32,
            130,
            672,
            28,
        )
        self.empty_hint.hide()
        label(self, "Ngân sách danh mục không làm tăng hạn mức thiết bị hằng ngày.",
              "summary", 32, 606, 660, 24)
        client.changed.connect(self.refresh)
        self.refresh()

    def _rebuild_rows(self, budgets):
        for card, *_ in self.rows:
            card.hide()
            card.deleteLater()
        self.rows = []
        self._row_keys = tuple((b.name, b.asset, b.kind) for b in budgets)
        self.empty_hint.setVisible(not budgets)
        for i, budget in enumerate(budgets[:3]):
            card = self.card(32, 112 + i * 161, 672, 145)
            tile = label(card, "", "tile", 20, 20, 40, 40)
            Picture(tile, budget.asset, 10, 10, 20)
            label(card, budget.name, "heading", 72, 17, 390, 23)
            label(card, budget.kind, "summary", 72, 40, 390, 20)
            badge = label(card, "", "state", 554, 21, 94, 25, True)
            fields = []
            for j, title in enumerate(("Được cấp", "Đã dùng", "Còn lại")):
                x = 24 + 168 * j
                label(card, title, "summary", x, 69, 160, 20)
                fields.append(label(card, "", "rowTitle", x, 88, 166, 22))
            fields[2].setObjectName("budgetLeft")
            bar = progress(card, 124)
            card.show()
            self.rows.append((card, badge, fields, bar))

    def refresh(self):
        budgets = self.client.budgets
        keys = tuple((b.name, b.asset, b.kind) for b in budgets)
        if keys != self._row_keys:
            self._rebuild_rows(budgets)
        for budget, (card, badge, fields, bar) in zip(budgets, self.rows):
            state = budget.state
            unlimited = budget.total is None
            badge_text = "Không giới hạn" if unlimited else {"normal": "Chỉ xem", "warning": "Sắp hết", "empty": "Đã hết"}[state]
            if card.property("status") != state or badge.text() != badge_text:
                card.setProperty("status", state)
                badge.setText(badge_text)
                for widget in card.findChildren(QWidget):
                    widget.style().unpolish(widget)
                    widget.style().polish(widget)
            if unlimited:
                fields[0].setText("Không giới hạn")
                fields[1].setText(duration(budget.used))
                fields[2].setText("Không giới hạn")
                bar.setRange(0, 1)
                bar.setValue(0)
            else:
                fields[0].setText(duration(budget.total))
                fields[1].setText(duration(budget.used))
                fields[2].setText(duration(budget.remaining + 59))
                bar.setRange(0, max(1, budget.total))
                bar.setValue(min(budget.used, budget.total))
