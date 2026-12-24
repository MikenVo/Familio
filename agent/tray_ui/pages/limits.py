"""Read-only responsive quota and category views for the child dashboard."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ..components.dashboard import Card, Picture
from ..formatting import duration


def _mk_lbl(text: str, role: str, *, center: bool = False) -> QLabel:
    lbl = QLabel(text)
    lbl.setTextFormat(Qt.PlainText)
    lbl.setObjectName(role)
    if center:
        lbl.setAlignment(Qt.AlignCenter)
    return lbl


class ReadOnlyPage(QWidget):
    denied = Signal()

    def __init__(self, client, title, subtitle, locked=True):
        super().__init__()
        self.client = client
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.body_layout = QVBoxLayout(self)
        self.body_layout.setContentsMargins(32, 24, 32, 24)
        self.body_layout.setSpacing(16)

        head = QHBoxLayout()
        t_col = QVBoxLayout()
        t_col.setSpacing(4)
        t_col.addWidget(_mk_lbl(title, "welcome"))
        sub_lbl = _mk_lbl(subtitle, "subtitle")
        sub_lbl.setWordWrap(True)
        t_col.addWidget(sub_lbl)
        head.addLayout(t_col, 1)
        head.addWidget(self.make_badge(locked), 0, Qt.AlignTop)
        self.body_layout.addLayout(head)

    def make_badge(self, locked=True) -> QPushButton:
        btn = QPushButton("     Chỉ xem" if locked else "Chỉ xem")
        btn.setObjectName("readOnly")
        btn.setFixedSize(84 if locked else 66, 26)
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(self.denied.emit)
        if locked:
            Picture(btn, "lock", 10, 7, 12)
        return btn

    def make_card(self, min_h: int = 110) -> Card:
        c = Card("", 180, min_h)
        c.pressed.connect(self.denied.emit)
        return c


class QuotaPage(ReadOnlyPage):
    def __init__(self, client):
        super().__init__(client, "Hạn mức hằng ngày", "Theo dõi thời gian được dùng của em hôm nay.")
        self.values = []
        top_row = QHBoxLayout()
        top_row.setSpacing(16)
        for i, (name, hint) in enumerate((
            ("TỔNG HẠN MỨC", "Thời gian được dùng"),
            ("ĐÃ SỬ DỤNG", ""),
            ("CÒN LẠI", "Hãy dùng thật cân bằng"),
        )):
            c = self.make_card(116)
            lay = QVBoxLayout(c)
            lay.setContentsMargins(20, 14, 20, 14)
            lay.setSpacing(6)
            lay.addWidget(_mk_lbl(name, "smallBold"))
            val = _mk_lbl("", "quotaLeft" if i == 2 else "total")
            lay.addWidget(val)
            self.values.append(val)
            hint_lbl = _mk_lbl(hint, "summary")
            lay.addWidget(hint_lbl)
            if i == 1:
                self.percent = hint_lbl
            top_row.addWidget(c, 1)
        self.body_layout.addLayout(top_row)

        today_card = self.make_card(140)
        td_lay = QVBoxLayout(today_card)
        td_lay.setContentsMargins(24, 18, 24, 18)
        td_lay.setSpacing(10)
        td_head = QHBoxLayout()
        td_head.addWidget(_mk_lbl("Tiến độ hôm nay", "heading"), 1)
        self.ratio = _mk_lbl("", "ratio")
        td_head.addWidget(self.ratio)
        td_lay.addLayout(td_head)

        self.bar = QProgressBar()
        self.bar.setFixedHeight(8)
        self.bar.setTextVisible(False)
        td_lay.addWidget(self.bar)

        td_row = QHBoxLayout()
        self.used = _mk_lbl("", "detail")
        self.left = _mk_lbl("", "detail")
        td_row.addWidget(self.used, 1)
        td_row.addWidget(self.left)
        td_lay.addLayout(td_row)
        td_lay.addWidget(_mk_lbl("Hạn mức được phụ huynh thiết lập và chỉ có thể xem.", "detail"))
        self.body_layout.addWidget(today_card)

        self.week = self.make_card(176)
        wk_lay = QVBoxLayout(self.week)
        wk_lay.setContentsMargins(24, 18, 24, 18)
        wk_lay.setSpacing(12)
        wk_head = QHBoxLayout()
        wk_head.addWidget(_mk_lbl("Hạn mức trong tuần", "heading"), 1)
        wk_head.addWidget(self.make_badge(True))
        wk_lay.addLayout(wk_head)

        self.week_labels = []
        for title_txt, days_txt, seconds in (
            ("Ngày trong tuần", "Thứ Hai – Thứ Sáu", client.sample.quota),
            ("Cuối tuần", "Thứ Bảy – Chủ Nhật", client.sample.weekend),
        ):
            div = QFrame()
            div.setObjectName("divider")
            div.setFixedHeight(1)
            wk_lay.addWidget(div)
            r = QHBoxLayout()
            col = QVBoxLayout()
            col.setSpacing(2)
            col.addWidget(_mk_lbl(title_txt, "rowTitle"))
            col.addWidget(_mk_lbl(days_txt, "detail"))
            r.addLayout(col, 1)
            val = _mk_lbl(duration(seconds) + " / ngày", "heading")
            self.week_labels.append(val)
            r.addWidget(val)
            wk_lay.addLayout(r)
        self.body_layout.addWidget(self.week)
        self.body_layout.addStretch(1)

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
        super().__init__(
            client,
            "Ngân sách thời gian",
            "Hạn mức riêng cho các ứng dụng và danh mục của em.",
            False,
        )
        self.rows = []
        self._row_keys = None
        self.cards_container = QVBoxLayout()
        self.cards_container.setSpacing(14)
        self.body_layout.addLayout(self.cards_container)

        self.empty_hint = _mk_lbl("Chưa có hạn mức danh mục nào được thiết lập.", "subtitle")
        self.empty_hint.hide()
        self.body_layout.addWidget(self.empty_hint)
        self.body_layout.addWidget(_mk_lbl("Ngân sách danh mục không làm tăng hạn mức thiết bị hằng ngày.", "summary"))
        self.body_layout.addStretch(1)

        client.changed.connect(self.refresh)
        self.refresh()

    def _rebuild_rows(self, budgets):
        for card_w, *_ in self.rows:
            self.cards_container.removeWidget(card_w)
            card_w.hide()
            card_w.deleteLater()
        self.rows = []
        self._row_keys = tuple((b.name, b.asset, b.kind) for b in budgets)
        self.empty_hint.setVisible(not budgets)
        for budget in budgets:
            c = self.make_card(136)
            lay = QVBoxLayout(c)
            lay.setContentsMargins(20, 16, 20, 16)
            lay.setSpacing(10)

            top = QHBoxLayout()
            tile = _mk_lbl("", "tile")
            tile.setFixedSize(40, 40)
            Picture(tile, budget.asset, 10, 10, 20)
            top.addWidget(tile)
            txt = QVBoxLayout()
            txt.setSpacing(2)
            txt.addWidget(_mk_lbl(budget.name, "heading"))
            txt.addWidget(_mk_lbl(budget.kind, "summary"))
            top.addLayout(txt, 1)
            badge = _mk_lbl("", "state", center=True)
            badge.setFixedSize(102, 25)
            top.addWidget(badge)
            lay.addLayout(top)

            stats = QHBoxLayout()
            fields = []
            for j, title_txt in enumerate(("Được cấp", "Đã dùng", "Còn lại")):
                scol = QVBoxLayout()
                scol.setSpacing(2)
                scol.addWidget(_mk_lbl(title_txt, "summary"))
                val = _mk_lbl("", "budgetLeft" if j == 2 else "rowTitle")
                scol.addWidget(val)
                fields.append(val)
                stats.addLayout(scol, 1)
            lay.addLayout(stats)

            bar = QProgressBar()
            bar.setFixedHeight(8)
            bar.setTextVisible(False)
            lay.addWidget(bar)

            self.cards_container.addWidget(c)
            self.rows.append((c, badge, fields, bar))

    def refresh(self):
        budgets = self.client.budgets
        keys = tuple((b.name, b.asset, b.kind) for b in budgets)
        if keys != self._row_keys:
            self._rebuild_rows(budgets)
        for budget, (card_w, badge, fields, bar) in zip(budgets, self.rows):
            state = budget.state
            unlimited = budget.total is None
            badge_text = "Không giới hạn" if unlimited else {"normal": "Chỉ xem", "warning": "Sắp hết", "empty": "Đã hết"}[state]
            if card_w.property("status") != state or badge.text() != badge_text:
                card_w.setProperty("status", state)
                badge.setText(badge_text)
                for widget in card_w.findChildren(QWidget):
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
                rem_text = (
                    "0 phút"
                    if budget.remaining <= 0
                    else (duration(budget.remaining) if budget.remaining < 60 else duration(budget.remaining + 59))
                )
                fields[2].setText(rem_text)
                bar.setRange(0, max(1, budget.total))
                bar.setValue(min(budget.used, budget.total))
