from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QBoxLayout, QFrame, QGridLayout, QHBoxLayout, QVBoxLayout, QWidget,
)

from parent_ui.components.widgets import Dropdown, button, label
from parent_ui.api.remote_demo import RequestStatus
from parent_ui.pages.remote import stamp
from parent_ui.resources import ROOT
from parent_ui.components.usage_chart import UsageChart
from parent_ui.services.reports import today
from parent_ui.services.overview import duration


class Panel(QFrame):
    def __init__(self, title, link=None):
        super().__init__(objectName="card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(17, 15, 17, 15)
        self.body.setSpacing(8)
        header = QHBoxLayout()
        header.addWidget(label(title, "section"), 1)
        if link:
            header.addWidget(link)
        self.body.addLayout(header)


def event_row(symbol, title, detail, style):
    row = QHBoxLayout()
    row.addWidget(label(symbol, style))
    lines = QVBoxLayout()
    lines.setSpacing(2)
    lines.addWidget(label(title, "field"))
    lines.addWidget(label(detail, "note"))
    row.addLayout(lines, 1)
    return row


class Overview(QWidget):
    navigate = Signal(int)
    decision = Signal(object, bool)
    control = Signal(str)

    def __init__(self, session, rows):
        super().__init__(objectName="page")
        self.rows = rows
        self.compact = None
        body = QVBoxLayout(self)
        body.setContentsMargins(0, 12, 0, 0)
        body.setSpacing(14)
        full_name = (session.full_name or "").strip() or "Phụ huynh"
        greeting = "Chào chị Lan!" if full_name == "Nguyễn Thị Lan" else f"Chào {full_name}!"
        body.addWidget(label(greeting + " 👋", "title"))
        body.addWidget(label("Cùng theo dõi thói quen số lành mạnh của gia đình nhé."))
        self.tools = QBoxLayout(QBoxLayout.LeftToRight)
        self.selector = Dropdown([row.name for row in rows], text_width=235)
        self.selector.setIconSize(QSize(32, 32))
        self.selector.setAccessibleName("Chọn trẻ")
        self.tools.addWidget(self.selector, 0, Qt.AlignLeft)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(10)
        for caption, style in (("Chế độ tạm nghỉ","outline"),("Khóa ngay","danger")):
            item = button(caption,style)
            item.clicked.connect(lambda _, text=caption:self.control.emit(text))
            self.actions.addWidget(item)
        self.tools.addLayout(self.actions)
        body.addLayout(self.tools)
        self.stats = QGridLayout()
        self.stats.setSpacing(12)
        body.addLayout(self.stats)
        self.values = []
        for i, title in enumerate(("Thiết bị kết nối", "Đã sử dụng", "Thời gian còn lại", "Yêu cầu chờ")):
            box = QFrame(objectName="card")
            layout = QVBoxLayout(box)
            layout.setContentsMargins(16, 14, 16, 14)
            layout.addWidget(label(title, "muted"))
            value = label("", "accentValue" if i == 2 else "value")
            note = label("", "note")
            layout.addWidget(value)
            layout.addWidget(note)
            self.values.append((box, value, note))

        self.panels = QGridLayout()
        self.panels.setSpacing(16)
        body.addLayout(self.panels)
        body.addStretch()
        self.chart = Panel("Sử dụng trong tuần", label("Tuần này", "note"))
        self.chart.body.addWidget(label("Tổng thời gian sử dụng mỗi ngày", "note"))
        self.usage_chart = UsageChart()
        self.bars = self.usage_chart.bars
        self.chart.body.addWidget(self.usage_chart)
        self.today = label("", "caption")
        self.chart.body.addWidget(self.today)
        self.pending = label("", "pending")
        self.request = Panel("Yêu cầu thêm giờ", self.pending)
        self.request_title = label("", "section")
        self.reason = label("")
        self.timestamp = label("Hôm nay · 15:24", "note")
        for widget in (self.request_title, self.reason, self.timestamp):
            self.request.body.addWidget(widget)
        decisions = QHBoxLayout()
        self.decisions = [button("Từ chối", "outline"), button("Đồng ý", "accept")]
        for approve, item in enumerate(self.decisions):
            item.setEnabled(True)
            item.clicked.connect(lambda _, ok=bool(approve):self.decision.emit(self.current_request,ok))
            decisions.addWidget(item)
        self.request.body.addLayout(decisions)
        self.activity = Panel("Hoạt động gần đây", self.link("Xem tất cả →", 7))
        self.recent = label("")
        self.activity.body.addWidget(self.recent)
        self.security = Panel("Sự kiện bảo mật", self.link("Xem tất cả →", 8))
        self.alert = label("")
        self.security.body.addWidget(self.alert)
        self.devices = Panel("Thiết bị kết nối", self.link("Quản lý →", 1))
        self.device_list = QBoxLayout(QBoxLayout.LeftToRight)
        self.devices.body.addLayout(self.device_list)
        self.selector.selected.connect(self.select)
        self.select(0)
        self.reflow(False)

    def link(self, text, index):
        item = button(text, "more")
        item.clicked.connect(lambda: self.navigate.emit(index))
        return item

    def select(self, index):
        row = self.rows[index]
        self.selector.setIcon(QIcon(str(ROOT / "assets/avatar.png")) if index == 0 else QIcon())
        used = row.report.days[today().weekday()]
        waiting = [r for r in row.requests if r.status == RequestStatus.PENDING]
        pending = bool(waiting)
        self.current_request = waiting[0] if waiting else None
        pairs = [(f"{len(row.devices)} thiết bị", "Trong hồ sơ"),
                 (duration(used) if used is not None else "Chưa đồng bộ", "Trong hôm nay"),
                 (duration(max(0, row.quota - used)) if used is not None else "Chưa có dữ liệu", "Trong hạn mức " + duration(row.quota)),
                 (f"{len(waiting)} yêu cầu", "Cần phản hồi" if pending else "Đã xử lý hết")]
        for (_, value, note), (text, detail) in zip(self.values, pairs):
            value.setText(text)
            note.setText(detail)
        self.usage_chart.display(row.report)
        self.today.setText("Hôm nay · " + (duration(used) if used is not None else "Chưa đồng bộ"))
        self.pending.setVisible(pending)
        self.pending.setText(f"{len(waiting)} đang chờ")
        self.request_title.setText(
            f"{row.name} xin thêm {self.current_request.minutes} phút" if pending else "Không có yêu cầu đang chờ"
        )
        req_reason = (self.current_request.reason or "").strip() if pending else ""
        self.reason.setText((f"Lý do: {req_reason}" if req_reason else "Không kèm lý do") if pending else "")
        self.timestamp.setText(stamp(self.current_request.created_at) if pending else "")
        for widget in (self.reason, self.timestamp, *self.decisions):
            widget.setVisible(pending)
        self.recent.setText(row.recent)
        self.alert.setText(row.security)
        while self.device_list.count():
            widget = self.device_list.takeAt(0).widget()
            widget.hide()
            widget.deleteLater()
        for i, device in enumerate(row.devices):
            item = QWidget()
            lines = QVBoxLayout(item)
            lines.setContentsMargins(0, 0, 0, 0)
            lines.addWidget(label(f"{device.device_name} của {row.name}   ● {device.connection.value}", "field"))
            lines.addWidget(label(f"Heartbeat · {device.heartbeat}", "note"))
            self.device_list.addWidget(item, 1)

    def reflow(self, compact):
        if self.compact == compact:
            return
        self.compact = compact
        direction = QBoxLayout.TopToBottom if compact else QBoxLayout.LeftToRight
        self.tools.setDirection(direction)
        self.tools.setStretch(0, 0 if compact else 1)
        self.device_list.setDirection(direction)
        for grid in (self.stats, self.panels):
            while grid.count():
                grid.takeAt(0)
        columns = 2 if compact else 4
        for i, (box, _, _) in enumerate(self.values):
            self.stats.addWidget(box, i // columns, i % columns)
            self.stats.setColumnStretch(i, int(i < columns))
        if compact:
            for i, panel in enumerate((self.devices, self.request, self.chart, self.activity, self.security)):
                self.panels.addWidget(panel, i, 0, 1, 8)
        else:
            for i in range(8):
                self.panels.setColumnStretch(i, 1)
            self.panels.addWidget(self.chart, 0, 0, 1, 5)
            self.panels.addWidget(self.request, 0, 5, 1, 3, Qt.AlignTop)
            self.panels.addWidget(self.activity, 1, 0, 1, 4)
            self.panels.addWidget(self.security, 1, 4, 1, 4)
            self.panels.addWidget(self.devices, 2, 0, 1, 8)
