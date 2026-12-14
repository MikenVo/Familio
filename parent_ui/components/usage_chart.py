from datetime import timedelta

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QVBoxLayout, QWidget

from parent_ui.components.widgets import label
from parent_ui.services.reports import DAYS


class UsageChart(QWidget):
    def __init__(self):
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0,0,0,0)
        self.bars = []
        self.captions = []
        for day in DAYS:
            col = QVBoxLayout()
            col.addStretch()
            value = label("", "note")
            value.setAlignment(Qt.AlignCenter)
            col.addWidget(value)
            bar = QFrame(objectName="bar")
            col.addWidget(bar)
            col.addWidget(label(day,"note"),0,Qt.AlignCenter)
            layout.addLayout(col,1)
            self.bars.append(bar)
            self.captions.append(value)

    def display(self, report):
        peak = max([1,*report.measured])
        for i,minutes in enumerate(report.days):
            bar,caption = self.bars[i],self.captions[i]
            caption.setText("—" if minutes is None else str(minutes))
            bar.setFixedHeight(max(2,round((minutes or 0)*100/peak)))
            detail = "Chưa có dữ liệu" if minutes is None else f"{minutes//60} giờ {minutes%60} phút"
            tip = f"{DAYS[i]} · {(report.start+timedelta(days=i)):%d/%m} · {detail}"
            caption.setToolTip(tip)
            bar.setToolTip(tip)
            bar.setAccessibleName(tip)
