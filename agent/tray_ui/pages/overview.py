from datetime import datetime, timedelta, timezone
import math

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QTableWidget, QTableWidgetItem

LOCK_REASONS = {
    "quota_exceeded": "Hết thời gian sử dụng hôm nay",
    "outside_schedule": "Ngoài khung giờ cho phép",
    "schedule_restricted": "Ngoài khung giờ cho phép",
    "parent_lock": "Khóa khẩn cấp từ phụ huynh",
}
GROUP_NAMES = {"games": "Trò chơi", "creative": "Sáng tạo", "study": "Học tập"}


def label(text="", name=""):
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(True)
    widget.setObjectName(name)
    return widget


def duration(seconds):
    if type(seconds) not in (int, float) or not 0 <= seconds < math.inf:
        return "—"
    hours, rest = divmod(math.ceil(seconds), 3600)
    minutes, seconds = divmod(rest, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def allowed_time(value):
    try:
        moment = datetime.fromisoformat(value)
        if moment.tzinfo is not None:
            moment = moment.astimezone(timezone(timedelta(hours=7)))
        return f"{moment.strftime('%H:%M %d/%m/%Y')} (giờ Việt Nam)"
    except (TypeError, ValueError):
        return "Chưa xác định"


def table(columns):
    widget = QTableWidget(0, len(columns))
    widget.setHorizontalHeaderLabels(columns)
    widget.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    widget.horizontalHeader().setStretchLastSection(True)
    widget.verticalHeader().hide()
    widget.setAlternatingRowColors(True)
    return widget


def set_rows(widget, rows):
    widget.setRowCount(len(rows))
    for index, row in enumerate(rows):
        for column, value in enumerate(row):
            item = widget.item(index, column)
            if item is None:
                widget.setItem(index, column, QTableWidgetItem(str(value)))
            elif item.text() != str(value):
                item.setText(str(value))
