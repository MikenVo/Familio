"""Compact 2-way Reward Tasks dialog for Child Tray UI (Light & Dark theme safe)."""

from __future__ import annotations

import logging

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ..resources import current_theme

LOG = logging.getLogger(__name__)

_TECH_ERROR_TOKENS = (
    "certificate pinning",
    "root ca",
    "sha-256",
    "sha256",
    "tls",
    "ssl",
    "handshake",
    "http 4",
    "http 5",
    "traceback",
    "errno",
    "winerror",
    "dpapi",
    "named pipe",
    "sqlite",
    "websocket",
    "connectionrefused",
    "connectionerror",
    "connecterror",
    "runtimeerror",
    "oserror",
    "valueerror",
    "timeout",
    "timed out",
    "socket",
    "exception",
)


def _friendly_task_error(raw: str) -> str:
    clean = (raw or "").strip()
    if not clean:
        return ""
    low = clean.lower()
    if any(tok in low for tok in _TECH_ERROR_TOKENS):
        return "Không thể kết nối máy chủ lúc này. Em hãy thử bấm Làm mới sau nhé."
    return clean

_LIGHT_QSS = """
QDialog { background-color: #F8FAFC; }
QFrame#taskItem {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 12px;
}
QLabel#dlgTitle { font-size: 16px; font-weight: 700; color: #0F172A; }
QLabel#dlgSub { font-size: 12.5px; color: #64748B; }
QLabel#taskTitle { font-size: 13.5px; font-weight: 600; color: #1E293B; }
QLabel#taskMeta { font-size: 12px; color: #6366F1; font-weight: 600; }
QLabel#badgeWaiting {
    background-color: #FEF3C7; color: #B45309;
    border-radius: 8px; padding: 4px 10px; font-size: 12px; font-weight: 600;
}
QLabel#badgeDone {
    background-color: #DCFCE7; color: #15803D;
    border-radius: 8px; padding: 4px 10px; font-size: 12px; font-weight: 600;
}
QPushButton#doneBtn {
    background-color: #6366F1; color: #FFFFFF; border: none;
    border-radius: 8px; padding: 6px 14px; font-size: 12.5px; font-weight: 600;
}
QPushButton#doneBtn:hover { background-color: #4F46E5; }
QPushButton#ghostBtn {
    background-color: #FFFFFF; color: #334155; border: 1px solid #CBD5E1;
    border-radius: 8px; padding: 6px 12px; font-size: 12.5px; font-weight: 600;
}
QLabel#errorBanner {
    background-color: #FEF2F2; color: #B91C1C; border: 1px solid #FECACA;
    border-radius: 10px; padding: 8px 12px; font-size: 12.5px; font-weight: 600;
}
QScrollArea, QWidget#taskListHost { background: transparent; border: none; }
"""

_DARK_QSS = """
QDialog { background-color: #0F172A; }
QFrame#taskItem {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-radius: 12px;
}
QLabel#dlgTitle { font-size: 16px; font-weight: 700; color: #F8FAFC; }
QLabel#dlgSub { font-size: 12.5px; color: #94A3B8; }
QLabel#taskTitle { font-size: 13.5px; font-weight: 600; color: #F1F5F9; }
QLabel#taskMeta { font-size: 12px; color: #818CF8; font-weight: 600; }
QLabel#badgeWaiting {
    background-color: #451A03; color: #FCD34D;
    border-radius: 8px; padding: 4px 10px; font-size: 12px; font-weight: 600;
}
QLabel#badgeDone {
    background-color: #064E3B; color: #6EE7B7;
    border-radius: 8px; padding: 4px 10px; font-size: 12px; font-weight: 600;
}
QPushButton#doneBtn {
    background-color: #6366F1; color: #FFFFFF; border: none;
    border-radius: 8px; padding: 6px 14px; font-size: 12.5px; font-weight: 600;
}
QPushButton#doneBtn:hover { background-color: #4F46E5; }
QPushButton#ghostBtn {
    background-color: #1E293B; color: #E2E8F0; border: 1px solid #334155;
    border-radius: 8px; padding: 6px 12px; font-size: 12.5px; font-weight: 600;
}
QLabel#errorBanner {
    background-color: #450A0A; color: #FCA5A5; border: 1px solid #7F1D1D;
    border-radius: 10px; padding: 8px 12px; font-size: 12.5px; font-weight: 600;
}
QScrollArea, QWidget#taskListHost { background: transparent; border: none; }
"""


class RewardTasksDialog(QDialog):
    """Cửa sổ gọn để bé xem danh sách nhiệm vụ thưởng giờ và bấm 'Đã hoàn thành' báo về ba mẹ."""

    def __init__(self, client, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.client = client
        self.setWindowTitle("Familio · Nhiệm vụ thưởng giờ")
        self.setMinimumSize(460, 320)
        self.resize(500, 440)
        self.apply_theme(current_theme())

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(10)

        head = QHBoxLayout()
        head_text = QVBoxLayout()
        title_lbl = QLabel("Nhiệm vụ thưởng giờ")
        title_lbl.setObjectName("dlgTitle")
        sub_lbl = QLabel("Làm xong việc bố mẹ giao rồi bấm Đã hoàn thành để chờ cộng thêm giờ nhé.")
        sub_lbl.setObjectName("dlgSub")
        sub_lbl.setWordWrap(True)
        head_text.addWidget(title_lbl)
        head_text.addWidget(sub_lbl)
        head.addLayout(head_text, 1)

        refresh_btn = QPushButton("Làm mới")
        refresh_btn.setObjectName("ghostBtn")
        refresh_btn.setCursor(Qt.PointingHandCursor)
        refresh_btn.clicked.connect(self._on_refresh)
        head.addWidget(refresh_btn, 0, Qt.AlignTop)
        root.addLayout(head)

        self.error_banner = QLabel("")
        self.error_banner.setObjectName("errorBanner")
        self.error_banner.setWordWrap(True)
        self.error_banner.setVisible(False)
        root.addWidget(self.error_banner)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        self.list_host = QWidget()
        self.list_host.setObjectName("taskListHost")
        self.list_layout = QVBoxLayout(self.list_host)
        self.list_layout.setContentsMargins(0, 0, 0, 0)
        self.list_layout.setSpacing(8)
        self.scroll.setWidget(self.list_host)
        root.addWidget(self.scroll, 1)

        close_row = QHBoxLayout()
        close_row.addStretch()
        close_btn = QPushButton("Đóng")
        close_btn.setObjectName("ghostBtn")
        close_btn.setCursor(Qt.PointingHandCursor)
        close_btn.clicked.connect(self.accept)
        close_row.addWidget(close_btn)
        root.addLayout(close_row)

        if hasattr(self.client, "tasks_changed"):
            self.client.tasks_changed.connect(self.render_tasks)
        self.render_tasks()

    def apply_theme(self, mode: str) -> None:
        self.setStyleSheet(_DARK_QSS if str(mode).strip().lower() == "dark" else _LIGHT_QSS)

    def _on_refresh(self) -> None:
        self._local_error = ""
        try:
            if hasattr(self.client, "refresh_reward_tasks"):
                self.client.refresh_reward_tasks()
        except Exception:
            LOG.exception("Không thể làm mới danh sách nhiệm vụ thưởng giờ")
            self._local_error = "Không thể kết nối lúc này. Vui lòng thử lại sau."
        self.render_tasks()

    def _mark_done(self, task_id: int) -> None:
        self._local_error = ""
        try:
            if hasattr(self.client, "mark_task_done"):
                self.client.mark_task_done(task_id)
        except Exception:
            LOG.exception("Không thể gửi trạng thái hoàn thành nhiệm vụ #%s", task_id)
            self._local_error = "Không thể kết nối lúc này. Vui lòng thử lại sau."
            self.render_tasks()

    def render_tasks(self) -> None:
        while self.list_layout.count():
            item = self.list_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.deleteLater()

        raw_err = str(getattr(self, "_local_error", "") or getattr(self.client, "reward_tasks_error", "") or "").strip()
        err_msg = _friendly_task_error(raw_err)
        self.error_banner.setVisible(bool(err_msg))
        self.error_banner.setText(err_msg)

        tasks = list(getattr(self.client, "reward_tasks", []) or [])
        if not tasks:
            empty_txt = (
                "Không thể tải danh sách nhiệm vụ. Em hãy bấm Làm mới để thử lại nhé."
                if err_msg
                else "Hiện chưa có nhiệm vụ nào"
            )
            empty = QLabel(empty_txt)
            empty.setObjectName("dlgSub")
            empty.setWordWrap(True)
            empty.setAlignment(Qt.AlignCenter)
            empty.setContentsMargins(12, 32, 12, 32)
            self.list_layout.addWidget(empty)
            self.list_layout.addStretch()
            return

        for task in tasks:
            tid = int(task.get("task_id") or 0)
            title = str(task.get("title") or "").strip()
            reward_min = int(task.get("reward_min") or 0)
            status = str(task.get("status") or "PENDING").upper()

            card = QFrame()
            card.setObjectName("taskItem")
            row = QHBoxLayout(card)
            row.setContentsMargins(14, 12, 14, 12)
            row.setSpacing(10)

            info = QVBoxLayout()
            info.setSpacing(3)
            t_lbl = QLabel(title or "Nhiệm vụ")
            t_lbl.setObjectName("taskTitle")
            t_lbl.setWordWrap(True)
            m_lbl = QLabel(f"Thưởng +{reward_min} phút")
            m_lbl.setObjectName("taskMeta")
            info.addWidget(t_lbl)
            info.addWidget(m_lbl)
            row.addLayout(info, 1)

            if status == "PENDING":
                btn = QPushButton("Đã hoàn thành")
                btn.setObjectName("doneBtn")
                btn.setCursor(Qt.PointingHandCursor)
                btn.clicked.connect(lambda _checked=False, x=tid: self._mark_done(x))
                row.addWidget(btn)
            elif status == "CHILD_DONE":
                badge = QLabel("Đang chờ bố mẹ xác nhận")
                badge.setObjectName("badgeWaiting")
                row.addWidget(badge)
            else:
                badge = QLabel("Đã thưởng giờ")
                badge.setObjectName("badgeDone")
                row.addWidget(badge)

            self.list_layout.addWidget(card)
        self.list_layout.addStretch()

    def open_and_refresh(self) -> None:
        self.apply_theme(current_theme())
        self.render_tasks()
        self.show()
        self.raise_()
        self.activateWindow()
        self._on_refresh()
