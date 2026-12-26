"""Non-blocking dialog for the child dashboard, supporting live IPC V2 alerts and demo mode."""
from __future__ import annotations

import math
from time import monotonic

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QApplication, QDialog, QFrame, QLineEdit, QPushButton, QSpinBox

from ..components.dashboard import label
from ..pages.overview import GROUP_NAMES, LOCK_REASONS, allowed_time, duration
from ..resources import current_theme, stylesheet


# Figma 18:54–18:228 + Contract V2 transparent alerts (app_blocked, blocked_domain, lock_countdown, group_warning).
MESSAGES = {
    "form": ("LÝ DO", "Xin thêm thời gian", "Gửi lời nhắn cho bố mẹ để xin thêm thời gian sử dụng."),
    "pending": ("ĐANG CHỜ PHẢN HỒI", "Đã gửi yêu cầu",
                "Bố mẹ sẽ xem lời nhắn của em sớm nhé. Trong lúc chờ, em không cần gửi lại."),
    "approved": ("ĐÃ PHÊ DUYỆT", "Bố mẹ đã đồng ý!",
                 "Em được thêm 15 phút. Hãy sử dụng khoảng thời gian này thật hợp lý nhé!"),
    "reward_granted": ("THƯỞNG NHIỆM VỤ", "Chúc mừng em được thưởng giờ!",
                       "Bố mẹ vừa thưởng thêm thời gian sử dụng cho em vì đã hoàn thành nhiệm vụ."),
    "reward_task_created": ("NHIỆM VỤ MỚI", "Bố mẹ vừa giao nhiệm vụ thưởng giờ!",
                            "Hoàn thành nhiệm vụ rồi bấm Đã hoàn thành để nhận thêm thời gian nhé."),
    "rejected": ("CHƯA ĐƯỢC DUYỆT", "Lần này chưa được rồi",
                 "Bố mẹ chưa thể đồng ý yêu cầu này. Em có thể trao đổi thêm với bố mẹ nhé."),
    "error": ("MẤT KẾT NỐI", "Chưa gửi được yêu cầu",
              "Familio chưa kết nối được. Em hãy kiểm tra mạng rồi thử lại nhé."),
    "outside": ("THỜI GIAN HẠN CHẾ", "Chưa đến giờ sử dụng",
                "Thiết bị đang trong khoảng thời gian nghỉ. Em có thể quay lại vào khung giờ tiếp theo."),
    "emergency": ("KHÓA KHẨN CẤP", "Thiết bị đang tạm khóa",
                  "Bố mẹ đã tạm khóa thiết bị. Em hãy liên hệ với bố mẹ để biết thêm nhé."),
    "break": ("TẠM NGHỈ", "Đã bật chế độ tạm nghỉ",
              "Bố mẹ đã tạm ngưng các giới hạn. Các giới hạn sẽ tiếp tục khi hết thời gian tạm nghỉ."),
    "app_blocked": ("ỨNG DỤNG BỊ CHẶN", "Ứng dụng đã được đóng",
                    "Ứng dụng này hiện không được phép mở theo chính sách bảo vệ của gia đình."),
    "blocked_domain": ("TRANG WEB BỊ CHẶN", "Trang web bị hạn chế",
                       "Trang web này đã bị chặn theo bộ lọc an toàn của phụ huynh."),
    "group_warning": ("HẠN MỨC NHÓM", "Nhóm ứng dụng sắp hết giờ",
                      "Nhóm ứng dụng này đã hết hạn mức hôm nay và sẽ sớm được đóng lại."),
    "lock_countdown": ("MÁY SẮP KHÓA", "Hãy lưu lại bài làm ngay",
                       "Máy tính sẽ tự động khóa sau ít giây nữa."),
    "device_unlocked": ("ĐÃ MỞ KHÓA", "Thiết bị đã được mở khóa",
                        "Bố mẹ đã mở khóa thiết bị. Em có thể tiếp tục sử dụng nhé!"),
    "data_wiped": ("DỮ LIỆU HOẠT ĐỘNG", "Đã xóa lịch sử hoạt động",
                   "Bố mẹ đã xóa lịch sử hoạt động trên thiết bị này."),
    "policy_updated": ("CẬP NHẬT CÀI ĐẶT", "Cài đặt vừa được cập nhật",
                       "Bố mẹ vừa thay đổi cài đặt sử dụng cho thiết bị của em."),
    "device_revoked": ("NGỪNG LIÊN KẾT", "Thiết bị đã ngừng liên kết",
                       "Bố mẹ đã gỡ thiết bị này khỏi gia đình. Vào Cài đặt để ghép đôi lại bằng mã mới."),
}


class ChildAlert(QDialog):
    def __init__(self, dashboard):
        # A transient child of a hidden window may not be shown by the window manager.
        super().__init__(None, Qt.Dialog | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setAttribute(Qt.WA_QuitOnClose, False)
        self.setFixedSize(460, 410)
        self.apply_theme(current_theme())
        self.dashboard = dashboard
        self.client = dashboard.client
        self.mode = None
        self._event_data: dict = {}
        self._countdown_deadline = 0.0
        self._countdown_timer = QTimer(self)
        self._countdown_timer.setInterval(250)
        self._countdown_timer.timeout.connect(self._tick_countdown)

        panel = QFrame(self)
        panel.setObjectName("childAlert")
        panel.setGeometry(self.rect())
        label(panel, "Familio", "brand", 29, 25, 200, 25)
        close = QPushButton("×", panel)
        close.setObjectName("close")
        close.setAccessibleName("Đóng")
        close.setGeometry(403, 23, 30, 30)
        close.clicked.connect(self.reject)
        label(panel, "", "divider", 29, 62, 402, 1)
        self.tag = label(panel, "", "tag", 29, 76, 60, 26, True)
        self.title = label(panel, "", "title", 29, 110, 402, 34)
        self.body = label(panel, "", "body", 29, 152, 402, 84)
        self.body.setWordWrap(True)
        self.body.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.highlight = label(panel, "", "highlight", 29, 246, 402, 60)
        self.highlight.setWordWrap(True)
        self.highlight.setAlignment(Qt.AlignVCenter | Qt.AlignLeft)
        self.reason = QLineEdit(panel)
        self.reason.setMaxLength(200)
        self.reason.setAccessibleName("Lý do của em")
        self.reason.setPlaceholderText("Con muốn hoàn thành bài tập đang làm.")
        self.reason.setGeometry(29, 232, 304, 43)
        self.minutes = QSpinBox(panel)
        self.minutes.setRange(5, 120)
        self.minutes.setSingleStep(5)
        self.minutes.setValue(15)
        self.minutes.setSuffix(" phút")
        self.minutes.setAccessibleName("Số phút xin thêm")
        self.minutes.setGeometry(341, 232, 90, 43)
        self.minutes.valueChanged.connect(self._update_form_hint)
        self.form_hint = label(panel, "Bố mẹ sẽ nhận được yêu cầu xin thêm 15 phút.", "hint", 29, 283, 402, 28)
        self.form_hint.setWordWrap(True)
        self.form_hint.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.form = (
            self.reason,
            self.minutes,
            label(panel, "Lý do của em", "caption", 29, 206, 290, 22),
            label(panel, "Thời lượng", "caption", 341, 206, 90, 22),
            self.form_hint,
        )
        self.secondary = QPushButton(panel)
        self.primary = QPushButton(panel)
        self.primary.setObjectName("primary")
        for button in (close, self.secondary, self.primary):
            button.setAutoDefault(False)
            button.setCursor(Qt.PointingHandCursor)
        self.primary.setDefault(True)
        self.primary.clicked.connect(self.confirm)
        self.secondary.clicked.connect(self.reject)
        self.client.request_changed.connect(self.request_update)
        self.client.restriction_changed.connect(self.restriction_update)
        if hasattr(self.client, "alert_event"):
            self.client.alert_event.connect(self.present_event)
        dashboard.home.extra.clicked.connect(self.open_form)
        dashboard.destroyed.connect(self.deleteLater)

    def apply_theme(self, mode: str | None = None):
        self.setStyleSheet(stylesheet("child_alert.qss", mode))

    def _update_form_hint(self, mins: int):
        self.form_hint.setText(f"Bố mẹ sẽ nhận được yêu cầu xin thêm {mins} phút.")
        if self.mode == "form":
            self.title.setText(f"Xin thêm {mins} phút")

    def request_update(self, state):
        if state == "idle":
            self.reason.clear()
            self.hide()
            return
        if state == "error":
            self.reason.setText(self.client.reason)
        else:
            self.reason.clear()
        self.present(state)

    def restriction_update(self, state):
        if state:
            self.present(state)
        elif self.mode in ("outside", "break", "emergency"):
            self.hide()

    def present_event(self, kind: str, payload: dict):
        if kind not in MESSAGES or not isinstance(payload, dict):
            return
        self._event_data = dict(payload)
        self.present(kind)

    def open_form(self):
        if getattr(self.client, "is_live", False) and not getattr(self.client, "paired", True):
            self.dashboard.open_enrollment()
            return
        self.present("pending" if self.client.request_state == "pending" else "form")

    def _tick_countdown(self):
        if self.mode != "lock_countdown" or not self.isVisible():
            self._countdown_timer.stop()
            return
        secs = max(0, math.ceil(self._countdown_deadline - monotonic()))
        next_at = allowed_time(self._event_data.get("next_allowed_time"))
        suffix = f" · Mở lại: {next_at}" if next_at and next_at != "Chưa rõ" else ""
        self.highlight.setText(f"Khóa sau {duration(secs)}{suffix}")
        if secs <= 0:
            self._countdown_timer.stop()

    def present(self, mode):
        self._countdown_timer.stop()
        self.apply_theme(current_theme())
        self.mode = mode
        tag, title, body = MESSAGES[mode]
        req_mins = getattr(self.client, "requested_minutes", self.minutes.value())
        granted_mins = getattr(self.client, "last_granted_minutes", 15)

        if mode == "form":
            title = f"Xin thêm {self.minutes.value()} phút"
        elif mode == "approved":
            body = f"Em được thêm {granted_mins} phút. Hãy sử dụng khoảng thời gian này thật hợp lý nhé!"
        elif mode == "reward_granted":
            r_mins = int(self._event_data.get("granted_minutes") or granted_mins or 15)
            t_title = str(self._event_data.get("task_title") or "").strip()
            title = f"Em được thưởng +{r_mins} phút! 🎉"
            default_r_body = (
                f"Chúc mừng em đã hoàn thành nhiệm vụ \"{t_title}\" và được cộng thêm {r_mins} phút!"
                if t_title
                else f"Chúc mừng em vừa được thưởng thêm {r_mins} phút sử dụng!"
            )
            body = str(self._event_data.get("message") or default_r_body)
        elif mode == "reward_task_created":
            r_mins = int(self._event_data.get("reward_min") or 15)
            t_title = str(self._event_data.get("title") or "").strip()
            title = f"Nhiệm vụ mới · +{r_mins} phút"
            default_t_body = (
                f"Bố mẹ vừa giao nhiệm vụ \"{t_title}\". Làm xong em nhớ bấm Đã hoàn thành nhé!"
                if t_title
                else f"Bố mẹ vừa giao một nhiệm vụ thưởng +{r_mins} phút."
            )
            body = str(self._event_data.get("message") or default_t_body)
        elif mode == "error" and getattr(self.client, "last_error_message", ""):
            body = self.client.last_error_message
        elif mode == "app_blocked":
            app_name = self._event_data.get("app_name") or "Ứng dụng"
            reason_txt = self._event_data.get("reason_text") or self._event_data.get("message") or body
            body = str(self._event_data.get("message") or f"{app_name} đã bị đóng: {reason_txt}")
        elif mode == "blocked_domain":
            domain = self._event_data.get("domain") or "trang web"
            cat_label = self._event_data.get("category_label") or ""
            default_body = (
                f"Trang web {domain} thuộc danh mục '{cat_label}' bị hạn chế theo chính sách gia đình."
                if cat_label
                else f"Trang web {domain} nằm trong danh sách hạn chế của phụ huynh."
            )
            body = str(self._event_data.get("message") or default_body)
        elif mode == "group_warning":
            body = str(self._event_data.get("message") or body)
        elif mode == "lock_countdown":
            reason_key = str(self._event_data.get("reason") or "").strip()
            raw_grace = self._event_data.get("grace_sec", 60)
            sec_int = max(0, int(raw_grace)) if isinstance(raw_grace, (int, float)) and not isinstance(raw_grace, bool) else 60
            if reason_key == "quota_exceeded":
                title = "Đã hết thời gian hôm nay"
                default_body = f"Đã hết hạn mức sử dụng hôm nay. Máy sẽ tự động khóa sau {sec_int} giây."
            elif reason_key in ("outside_schedule", "schedule_restricted"):
                title = "Ngoài khung giờ cho phép"
                default_body = f"Hiện đang ngoài khung giờ cho phép. Máy sẽ tự động khóa sau {sec_int} giây."
            else:
                title = "Phụ huynh yêu cầu khóa máy"
                default_body = f"Phụ huynh đã yêu cầu khóa máy khẩn cấp."
            base_msg = str(self._event_data.get("message") or default_body)
            reason_vi = LOCK_REASONS.get(reason_key, "")
            body = f"{base_msg} ({reason_vi})" if reason_vi and reason_vi not in base_msg else base_msg
        elif mode in ("device_unlocked", "data_wiped", "policy_updated", "device_revoked"):
            body = str(self._event_data.get("message") or body)

        self.setWindowTitle(f"Familio · {title}")
        self.tag.setText(tag)
        self.tag.setFixedWidth(self.tag.fontMetrics().horizontalAdvance(tag) + 22)
        tone = (
            "danger" if mode in ("error", "emergency", "app_blocked", "lock_countdown", "device_revoked")
            else "warning" if mode in ("rejected", "outside", "blocked_domain", "group_warning", "data_wiped")
            else "success" if mode in ("approved", "reward_granted", "device_unlocked")
            else "default"
        )
        self.tag.setProperty("tone", tone)
        self.tag.style().unpolish(self.tag)
        self.tag.style().polish(self.tag)
        self.title.setText(title)
        self.body.setGeometry(29, 152, 402, 44 if mode == "form" else 84)
        self.body.setText(body)
        for widget in self.form:
            widget.setVisible(mode == "form")

        info = {
            "pending": f"Xin thêm {req_mins} phút",
            "approved": f"+{granted_mins} phút",
        }.get(mode)
        if mode == "reward_granted":
            r_mins = int(self._event_data.get("granted_minutes") or granted_mins or 15)
            t_title = str(self._event_data.get("task_title") or "").strip()
            info = f"+{r_mins} phút · {t_title}" if t_title else f"+{r_mins} phút thưởng"
        elif mode == "reward_task_created":
            r_mins = int(self._event_data.get("reward_min") or 15)
            t_title = str(self._event_data.get("title") or "").strip()
            info = f"+{r_mins} phút · {t_title}" if t_title else f"+{r_mins} phút thưởng"
        elif mode == "outside":
            info = "Tiếp theo · " + self.client.next_text()
        elif mode == "app_blocked":
            info = f"Ứng dụng · {self._event_data.get('app_name', '—')}"
        elif mode == "blocked_domain":
            cat = self._event_data.get("category_label")
            dom = self._event_data.get("domain", "—")
            info = f"Trang web · {dom}" + (f" ({cat})" if cat else "")
        elif mode == "group_warning":
            grp = GROUP_NAMES.get(str(self._event_data.get("group", "")), str(self._event_data.get("group", "Nhóm")))
            grace = int(self._event_data.get("grace_sec") or 60)
            info = f"Nhóm {grp} · Đóng sau {grace} giây"
        elif mode == "policy_updated":
            ver = self._event_data.get("policy_version") or getattr(self.client, "policy_version", "")
            info = f"Chính sách · {ver}" if ver else None
        elif mode == "lock_countdown":
            raw_grace = self._event_data.get("grace_sec", 60)
            grace = raw_grace if isinstance(raw_grace, (int, float)) and not isinstance(raw_grace, bool) and 0 <= raw_grace < math.inf else 60
            self._countdown_deadline = monotonic() + float(grace)
            next_at = allowed_time(self._event_data.get("next_allowed_time"))
            suffix = f" · Mở lại: {next_at}" if next_at and next_at not in ("Chưa rõ", "Chưa xác định") else ""
            info = (f"Khóa sau {duration(math.ceil(grace))}{suffix}" if grace > 0 else f"Thiết bị đang bị khóa{suffix}")
            if grace > 0:
                self._countdown_timer.start()

        self.highlight.setVisible(bool(info))
        self.highlight.setText(info or "")
        primary, secondary = {
            "form": ("Gửi yêu cầu", "Hủy"),
            "error": ("Thử lại", "Để sau"),
            "approved": ("Tuyệt quá", ""),
            "reward_granted": ("Tuyệt quá", ""),
        }.get(mode, ("Đã hiểu", ""))
        y = 326 if mode == "form" else 324 if info else 254
        self.secondary.setVisible(bool(secondary))
        self.secondary.setText(secondary)
        self.secondary.setGeometry(29, y, 197, 40)
        self.primary.setText(primary)
        self.primary.setGeometry(236 if secondary else 29, y, 195 if secondary else 402, 40)
        screen = self.dashboard.screen() or QApplication.primaryScreen()
        area = screen.availableGeometry()
        center = self.dashboard.frameGeometry().center() if self.dashboard.isVisible() else area.center()
        w, h = self.width(), self.height()
        self.move(max(area.left(), min(center.x() - w // 2, area.right() - w + 1)),
                  max(area.top(), min(center.y() - h // 2, area.bottom() - h + 1)))
        self.show()
        self.raise_()
        self.activateWindow()
        (self.reason if mode == "form" else self.primary).setFocus()

    def confirm(self):
        if self.mode == "form":
            self.client.request_extra(self.reason.text(), self.minutes.value())
        elif self.mode == "error":
            self.open_form()
        else:
            self.accept()

    def hideEvent(self, event):
        self._countdown_timer.stop()
        super().hideEvent(event)

    def reject(self):
        self._countdown_timer.stop()
        self.reason.clear()
        super().reject()
