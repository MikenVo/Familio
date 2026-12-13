"""Non-blocking dialog for the local child dashboard, including tray-only mode."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDialog, QFrame, QLineEdit, QPushButton

from ..resources import stylesheet
from ..components.dashboard import label


# Figma 18:54–18:228. No OS commands or actual device restrictions.
MESSAGES = {
    "form": ("LÝ DO", "Xin thêm 15 phút", "Gửi lời nhắn cho bố mẹ để xin thêm thời gian sử dụng."),
    "pending": ("ĐANG CHỜ PHẢN HỒI", "Đã gửi yêu cầu",
                "Bố mẹ sẽ xem lời nhắn của em sớm nhé. Trong lúc chờ, em không cần gửi lại."),
    "approved": ("ĐÃ PHÊ DUYỆT", "Bố mẹ đã đồng ý!",
                 "Em được thêm 15 phút. Hãy sử dụng khoảng thời gian này thật hợp lý nhé!"),
    "rejected": ("CHƯA ĐƯỢC DUYỆT", "Lần này chưa được rồi",
                 "Bố mẹ chưa thể đồng ý yêu cầu này. Em có thể trao đổi thêm với bố mẹ nhé."),
    "error": ("MẤT KẾT NỐI", "Chưa gửi được yêu cầu",
              "Familio chưa kết nối được. Em hãy kiểm tra mạng rồi thử lại nhé."),
    "outside": ("THỜI GIAN HẠN CHẾ", "Chưa đến giờ sử dụng",
                "Thiết bị đang trong khoảng thời gian nghỉ. Em có thể quay lại vào khung giờ tiếp theo."),
    "emergency": ("KHÓA KHẨN CẤP", "Thiết bị đang tạm khóa",
                  "Bố mẹ đã tạm khóa thiết bị. Em hãy liên hệ với bố mẹ để biết thêm nhé."),
    "break": ("TẠM NGHỈ", "Đã bật chế độ tạm nghỉ", "Bố mẹ đã tạm ngưng các giới hạn. Các giới hạn sẽ tiếp tục khi hết thời gian tạm nghỉ."),
}


class ChildAlert(QDialog):
    def __init__(self, dashboard):
        # A transient child of a hidden window may not be shown by the window manager.
        super().__init__(None, Qt.Dialog | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setAttribute(Qt.WA_QuitOnClose, False)
        self.setFixedSize(460, 390)
        self.setStyleSheet(stylesheet("child_alert.qss"))
        self.dashboard = dashboard
        self.client = dashboard.client
        self.mode = None
        panel = QFrame(self)
        panel.setObjectName("childAlert")
        panel.setGeometry(self.rect())
        label(panel, "Familio", "brand", 29, 29, 200, 25)
        close = QPushButton("×", panel)
        close.setObjectName("close")
        close.setAccessibleName("Đóng")
        close.setGeometry(403, 27, 30, 30)
        close.clicked.connect(self.reject)
        label(panel, "", "divider", 29, 68, 402, 1)
        self.tag = label(panel, "", "tag", 29, 83, 60, 26, True)
        self.title = label(panel, "", "title", 29, 119, 402, 34)
        self.body = label(panel, "", "body", 29, 161, 402, 43)
        self.body.setWordWrap(True)
        self.body.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.highlight = label(panel, "", "highlight", 29, 208, 402, 42)
        self.reason = QLineEdit(panel)
        self.reason.setMaxLength(200)
        self.reason.setAccessibleName("Lý do của em")
        self.reason.setPlaceholderText("Con muốn hoàn thành bài tập đang làm.")
        self.reason.setGeometry(29, 221, 402, 43)
        self.form = (self.reason, label(panel, "Lý do của em", "caption", 29, 189, 402, 22),
                     label(panel, "Bố mẹ sẽ nhận được yêu cầu xin thêm 15 phút.", "hint", 29, 273, 402, 22))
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
        dashboard.home.extra.clicked.connect(self.open_form)
        dashboard.destroyed.connect(self.deleteLater)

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

    def open_form(self):
        self.present("pending" if self.client.request_state == "pending" else "form")

    def present(self, mode):
        self.mode = mode
        tag, title, body = MESSAGES[mode]
        self.setWindowTitle(f"Familio · {title}")
        self.tag.setText(tag)
        self.tag.setFixedWidth(self.tag.fontMetrics().horizontalAdvance(tag) + 22)
        tone = ("danger" if mode in ("error", "emergency") else
                "warning" if mode in ("rejected", "outside") else
                "success" if mode == "approved" else "default")
        self.tag.setProperty("tone", tone)
        self.tag.style().unpolish(self.tag)
        self.tag.style().polish(self.tag)
        self.title.setText(title)
        self.body.setText(body)
        for widget in self.form:
            widget.setVisible(mode == "form")
        info = {"pending": "Xin thêm 15 phút", "approved": "+15 phút"}.get(mode)
        if mode == "outside":
            info = "Tiếp theo · " + self.client.next_text()
        self.highlight.setVisible(bool(info))
        self.highlight.setText(info or "")
        primary, secondary = {
            "form": ("Gửi yêu cầu", "Hủy"), "error": ("Thử lại", "Để sau"),
            "approved": ("Tuyệt quá", ""),
        }.get(mode, ("Đã hiểu", ""))
        y = 305 if mode == "form" else 264 if info else 213
        self.secondary.setVisible(bool(secondary))
        self.secondary.setText(secondary)
        self.secondary.setGeometry(29, y, 197, 41)
        self.primary.setText(primary)
        self.primary.setGeometry(236 if secondary else 29, y, 195 if secondary else 402, 39)
        screen = self.dashboard.screen() or QApplication.primaryScreen()
        area = screen.availableGeometry()
        center = self.dashboard.frameGeometry().center() if self.dashboard.isVisible() else area.center()
        self.move(max(area.left(), min(center.x() - 230, area.right() - 459)),
                  max(area.top(), min(center.y() - 195, area.bottom() - 389)))
        self.show()
        self.raise_()
        self.activateWindow()
        (self.reason if mode == "form" else self.primary).setFocus()

    def confirm(self):
        if self.mode == "form":
            self.client.request_extra(self.reason.text())
        elif self.mode == "error":
            self.open_form()
        else:
            self.accept()

    def reject(self):
        self.reason.clear()
        super().reject()
