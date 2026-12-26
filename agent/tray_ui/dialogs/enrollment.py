"""Figma-styled Device Enrollment dialog for Child Tray UI (Contract v1 §2.1)."""

from __future__ import annotations

import os
import re
from typing import Callable

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QDialog, QFrame, QLineEdit, QPushButton

from ..components.dashboard import label
from ..resources import current_theme, stylesheet

_CODE_ALNUM_RE = re.compile(r"^[A-Z0-9]{8}$")


def normalize_enroll_code(raw: str) -> str:
    """Normalize an 8-character enrollment code to XXXX-XXXX format."""
    cleaned = re.sub(r"[^A-Za-z0-9]", "", (raw or "").strip()).upper()
    if len(cleaned) > 8:
        cleaned = cleaned[:8]
    if len(cleaned) > 4:
        return f"{cleaned[:4]}-{cleaned[4:]}"
    return cleaned


def validate_enroll_inputs(server_url: str, enroll_code: str) -> tuple[str | None, str, str]:
    """Validate server URL and 8-char enroll code. Returns (error_msg, clean_url, clean_code)."""
    url = (server_url or "").strip().rstrip("/")
    if not url or not (url.startswith("https://") or url.startswith("http://")):
        return "Địa chỉ kết nối chưa đúng định dạng (ví dụ https://192.168.1.10:8443).", url, ""
    code = normalize_enroll_code(enroll_code)
    alnum = code.replace("-", "")
    if not _CODE_ALNUM_RE.match(alnum):
        return "Mã ghép đôi phải gồm đúng 8 ký tự chữ hoặc số (dạng XXXX-XXXX).", url, code
    return None, url, code


_TECH_MARKERS = (
    "certificate pinning",
    "root ca",
    "sha-256",
    "sha256",
    "tls",
    "ssl",
    "handshake",
    "http ",
    "https://",
    "http://",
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
    "getaddrinfo",
    "socket",
    "exception",
)


def _friendly_enroll_error(raw: str, code: str = "") -> str:
    """Chuyển đổi mọi thông báo lỗi kỹ thuật sang tiếng Việt thân thiện, dễ hiểu."""
    text = f"{code or ''} {raw or ''}".strip()
    low = text.lower()
    if any(
        tok in low
        for tok in (
            "certificate pinning",
            "root ca",
            "sha-256",
            "sha256",
            "certificate",
            "pinning",
            "tls",
            "ssl",
            "handshake",
            "chứng chỉ",
        )
    ):
        return (
            "Không thể xác minh kết nối an toàn tới máy chủ gia đình. "
            "Hãy kiểm tra lại chứng chỉ bảo mật hoặc nhờ bố mẹ hỗ trợ."
        )
    if any(
        tok in low
        for tok in (
            "invalid_code",
            "expired",
            "already_used",
            "enroll_code",
            "mã ghép đôi",
            "hết hạn",
            "không hợp lệ",
            "http 400",
            "http 404",
            "http 409",
            "http 410",
            " 400",
            " 404",
            " 410",
            "invalid",
        )
    ):
        return "Mã ghép đôi không đúng hoặc đã hết hạn. Hãy nhờ bố mẹ tạo mã mới."
    if any(tok in low for tok in ("rate_limit", "429", "too many", "quá nhiều")):
        return "Bạn đã thử quá nhiều lần. Vui lòng chờ một lát rồi thử lại nhé."
    if any(tok in low for tok in ("revoked", "401", "403", "thu hồi", "không có quyền")):
        return "Thiết bị chưa được phép ghép đôi lúc này. Hãy nhờ bố mẹ kiểm tra lại."
    if any(
        tok in low
        for tok in (
            "timeout",
            "timed out",
            "connectionrefused",
            "connection refused",
            "connectionerror",
            "connecterror",
            "errno",
            "winerror",
            "unreachable",
            "disconnected",
            "network",
            "socket",
            "getaddrinfo",
            "name or service",
            "dns",
            "failed to establish",
            "http 50",
            "kết nối",
        )
    ):
        return "Không thể kết nối tới máy chủ gia đình lúc này. Hãy kiểm tra mạng và địa chỉ kết nối."
    clean = (raw or "").strip()
    if not clean or any(tok in clean.lower() for tok in _TECH_MARKERS):
        return "Không thể ghép đôi thiết bị lúc này. Hãy kiểm tra lại mã ghép đôi hoặc nhờ bố mẹ hỗ trợ."
    return clean


def default_live_enroll(server_url: str, enroll_code: str) -> dict:
    """Invoke Agent AuthManager.enroll() lazily (Windows live mode only)."""
    from agent.network.auth_manager import AuthError, AuthManager, DeviceRevokedError
    from agent.network.tls_client import CertificatePinningError

    auth = AuthManager(server_url=server_url)
    try:
        return auth.enroll(server_url=server_url, enroll_code=enroll_code)
    except CertificatePinningError as exc:
        raise RuntimeError(
            "Không thể xác minh kết nối an toàn tới máy chủ gia đình. "
            "Hãy kiểm tra lại chứng chỉ bảo mật hoặc nhờ bố mẹ hỗ trợ."
        ) from exc
    except (AuthError, DeviceRevokedError) as exc:
        raise RuntimeError(_friendly_enroll_error(str(exc))) from exc
    finally:
        auth.close()


class EnrollmentDialog(QDialog):
    """Modal dialog allowing parents to pair a child device with an 8-char enrollment code."""

    enrolled = Signal(object)

    def __init__(
        self,
        parent=None,
        *,
        is_demo: bool = False,
        live_client=None,
        enroll_handler: Callable[[str, str], dict] | None = None,
        default_server: str | None = None,
    ):
        super().__init__(parent, Qt.Dialog | Qt.FramelessWindowHint)
        self.setWindowModality(Qt.WindowModal)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setFixedSize(460, 476)
        self._feedback_tone = "default"
        self.apply_theme(current_theme())
        self.setWindowTitle("Familio · Ghép đôi thiết bị")

        self.is_demo = is_demo
        self._live_client = live_client
        self._enroll_handler = enroll_handler
        self._formatting = False
        self._awaiting_ipc = False
        if self._live_client is not None and hasattr(self._live_client, "enroll_finished"):
            self._live_client.enroll_finished.connect(self._on_ipc_enroll_finished)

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

        self.tag = label(panel, "GHÉP ĐÔI THIẾT BỊ", "tag", 29, 75, 148, 26, True)
        self.tag.setFixedWidth(self.tag.fontMetrics().horizontalAdvance("GHÉP ĐÔI THIẾT BỊ") + 24)
        self.title = label(panel, "Kích hoạt thiết bị trẻ", "title", 29, 108, 402, 32)
        self.body = label(
            panel,
            "Nhập địa chỉ kết nối Familio và mã ghép đôi 8 ký tự do bố mẹ tạo.",
            "body",
            29,
            144,
            402,
            38,
        )
        self.body.setWordWrap(True)
        self.body.setAlignment(Qt.AlignTop | Qt.AlignLeft)

        label(panel, "Địa chỉ kết nối gia đình", "caption", 29, 188, 402, 20)
        self.server_input = QLineEdit(panel)
        self.server_input.setAccessibleName("Địa chỉ máy chủ")
        self.server_input.setPlaceholderText("https://192.168.1.10:8443")
        self.server_input.setText(
            default_server
            if default_server is not None
            else os.getenv("FAMILIO_SERVER_URL", "https://127.0.0.1:8443")
        )
        self.server_input.setGeometry(29, 210, 402, 40)

        label(panel, "Mã ghép đôi (8 ký tự)", "caption", 29, 258, 402, 20)
        self.code_input = QLineEdit(panel)
        self.code_input.setAccessibleName("Mã ghép đôi")
        self.code_input.setPlaceholderText("VD: A7K9-M2P4")
        self.code_input.setMaxLength(9)
        self.code_input.setGeometry(29, 280, 402, 40)
        self.code_input.textChanged.connect(self._format_code)

        self.status_label = label(
            panel,
            "Chế độ mô phỏng: ghép đôi sẽ được xác nhận cục bộ." if is_demo else "Mã ghép đôi có hiệu lực trong 10 phút.",
            "hint",
            29,
            326,
            402,
            64,
        )
        self.status_label.setWordWrap(True)
        self.status_label.setAlignment(Qt.AlignTop | Qt.AlignLeft)

        self.secondary = QPushButton("Hủy", panel)
        self.secondary.setGeometry(29, 404, 195, 40)
        self.secondary.clicked.connect(self.reject)

        self.primary = QPushButton("Ghép đôi ngay", panel)
        self.primary.setObjectName("primary")
        self.primary.setGeometry(236, 404, 195, 40)
        self.primary.clicked.connect(self.submit)

        for btn in (close, self.secondary, self.primary):
            btn.setAutoDefault(False)
            btn.setCursor(Qt.PointingHandCursor)
        self.code_input.returnPressed.connect(self.submit)

    def apply_theme(self, mode: str | None = None):
        active = (mode or current_theme()).strip().lower()
        self.setStyleSheet(stylesheet("child_alert.qss", active))
        if hasattr(self, "status_label"):
            self._apply_feedback_color(getattr(self, "_feedback_tone", "default"), active)

    def _apply_feedback_color(self, tone: str, theme: str | None = None):
        is_dark = (theme or current_theme()).strip().lower() == "dark"
        palette = (
            {"danger": "#fca5a5", "success": "#6ee7b7", "default": "#94a3b8"}
            if is_dark
            else {"danger": "#b91c1c", "success": "#15803d", "default": "#64748b"}
        )
        color = palette.get(tone, palette["default"])
        self.status_label.setStyleSheet(f"color: {color};")

    def open(self):
        self.apply_theme(current_theme())
        super().open()

    def _format_code(self, text: str):
        if self._formatting:
            return
        self._formatting = True
        try:
            formatted = normalize_enroll_code(text)
            if formatted != text:
                self.code_input.setText(formatted)
                self.code_input.setCursorPosition(len(formatted))
        finally:
            self._formatting = False

    def _set_feedback(self, message: str, tone: str = "default"):
        self._feedback_tone = tone
        self.status_label.setText(message)
        self._apply_feedback_color(tone)

    def _on_ipc_enroll_finished(self, ok: bool, body: object):
        if not self._awaiting_ipc:
            return
        self._awaiting_ipc = False
        self.primary.setEnabled(True)
        info = body if isinstance(body, dict) else {}
        if ok:
            self._set_feedback("Ghép đôi thiết bị thành công!", "success")
            self.enrolled.emit(info)
            self.accept()
        else:
            raw_msg = str(info.get("message") or "")
            err_code = str(info.get("code") or "")
            self._set_feedback(_friendly_enroll_error(raw_msg, err_code), "danger")

    def submit(self):
        err, clean_url, clean_code = validate_enroll_inputs(
            self.server_input.text(), self.code_input.text()
        )
        if err:
            self._set_feedback(err, "danger")
            return

        self.primary.setEnabled(False)
        self._set_feedback("Đang ghép đôi thiết bị…")

        # Chế độ live chuẩn: ủy quyền cho tiến trình Agent thực hiện AuthManager.enroll() qua IPC
        # (tránh lệch quyền DPAPI khi Agent chạy dưới SYSTEM/Admin và tự nạp nóng WS/Sync ngay)
        if self._enroll_handler is None and self._live_client is not None and hasattr(self._live_client, "enroll"):
            self._awaiting_ipc = True
            self._live_client.enroll(clean_url, clean_code)
            return

        try:
            if self._enroll_handler is not None:
                result = self._enroll_handler(clean_url, clean_code)
            elif self.is_demo:
                result = {
                    "device_id": f"demo-{clean_code.lower()}",
                    "child_id": 3,
                    "server_url": clean_url,
                    "demo": True,
                }
            else:
                result = default_live_enroll(clean_url, clean_code)
        except Exception as exc:
            self.primary.setEnabled(True)
            self._set_feedback(_friendly_enroll_error(str(exc)), "danger")
            return

        self.primary.setEnabled(True)
        self._set_feedback("Ghép đôi thiết bị thành công!", "success")
        self.enrolled.emit(result)
        self.accept()
