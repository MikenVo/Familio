"""
Module thiết lập hệ thống nhật ký chạy nền cho Familio Windows Service (Bước 7).

Kết hợp 2 tầng nhật ký chuẩn sản phẩm thực tế:
1. **Rotating File Log (`RotatingFileHandler`)**:
   - Mặc định ghi ra `C:\\ProgramData\\Familio\\logs\\agent_service.log`.
   - Xoay vòng tự động: `maxBytes = 5 * 1024 * 1024` (5 MB), `backupCount = 3`, `encoding = "utf-8"`.
   - Gắn bộ lọc `SecretRedactingFilter` tự động che mọi `access_token`, `refresh_token`,
     `policy_secret`, `Authorization: Bearer ...` trước khi ghi xuống đĩa.
2. **Windows Event Log (`servicemanager.LogInfoMsg` / `LogWarningMsg` / `LogErrorMsg`)**:
   - Ghi các mốc vòng đời quan trọng: Service Start, Stop, Shutdown, DNS Restore, Unhandled Crash.
   - Luôn che bí mật và bọc `try...except` an toàn để không bao giờ gây lỗi khi chạy trong `pytest`
     hoặc ngoài môi trường Windows SCM.
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import re
from typing import Any

from agent.config import LOG_DIR

DEFAULT_SERVICE_LOG_FILENAME: str = "agent_service.log"
DEFAULT_LOG_MAX_BYTES: int = 5 * 1024 * 1024  # 5 MB
DEFAULT_LOG_BACKUP_COUNT: int = 3
SERVICE_LOG_FORMAT: str = (
    "[%(asctime)s] [%(levelname)s] [%(threadName)s] %(name)s: %(message)s"
)
SERVICE_LOG_DATEFMT: str = "%Y-%m-%d %H:%M:%S"

# Biểu thức chính quy nhận diện và che bí mật trước khi ghi log tệp hoặc Event Log
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # JSON key-value: "access_token": "..." / 'refresh_token': '...'
    (
        re.compile(
            r"""(["']?(?:access_token|refresh_token|policy_secret|enroll_code)["']?\s*[:=]\s*["']?)([^\s"',;}\]]+)(["']?)""",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\3",
    ),
    # Authorization: Bearer <token>
    (
        re.compile(r"(Bearer\s+)([A-Za-z0-9._\-+/=]+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
)


def redact_secrets(text: str) -> str:
    """Che toàn bộ giá trị `access_token`, `refresh_token`, `policy_secret`, `Bearer` trong chuỗi."""
    if not isinstance(text, str) or not text:
        return "" if text is None else str(text)
    redacted = text
    for pattern, repl in _SECRET_PATTERNS:
        redacted = pattern.sub(repl, redacted)
    return redacted


class SecretRedactingFilter(logging.Filter):
    """
    Bộ lọc `logging.Filter` tự động che bí mật trong thông điệp log và `exc_text`
    trước khi `RotatingFileHandler` định dạng và ghi xuống ổ đĩa.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            formatted_msg = record.getMessage()
            clean_msg = redact_secrets(formatted_msg)
            if clean_msg != formatted_msg:
                record.msg = clean_msg
                record.args = ()
            if record.exc_text:
                record.exc_text = redact_secrets(record.exc_text)
        except Exception:
            record.msg = "[LOG_REDACTION_ERROR]"
            record.args = ()
            record.exc_text = None
            record.exc_info = None
        return True


def _resolve_handler_path(handler: logging.Handler) -> Path | None:
    base_filename = getattr(handler, "baseFilename", None)
    if not base_filename:
        return None
    try:
        return Path(base_filename).resolve()
    except OSError:
        return None


def setup_service_logging(
    log_dir: Path | str = LOG_DIR,
    *,
    filename: str = DEFAULT_SERVICE_LOG_FILENAME,
    max_bytes: int = DEFAULT_LOG_MAX_BYTES,
    backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
    verbose: bool = False,
    logger_name: str | None = None,
) -> tuple[logging.Logger, RotatingFileHandler]:
    """
    Cấu hình `RotatingFileHandler` UTF-8 cho Windows Service và gắn `SecretRedactingFilter`.

    Trả về cặp `(logger, rotating_handler)`. Nếu logger đã gắn sẵn `RotatingFileHandler`
    trỏ tới cùng tệp log thì tái sử dụng (tránh nhân đôi dòng log khi khởi tạo lại).
    """
    target_dir = Path(log_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    log_file = (target_dir / filename).resolve()

    target_logger = logging.getLogger(logger_name) if logger_name else logging.getLogger()
    level = logging.DEBUG if verbose else logging.INFO
    target_logger.setLevel(level)

    # Kiểm tra trùng lặp handler cùng tệp đích
    for existing in target_logger.handlers:
        if (
            isinstance(existing, RotatingFileHandler)
            and _resolve_handler_path(existing) == log_file
        ):
            existing.setLevel(level)
            if not any(isinstance(f, SecretRedactingFilter) for f in existing.filters):
                existing.addFilter(SecretRedactingFilter())
            return target_logger, existing

    handler = RotatingFileHandler(
        filename=str(log_file),
        mode="a",
        maxBytes=max(1024, int(max_bytes)),
        backupCount=max(1, int(backup_count)),
        encoding="utf-8",
        delay=False,
    )
    handler.setLevel(level)
    handler.setFormatter(
        logging.Formatter(fmt=SERVICE_LOG_FORMAT, datefmt=SERVICE_LOG_DATEFMT)
    )
    handler.addFilter(SecretRedactingFilter())
    target_logger.addHandler(handler)

    # Giảm nhiễu từ các thư viện mạng ở chế độ mặc định
    if logger_name is None:
        logging.getLogger("httpx").setLevel(logging.WARNING)
        logging.getLogger("httpcore").setLevel(logging.WARNING)
        logging.getLogger("websockets").setLevel(logging.WARNING)

    return target_logger, handler


def teardown_service_logging(
    target_logger: logging.Logger,
    handler: logging.Handler | None = None,
) -> None:
    """Gỡ và đóng sạch file handle của `RotatingFileHandler` (an toàn trên Windows)."""
    handlers_to_close: list[logging.Handler] = (
        [handler]
        if handler is not None
        else [h for h in list(target_logger.handlers) if isinstance(h, RotatingFileHandler)]
    )
    for h in handlers_to_close:
        try:
            target_logger.removeHandler(h)
        except Exception:
            pass
        try:
            h.flush()
            h.close()
        except Exception:
            pass


def _write_windows_event_log(method_name: str, message: str) -> bool:
    """
    Ghi bản tin đã che bí mật vào Windows Event Log thông qua `servicemanager`.
    Luôn bọc `try...except` an toàn để không phát sinh lỗi ngoài môi trường SCM / trong pytest.
    """
    clean_msg = redact_secrets(str(message))
    try:
        import servicemanager

        fn: Any = getattr(servicemanager, method_name, None)
        if not callable(fn):
            return False
        fn(clean_msg)
        return True
    except Exception:
        return False


def log_event_info(message: str) -> bool:
    """Ghi sự kiện mức Information vào Windows Event Log (an toàn ngoài SCM)."""
    return _write_windows_event_log("LogInfoMsg", message)


def log_event_warning(message: str) -> bool:
    """Ghi sự kiện mức Warning vào Windows Event Log (an toàn ngoài SCM)."""
    return _write_windows_event_log("LogWarningMsg", message)


def log_event_error(message: str) -> bool:
    """Ghi sự kiện mức Error vào Windows Event Log (an toàn ngoài SCM)."""
    return _write_windows_event_log("LogErrorMsg", message)
