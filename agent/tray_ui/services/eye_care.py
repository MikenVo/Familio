"""20-20-20 eye-break reminder tracker (pure logic, unit-testable without Qt).

Tracks continuous active screen usage on the child's computer:
- Every 20 minutes (1200s) of active continuous usage, signals a gentle 20-20-20 break reminder
  (look ~6m / 20 feet away for 20 seconds).
- Automatically pauses and resets the continuous counter whenever the machine is locked,
  idle, in pause mode, disconnected, or resumes after a sleep jump (> max_delta_sec).
"""

from __future__ import annotations

DEFAULT_EYE_CARE_INTERVAL_SEC: float = 20.0 * 60.0  # 20 phút
DEFAULT_EYE_CARE_BREAK_SEC: int = 20  # 20 giây
DEFAULT_MAX_TICK_DELTA_SEC: float = 15.0


class EyeCareTracker:
    """Bộ đếm thời gian dùng liên tục cho nhắc nghỉ mắt 20-20-20 (F3)."""

    def __init__(
        self,
        *,
        interval_sec: float = DEFAULT_EYE_CARE_INTERVAL_SEC,
        break_sec: int = DEFAULT_EYE_CARE_BREAK_SEC,
        max_delta_sec: float = DEFAULT_MAX_TICK_DELTA_SEC,
    ) -> None:
        self.interval_sec: float = max(1.0, float(interval_sec))
        self.break_sec: int = max(5, int(break_sec))
        self.max_delta_sec: float = max(1.0, float(max_delta_sec))
        self.active_elapsed_sec: float = 0.0
        self.reminders_triggered: int = 0
        self.last_reset_reason: str = ""

    def reset(self, reason: str = "manual") -> None:
        """Đặt lại bộ đếm thời gian sử dụng liên tục về 0."""
        self.active_elapsed_sec = 0.0
        self.last_reset_reason = reason

    @property
    def remaining_sec(self) -> float:
        """Số giây hoạt động liên tục còn lại trước lần nhắc nghỉ mắt kế tiếp."""
        return max(0.0, self.interval_sec - self.active_elapsed_sec)

    def tick(
        self,
        dt_sec: float,
        *,
        is_active: bool,
        is_locked: bool = False,
        is_idle: bool = False,
        is_paused: bool = False,
    ) -> bool:
        """
        Cập nhật bộ đếm theo nhịp thời gian thực.
        Trả về True đúng 1 lần khi đủ `interval_sec` (mặc định 20 phút) sử dụng liên tục.
        Tự động tạm dừng và đặt lại về 0 khi khóa máy, nhàn rỗi, tạm nghỉ hoặc sleep jump.
        """
        if is_locked:
            self.reset("locked")
            return False
        if is_idle:
            self.reset("idle")
            return False
        if is_paused:
            self.reset("paused")
            return False
        if not is_active:
            self.reset("inactive")
            return False

        dt = float(dt_sec)
        if dt <= 0.0:
            return False
        if dt > self.max_delta_sec:
            # Máy vừa ngủ đông / sleep jump -> đặt lại chu kỳ mới
            self.reset("sleep_jump")
            return False

        self.active_elapsed_sec += dt
        if self.active_elapsed_sec >= self.interval_sec - 1e-9:
            self.active_elapsed_sec = 0.0
            self.reminders_triggered += 1
            self.last_reset_reason = "triggered"
            return True
        return False
