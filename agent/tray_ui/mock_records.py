"""Fixtures for the local dashboard. No transport or persistence."""
from dataclasses import dataclass
from datetime import datetime, timedelta

from .formatting import duration


@dataclass(frozen=True)
class Application:
    name: str
    site: str
    category: str
    icon: str
    seconds: int


@dataclass(frozen=True)
class Change:
    kind: str
    action: str
    actor: str
    when: datetime
    ip: str
    before: str
    after: str


@dataclass(frozen=True)
class Notice:
    title: str
    body: str
    when: datetime
    icon: str


def records(now, sample):
    # Anchor the sample timeline before the local clock, including early mornings.
    anchor = now.replace(hour=14, minute=20, second=0, microsecond=0)
    if anchor > now:
        anchor = now.replace(second=0, microsecond=0)
    limit = duration(sample.daily_quota(now))
    mother, father = "Phụ huynh · Mẹ", "Phụ huynh · Bố"
    changes = (
        Change("Hạn mức", "Hạn mức hằng ngày", mother, anchor, "192.168.1.8",
               "1 giờ 45 phút / ngày", f"{limit} / ngày"),
        Change("Lịch tuần", "Lịch sử dụng buổi tối", mother, anchor - timedelta(minutes=75),
               "192.168.1.8", "Chưa có", "19:00 – 20:00"),
        Change("Xin giờ", "Yêu cầu thêm thời gian", mother, anchor - timedelta(minutes=100),
               "192.168.1.8", "Đang chờ", "Duyệt 15 phút"),
        Change("Ngân sách", "Quy tắc Trò chơi", father, anchor - timedelta(hours=18, minutes=10),
               "192.168.1.12", "20 phút", "30 phút"),
    )
    notices = (
        Notice("Hạn mức hôm nay đã cập nhật", f"Mẹ đã tăng hạn mức lên {limit} cho hôm nay.",
               changes[0].when, "time_active"),
        Notice("Lịch sử dụng đã thay đổi", f"Mẹ đã thêm khung giờ {changes[1].after}.",
               changes[1].when, "calendar_active"),
        Notice("Yêu cầu thêm thời gian được duyệt", "Mẹ đã đồng ý thêm 15 phút cho em.",
               changes[2].when, "check"),
        Notice("Ngân sách Trò chơi đã cập nhật", f"Bố đã đặt ngân sách Trò chơi là {changes[3].after}.",
               changes[3].when, "shield"),
        Notice("Máy đã được khóa", "Thiết bị đã hết thời gian sử dụng trong ngày.",
               anchor - timedelta(days=2), "lock"),
        Notice("Chế độ tạm nghỉ", "Gia đình đã bật chế độ tạm nghỉ trong 30 phút.",
               anchor - timedelta(days=3), "pause"),
        Notice("Yêu cầu thêm thời gian bị từ chối", "Bố đã từ chối yêu cầu thêm 15 phút.",
               anchor - timedelta(days=4), "bell"),
    )
    return changes, notices
