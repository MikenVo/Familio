from copy import deepcopy
from dataclasses import dataclass
from typing import NewType, TypedDict

from parent_ui.models import ApiError


class DailyQuota(TypedDict):
    weekday: int
    weekend: int


class CategoryBudget(TypedDict):
    group_id: str
    daily_limit_min: int | None


WeeklySchedule = list[list[int]]
PolicyVersion = NewType("PolicyVersion", int)


@dataclass
class Policy:
    data: dict

    @classmethod
    def from_json(cls, data):
        return cls(deepcopy(data))

    def to_json(self):
        return deepcopy(self.data)

    @property
    def version(self) -> PolicyVersion:
        return PolicyVersion(self.data["policy_version"])


def validate(patch):
    def minutes(value):
        if type(value) is not int or value < 0:
            raise ApiError("INVALID_MINUTES")

    if "daily_quota_min" in patch:
        quota = patch["daily_quota_min"]
        for key in ("weekday", "weekend"):
            minutes(quota.get(key))
    if "weekly_schedule" in patch:
        week = patch["weekly_schedule"]
        if len(week) != 7 or any(len(day) != 48 or any(type(x) is not int or x not in (0, 1) for x in day) for day in week):
            raise ApiError("INVALID_SCHEDULE")
    app_ctrl = patch.get("app_control")
    if isinstance(app_ctrl, dict):
        if "mode" in app_ctrl:
            mode = str(app_ctrl.get("mode") or "").strip().upper()
            if mode == "BLACKLIST":
                mode = "BLOCKLIST"
            if mode not in ("BLOCKLIST", "ALLOWLIST"):
                raise ApiError("INVALID_APP_CONTROL_MODE")
            app_ctrl["mode"] = mode
        for group in app_ctrl.get("group_budgets", []):
            if group.get("daily_limit_min") is not None:
                minutes(group["daily_limit_min"])
