from dataclasses import dataclass

from parent_ui.state.family import FamilyState
from parent_ui.models import Device
from parent_ui.services.reports import UsageStatistics, action_name, today


@dataclass(frozen=True)
class DemoOverview:
    name: str
    devices: list[Device]
    report: UsageStatistics
    recent: str
    security: str
    quota: int
    requests: list


def summary(family: FamilyState, policies, remote):
    for child in family.profiles:
        devices = family.by_child[child.child_id]
        report = family.client.usage(child.child_id)
        key = "weekend" if today().weekday() >= 5 else "weekday"
        base_quota = policies.get(child.child_id).saved.data["daily_quota_min"][key]
        eff_quota = getattr(report, "effective_quota_min", None)
        quota = int(eff_quota) if eff_quota is not None and int(eff_quota) > 0 else int(base_quota)
        activity = family.client.audit_events(child.child_id)
        security = next((n.text for n in remote.notifications if n.category=="security"),"Chưa có cảnh báo")
        recent = f"{action_name(activity[0])} · {activity[0].target}" if activity else "Chưa có hoạt động"
        yield DemoOverview(child.name, devices, report, recent, security, quota, remote.for_child(child.child_id))


def duration(minutes):
    hours, rest = divmod(minutes, 60)
    if not hours:
        return f"{rest} phút"
    return f"{hours} giờ" + (f" {rest} phút" if rest else "")
