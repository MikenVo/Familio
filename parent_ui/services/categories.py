"""Edit the group_budgets list in a child's policy draft, preserving its ordering."""
from copy import deepcopy
from pathlib import PureWindowsPath
import re

HASH = re.compile(r"[0-9a-fA-F]{64}")
HASH_KEYS = ("sha256", "sha256_list", "hashes", "sha256_hashes")
EXE_KEYS = ("exe_names", "exe_name", "exe", "exes", "aliases", "process_names")


def tokens(rule, keys):
    values = set()
    for key in keys:
        raw = rule.get(key, [])
        for val in ([raw] if isinstance(raw, str) else raw or []):
            if isinstance(val, str) and val.strip():
                values.add(val.strip().lower())
    return values


def title(rule):
    if isinstance(rule, str):
        return rule
    return str(rule.get("app_name") or rule.get("name") or rule.get("label") or rule.get("sha256") or "Quy tắc ứng dụng")


def identity(rule):
    if isinstance(rule, str):
        token = rule.strip().lower()
        return ({token}, set(), set()) if HASH.fullmatch(token) else (set(), {token}, {token})
    hashes = tokens(rule, HASH_KEYS)
    names = {PureWindowsPath(x).name for x in tokens(rule, EXE_KEYS)}
    name = title(rule).strip().lower()
    hints = set(names)
    if name.endswith(".exe"):
        hints.add(PureWindowsPath(name).name)
        if not rule.get("sha256_only"):
            names.add(PureWindowsPath(name).name)
    return hashes, names, hints


def overlaps(left, right):
    h1, n1, hints1 = identity(left)
    h2, n2, hints2 = identity(right)
    return bool(h1 & h2 or n1 & n2 or (h1 and hints1 & n2) or (h2 and hints2 & n1))


def make_rule(name, digest, original=None):
    name, digest = name.strip(), digest.strip().lower()
    if digest and not HASH.fullmatch(digest):
        raise ValueError("Mã nhận diện ứng dụng phải gồm đúng 64 ký tự hợp lệ.")
    if name and (PureWindowsPath(name).name != name or "/" in name):
        raise ValueError("Nhập tên tệp ứng dụng hợp lệ, ví dụ paint.exe.")
    rule = deepcopy(original) if isinstance(original, dict) else {}
    if name:
        rule["name"] = name
        if "app_name" in rule:
            rule["app_name"] = name
    else:
        rule.pop("name", None)
        rule.pop("app_name", None)
    if digest:
        rule["sha256"] = digest
    elif isinstance(rule.get("sha256"), str):
        rule.pop("sha256", None)
    hashes, names, _ = identity(rule)
    if not hashes and not names:
        raise ValueError("Cần nhập tên tệp ứng dụng hoặc mã nhận diện để hệ thống áp dụng quy tắc.")
    return rule


def add_group(groups, group_id, limit):
    key = group_id.strip()
    if not key or any(g["group_id"].strip() == key for g in groups):
        raise ValueError("Tên danh mục không được để trống và chưa được sử dụng.")
    group = {"group_id": key, "daily_limit_min": limit, "apps": []}
    hits = conflicts(groups, direct_rule(group))
    if hits:
        raise ValueError("Tên danh mục này đang trùng với ứng dụng trong nhóm " + ", ".join(hits))
    groups.append(group)
    return group


def direct_rule(group):
    return {"app_name": group.get("app_name") or group["group_id"],
            "sha256": group.get("sha256") or group.get("sha256_list") or group.get("hashes"),
            "exe_names": group.get("exe_names") or group.get("exes") or group.get("aliases"),
            "sha256_only": group.get("sha256_only", False)}


def conflicts(groups, rule, source=None, index=None):
    hits = []
    for group in groups:
        for i, member in enumerate(group.get("apps", [])):
            if group is source and i == index:
                continue
            if overlaps(rule, member):
                hits.append(group["group_id"])
        if overlaps(rule, direct_rule(group)):
            hits.append(group["group_id"])
    return list(dict.fromkeys(hits))


def put_rule(groups, target, rule, source=None, index=None):
    hits = conflicts(groups, rule, source, index)
    if hits:
        raise ValueError("Đã có quy tắc khớp trong danh mục " + ", ".join(hits) +
                         ". Dùng Chuyển ở quy tắc hiện có hoặc bỏ quy tắc trùng.")
    if source is target:
        source["apps"][index] = rule
    else:
        target.setdefault("apps", []).append(rule)
        if source is not None:
            source["apps"].pop(index)


def budget(value):
    return "Không giới hạn" if value is None else f"{value} phút"


def diff_label(rule):
    if isinstance(rule, dict) and rule.get("sha256"):
        return f"{title(rule)} [{rule['sha256']}]"
    return title(rule)


def category_diff(before, after):
    old = {g["group_id"]:g for g in before}
    new = {g["group_id"]:g for g in after}
    lines, removed, added = [], [], []
    for key in dict.fromkeys([*old, *new]):
        a, b = old.get(key, {}), new.get(key, {})
        if not a:
            lines.append(f"Thêm danh mục {key} · {budget(b['daily_limit_min'])}")
        elif not b:
            lines.append(f"Xóa danh mục {key}")
        elif a.get("daily_limit_min") != b.get("daily_limit_min"):
            lines.append(f"{key}: {budget(a.get('daily_limit_min'))} → {budget(b.get('daily_limit_min'))}")
        remaining = list(b.get("apps", []))
        for rule in a.get("apps", []):
            if rule in remaining:
                remaining.remove(rule)
            else:
                removed.append((key, rule))
        added.extend((key, rule) for rule in remaining)
    for src, rule in removed:
        match = next((pair for pair in added if pair[1] == rule and pair[0] != src), None)
        if match:
            lines.append(f"Chuyển {diff_label(rule)}: {src} → {match[0]}")
            added.remove(match)
        else:
            lines.append(f"Bỏ {diff_label(rule)} khỏi {src}")
    return lines + [f"Thêm {diff_label(rule)} vào {dst}" for dst,rule in added]
