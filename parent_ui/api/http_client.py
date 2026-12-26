"""Production HTTPS API client for Parentio talking to OGK-Server (/api/v1/web/*).

Pure Python + httpx (no Qt dependency) so it can be unit-tested independently with
httpx.MockTransport or ASGI transport without requiring a running server.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta
import json
import os
from pathlib import Path
import ssl
import time
from typing import Any

import httpx

from parent_ui.api.remote_demo import (
    AuditEvent,
    CommandStatus,
    ExtraTimeRequest,
    Notification,
    PauseSession,
    RemoteCommand,
    RequestStatus,
)
from parent_ui.models import (
    ApiError,
    ChildProfile,
    Device,
    DeviceStatus,
    EnrollmentCode,
    ParentSession,
    RewardTask,
)
from parent_ui.models.policy import Policy, validate
from parent_ui.services.reports import ZONE, UsageStatistics, today

DEFAULT_SERVER_URL = "https://127.0.0.1:8443"
ONLINE_HEARTBEAT_WINDOW_SEC = 180


def _default_ca_cert() -> str | bool:
    env_ca = os.getenv("FAMILIO_CA_CERT", "").strip()
    if env_ca:
        return env_ca
    repo_root = Path(__file__).resolve().parents[2]
    for candidate in (
        repo_root / ".runtime" / "certs" / "root_ca.crt",
        repo_root / "server" / "certs" / "root_ca.crt",
        repo_root / "agent" / "certs" / "root_ca.crt",
    ):
        if candidate.is_file():
            return str(candidate)
    return True


def _build_ssl_verify(ca_cert: str | Path | bool | None) -> ssl.SSLContext | bool:
    if ca_cert is False:
        return False
    target = _default_ca_cert() if ca_cert is None else ca_cert
    if isinstance(target, (str, Path)) and Path(target).is_file():
        ctx = ssl.create_default_context(cafile=str(target))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx
    return True


def _parse_retry_after(headers: Any) -> int:
    raw = headers.get("retry-after") if headers is not None else None
    if not raw:
        return 0
    try:
        return max(0, int(round(float(str(raw).strip()))))
    except (ValueError, TypeError):
        return 0


def _parse_json_maybe(raw: Any) -> Any:
    if raw is None:
        return None
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except ValueError:
            return raw
    return raw


class LiveRemoteBridge:
    """Adapter exposing the RemoteDemo interface backed by real OGK-Server endpoints."""

    is_live = True

    def __init__(self, client: "HttpClient"):
        self.client = client
        self.requests: dict[int, ExtraTimeRequest] = {}
        self.commands: dict[str, RemoteCommand] = {}
        self.locked: dict[str, bool] = {}
        self.pauses: dict[str, Any] = {}
        self.restored: set[str] = set()
        self.notifications: list[Notification] = []
        self.audit: list[AuditEvent] = []
        self.failure: str | None = None
        self.selected: dict[int, str] = {}

    def check(self) -> None:
        self.client.family()

    def notify(self, text: str, category: str = "activity") -> None:
        self.notifications.insert(0, Notification(text, time.time(), category=category))

    def for_child(self, child_id: int) -> list[ExtraTimeRequest]:
        items = self.client.list_unlock_requests(child_id)
        for req in items:
            self.requests[req.id] = req
        return items

    def decide(self, key: int, approve: bool, elsewhere: bool = False) -> None:
        req = self.requests.get(key)
        minutes = req.minutes if req else 15
        res = self.client.decide_unlock_request(key, approve=approve, minutes=minutes)
        new_status = RequestStatus.APPROVED if res["status"] == "APPROVED" else RequestStatus.REJECTED
        if req is not None:
            req.status = new_status
        self.notify(f"Yêu cầu #{key} · {new_status.value}.")

    def command(self, device_id: str, lock: bool) -> None:
        cmd_type = "LOCK" if lock else "UNLOCK"
        payload = {"reason": "Phụ huynh yêu cầu tạm nghỉ"} if lock else {}
        res = self.client.send_command(device_id, cmd_type, payload)
        status = CommandStatus.WAITING if not res.get("delivered_ws") else CommandStatus.ACCEPTED
        self.commands[device_id] = RemoteCommand(
            device_id=device_id,
            kind=cmd_type,
            accepted_at=float(res.get("issued_at") or time.time()),
            status=status,
        )
        label_vi = "khóa thiết bị" if lock else "mở khóa thiết bị"
        self.notify(f"Đã gửi yêu cầu {label_vi}.")

    def send_extra_command(self, device_id: str, cmd_type: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        res = self.client.send_command(device_id, cmd_type, payload or {})
        self.commands[device_id] = RemoteCommand(
            device_id=device_id,
            kind=cmd_type,
            accepted_at=float(res.get("issued_at") or time.time()),
            status=CommandStatus.ACCEPTED if res.get("delivered_ws") else CommandStatus.WAITING,
        )
        friendly = {
            "LOCK": "khóa thiết bị",
            "UNLOCK": "mở khóa thiết bị",
            "ADD_TIME": "cộng thêm thời gian",
            "WIPE_LOCAL_DATA": "xóa lịch sử hoạt động",
        }.get(str(cmd_type).upper())
        if friendly:
            self.notify(f"Đã gửi yêu cầu {friendly}.")
        return res

    def refresh_device_commands(self, device_id: str) -> list[dict[str, Any]]:
        cmds = self.client.list_commands(device_id, limit=20)
        if cmds:
            latest = cmds[0]
            st_map = {
                "PENDING": CommandStatus.WAITING,
                "EXECUTED": CommandStatus.APPLIED,
                "FAILED": CommandStatus.FAILED,
            }
            self.commands[device_id] = RemoteCommand(
                device_id=device_id,
                kind=latest["type"],
                accepted_at=float(latest.get("issued_at") or time.time()),
                status=st_map.get(latest.get("status", "PENDING"), CommandStatus.WAITING),
            )
            if latest["status"] == "EXECUTED" and latest["type"] in ("LOCK", "UNLOCK"):
                self.locked[device_id] = latest["type"] == "LOCK"
        return cmds

    def sync_devices_pause(self, devices: list[Device]) -> None:
        now = time.time()
        for dev in devices:
            until = int(getattr(dev, "pause_until", 0) or 0)
            if until > now and dev.status == "ACTIVE":
                existing = self.pauses.get(dev.device_id)
                started = existing.started_at if existing else now
                self.pauses[dev.device_id] = PauseSession(started, float(until))
            elif dev.device_id in self.pauses:
                self.pauses.pop(dev.device_id, None)

    def pause(self, device_id: str, minutes: int = 120) -> None:
        res = self.client.pause_device(device_id, int(minutes))
        now = time.time()
        expires = float(res.get("pause_until") or (now + int(minutes) * 60))
        self.pauses[device_id] = PauseSession(now, expires)
        self.restored.discard(device_id)
        self.notify(f"Đã bật chế độ tạm nghỉ {int(minutes)} phút cho thiết bị.")

    def end_pause(self, device_id: str) -> None:
        self.client.resume_device(device_id)
        self.pauses.pop(device_id, None)
        self.restored.add(device_id)
        self.notify("Đã kết thúc chế độ tạm nghỉ, khôi phục kiểm soát.")

    def tick(self) -> bool:
        changed = False
        now = time.time()
        for dev_id, sess in list(self.pauses.items()):
            if now >= sess.expires_at:
                self.pauses.pop(dev_id, None)
                self.restored.add(dev_id)
                changed = True
        return changed

    def description(self, device_id: str) -> str:
        pause = self.pauses.get(device_id)
        if pause and pause.expires_at > time.time():
            rem_min = max(1, int((pause.expires_at - time.time() + 59) // 60))
            return f"Đang tạm nghỉ (còn {rem_min} phút)"
        return "Đã khóa" if self.locked.get(device_id) else "Đang hoạt động"


class HttpClient:
    """HTTPS client implementing ParentClient over OGK-Server /api/v1/web/* with Cookie + CSRF."""

    is_live = True

    def __init__(
        self,
        base_url: str | None = None,
        *,
        ca_cert: str | Path | bool | None = None,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ):
        self.base_url = (
            base_url
            if base_url is not None
            else os.getenv("FAMILIO_SERVER_URL", DEFAULT_SERVER_URL)
        ).strip().rstrip("/")
        self.ca_cert = ca_cert
        verify = True if transport is not None else _build_ssl_verify(ca_cert)
        self._http = httpx.Client(
            base_url=self.base_url,
            verify=verify,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )
        self.csrf_token: str = ""
        self.session: ParentSession | None = None
        self.active_email: str | None = None
        self.accounts: dict[str, Any] = {}
        self._remote: LiveRemoteBridge | None = None

    def close(self) -> None:
        self._http.close()

    def session_cookie(self) -> str:
        """Return current ogk_session cookie value for authenticating /api/v1/ws/parent."""
        return str(self._http.cookies.get("ogk_session") or "")

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        send_csrf: bool | None = None,
        is_login: bool = False,
    ) -> httpx.Response:
        headers: dict[str, str] = {}
        mutating = method.upper() in ("POST", "PUT", "PATCH", "DELETE")
        if (send_csrf if send_csrf is not None else (mutating and not is_login)) and self.csrf_token:
            headers["X-CSRF-Token"] = self.csrf_token
        try:
            resp = self._http.request(
                method.upper(),
                path,
                json=json_body,
                params=params,
                headers=headers,
            )
        except httpx.HTTPError as exc:
            raise ApiError("NETWORK") from exc

        if resp.status_code < 400:
            return resp

        err_code = ""
        try:
            body = resp.json()
            if isinstance(body, dict):
                err_code = str(body.get("error_code") or "")
        except ValueError:
            err_code = ""

        retry_after = _parse_retry_after(resp.headers)
        if resp.status_code == 429:
            mapped = "ACCOUNT_LOCKED" if err_code == "ACCOUNT_LOCKED" else "RATE_LIMIT"
            raise ApiError(mapped, retry_after or 60)
        if resp.status_code == 401:
            if is_login or err_code == "INVALID_CREDENTIALS":
                raise ApiError("INVALID_CREDENTIALS")
            self.session = None
            self.active_email = None
            self.csrf_token = ""
            raise ApiError("SESSION_EXPIRED")
        if resp.status_code == 403:
            raise ApiError("ACCESS_DENIED")
        if resp.status_code == 409:
            if err_code == "POLICY_VERSION_CONFLICT":
                raise ApiError("VERSION_CONFLICT")
            if err_code == "ALREADY_DONE":
                raise ApiError("ALREADY_DONE")
            raise ApiError(err_code or "CONFLICT")
        if resp.status_code in (400, 422):
            is_pwd_endpoint = "password" in path.lower()
            if err_code == "INVALID_CURRENT_PASSWORD":
                raise ApiError("INVALID_CREDENTIALS")
            if err_code in ("PASSWORD_UNCHANGED", "PASSWORD_TOO_SHORT"):
                raise ApiError("INVALID_NEW_PASSWORD")
            if err_code == "VALIDATION_ERROR" and is_pwd_endpoint:
                raise ApiError("INVALID_NEW_PASSWORD")
            raise ApiError(err_code or "INVALID_REQUEST")
        raise ApiError("NETWORK")

    # ------------------------------------------------------------------
    # First-Run Setup & Authentication (/api/v1/web/setup-*, /auth/*)
    # ------------------------------------------------------------------

    def setup_status(self) -> bool:
        """Trả về True nếu máy chủ đã có tài khoản phụ huynh, False nếu đang trống lần đầu."""
        resp = self._request("GET", "/api/v1/web/setup-status", send_csrf=False)
        data = resp.json()
        return bool(data.get("initialized", True))

    def setup_initial_parent(self, display_name: str, email: str, password: str) -> ParentSession:
        """Tạo tài khoản phụ huynh duy nhất khi DB trống (0 tài khoản) và đăng nhập ngay."""
        resp = self._request(
            "POST",
            "/api/v1/web/setup-initial-parent",
            json_body={
                "display_name": display_name.strip(),
                "email": email.strip().lower(),
                "password": password,
            },
            is_login=True,
        )
        data = resp.json()
        self.csrf_token = str(data.get("csrf_token") or "")
        self.active_email = str(data.get("email") or email.strip().lower())
        self.session = ParentSession(
            parent_id=int(data["parent_id"]),
            email=self.active_email,
            full_name=str(data.get("full_name") or display_name.strip()),
            role=str(data.get("role") or "parent"),
            expires_at=float(data.get("expires_at") or (time.time() + 12 * 3600)),
            csrf_token=self.csrf_token,
        )
        self._remote = LiveRemoteBridge(self)
        return self.session

    def login(self, email: str, password: str) -> ParentSession:
        resp = self._request(
            "POST",
            "/api/v1/web/auth/login",
            json_body={"email": email.strip().lower(), "password": password},
            is_login=True,
        )
        data = resp.json()
        self.csrf_token = str(data.get("csrf_token") or "")
        self.active_email = str(data.get("email") or email.strip().lower())
        self.session = ParentSession(
            parent_id=int(data["parent_id"]),
            email=self.active_email,
            full_name=str(data.get("full_name") or ""),
            role=str(data.get("role") or "parent"),
            expires_at=float(data.get("expires_at") or (time.time() + 12 * 3600)),
            csrf_token=self.csrf_token,
        )
        self._remote = LiveRemoteBridge(self)
        return self.session

    def me(self) -> ParentSession:
        resp = self._request("GET", "/api/v1/web/auth/me")
        data = resp.json()
        self.csrf_token = str(data.get("csrf_token") or self.csrf_token)
        self.active_email = str(data.get("email") or self.active_email or "")
        expires = self.session.expires_at if self.session else time.time() + 12 * 3600
        self.session = ParentSession(
            parent_id=int(data["parent_id"]),
            email=self.active_email,
            full_name=str(data.get("full_name") or ""),
            role=str(data.get("role") or "parent"),
            expires_at=expires,
            csrf_token=self.csrf_token,
        )
        return self.session

    def logout(self) -> None:
        if self.csrf_token:
            try:
                self._request("POST", "/api/v1/web/auth/logout")
            except ApiError:
                pass
        self._http.cookies.clear()
        self.csrf_token = ""
        self.session = None
        self.active_email = None
        self._remote = None

    def family(self) -> None:
        if self.session is None:
            raise ApiError("SESSION_EXPIRED")

    def change_password(self, current: str, password: str, confirmation: str) -> None:
        if len(password) < 10 or password != confirmation:
            raise ApiError("INVALID_NEW_PASSWORD")
        self._request(
            "POST",
            "/api/v1/web/auth/change-password",
            json_body={"current_password": current, "new_password": password},
        )

    # Alias so existing Insights.password() calls work transparently in live mode
    change_demo_password = change_password

    # ------------------------------------------------------------------
    # Children & Devices (/api/v1/web/children*, /api/v1/web/devices*)
    # ------------------------------------------------------------------

    def children(self) -> list[ChildProfile]:
        resp = self._request("GET", "/api/v1/web/children")
        rows = resp.json().get("children", [])
        return [
            ChildProfile(
                child_id=int(r["child_id"]),
                name=str(r["name"]),
                age_group=str(r.get("age_group") or "6-11"),
            )
            for r in rows
        ]

    def create_child(self, name: str, age_group: str = "6-11") -> ChildProfile:
        clean_name = name.strip()
        if not 1 <= len(clean_name) <= 100:
            raise ApiError("INVALID_PROFILE")
        resp = self._request(
            "POST",
            "/api/v1/web/children",
            json_body={"name": clean_name, "age_group": age_group or "6-11"},
        )
        data = resp.json()
        return ChildProfile(
            child_id=int(data["child_id"]),
            name=str(data["name"]),
            age_group=str(data.get("age_group") or "6-11"),
        )

    def update_child(self, child_id: int, name: str) -> ChildProfile:
        clean_name = name.strip()
        if not 1 <= len(clean_name) <= 100:
            raise ApiError("INVALID_PROFILE")
        resp = self._request(
            "PATCH",
            f"/api/v1/web/children/{int(child_id)}",
            json_body={"name": clean_name},
        )
        data = resp.json()
        return ChildProfile(
            child_id=int(data["child_id"]),
            name=str(data["name"]),
            age_group=str(data.get("age_group") or "6-11"),
        )

    def delete_child(self, child_id: int, *, force: bool = False) -> dict[str, Any]:
        resp = self._request(
            "DELETE",
            f"/api/v1/web/children/{int(child_id)}",
            params={"force": "true" if force else "false"},
        )
        return resp.json()

    def devices(self, child_id: int) -> list[Device]:
        resp = self._request("GET", f"/api/v1/web/children/{int(child_id)}/devices")
        rows = resp.json().get("devices", [])
        now = int(time.time())
        result: list[Device] = []
        for r in rows:
            status = str(r.get("status") or "ACTIVE").upper()
            hb = r.get("last_heartbeat_at")
            hb_int = int(hb) if hb is not None else None
            if status == "REVOKED":
                conn_state = DeviceStatus.REVOKED
            elif hb_int is not None and (now - hb_int) <= ONLINE_HEARTBEAT_WINDOW_SEC:
                conn_state = DeviceStatus.ONLINE
            else:
                conn_state = DeviceStatus.OFFLINE
            eff_name = str(r.get("display_name") or r.get("device_name") or r["device_id"])
            raw_host = str(r.get("hostname") or r.get("device_name") or "")
            p_until = int(r.get("pause_until") or 0)
            result.append(
                Device(
                    device_id=str(r["device_id"]),
                    child_id=int(r["child_id"]),
                    device_name=eff_name,
                    quota_used_sec=int(r.get("quota_used_sec") or 0),
                    os_version=str(r.get("os_version") or "Windows"),
                    agent_version=str(r.get("agent_version") or "1.0.0"),
                    status=status,
                    connection=conn_state,
                    last_heartbeat_at=hb_int,
                    tray_ui_alive=bool(r["tray_ui_alive"]) if r.get("tray_ui_alive") is not None else None,
                    fail_open_active=bool(r["fail_open_active"]) if r.get("fail_open_active") is not None else None,
                    hostname=raw_host,
                    pause_until=p_until if p_until > now else 0,
                )
            )
        if self._remote is not None:
            self._remote.sync_devices_pause(result)
        return result

    def enroll_code(self, child_id: int, device_display_name: str | None = None) -> EnrollmentCode:
        body = {"device_display_name": device_display_name.strip()} if device_display_name and device_display_name.strip() else None
        resp = self._request("POST", f"/api/v1/web/children/{int(child_id)}/enroll-code", json_body=body)
        data = resp.json()
        return EnrollmentCode(
            child_id=int(data["child_id"]),
            expires_at=int(data["expires_at"]),
            code=str(data["code"]),
        )

    def create_enroll_code_flexible(
        self,
        *,
        child_id: int | None = None,
        child_name: str | None = None,
        device_display_name: str | None = None,
    ) -> EnrollmentCode:
        payload: dict[str, Any] = {}
        if child_id is not None:
            payload["child_id"] = int(child_id)
        elif child_name and child_name.strip():
            payload["child_name"] = child_name.strip()
        else:
            raise ApiError("INVALID_PROFILE")
        if device_display_name and device_display_name.strip():
            payload["device_display_name"] = device_display_name.strip()
        resp = self._request("POST", "/api/v1/web/enroll-code", json_body=payload)
        data = resp.json()
        return EnrollmentCode(
            child_id=int(data["child_id"]),
            expires_at=int(data["expires_at"]),
            code=str(data["code"]),
            child_name=str(data.get("child_name") or ""),
            created_child=bool(data.get("created_child", False)),
        )

    def rename_device(self, device_id: str, display_name: str) -> dict[str, Any]:
        resp = self._request(
            "PATCH",
            f"/api/v1/web/devices/{device_id}",
            json_body={"display_name": display_name.strip()},
        )
        return resp.json()

    def pause_device(self, device_id: str, duration_min: int = 120) -> dict[str, Any]:
        resp = self._request(
            "POST",
            f"/api/v1/web/devices/{device_id}/pause",
            json_body={"duration_min": int(duration_min)},
        )
        return resp.json()

    def resume_device(self, device_id: str) -> dict[str, Any]:
        resp = self._request("POST", f"/api/v1/web/devices/{device_id}/resume")
        return resp.json()

    def list_tasks(self, child_id: int) -> list[RewardTask]:
        resp = self._request("GET", f"/api/v1/web/children/{int(child_id)}/tasks")
        return [
            RewardTask(
                task_id=int(t["task_id"]),
                child_id=int(t["child_id"]),
                title=str(t["title"]),
                reward_min=int(t["reward_min"]),
                status=str(t.get("status") or "PENDING"),
                created_at=int(t.get("created_at") or 0),
                completed_at=int(t["completed_at"]) if t.get("completed_at") is not None else None,
                child_done_at=int(t["child_done_at"]) if t.get("child_done_at") is not None else None,
            )
            for t in resp.json().get("tasks", [])
        ]

    def create_task(self, child_id: int, title: str, reward_min: int) -> RewardTask:
        resp = self._request(
            "POST",
            f"/api/v1/web/children/{int(child_id)}/tasks",
            json_body={"title": title.strip(), "reward_min": int(reward_min)},
        )
        t = resp.json()
        return RewardTask(
            task_id=int(t["task_id"]),
            child_id=int(t["child_id"]),
            title=str(t["title"]),
            reward_min=int(t["reward_min"]),
            status=str(t.get("status") or "PENDING"),
            created_at=int(t.get("created_at") or 0),
            completed_at=None,
            child_done_at=None,
        )

    def complete_task(self, task_id: int) -> dict[str, Any]:
        resp = self._request("POST", f"/api/v1/web/tasks/{int(task_id)}/complete")
        return resp.json()

    def delete_task(self, task_id: int) -> dict[str, Any]:
        resp = self._request("DELETE", f"/api/v1/web/tasks/{int(task_id)}")
        return resp.json()

    def list_child_apps(self, child_id: int) -> list[dict[str, Any]]:
        resp = self._request("GET", f"/api/v1/web/children/{int(child_id)}/apps")
        return list(resp.json().get("apps", []))

    def refresh_child_apps(self, child_id: int) -> dict[str, Any]:
        resp = self._request("POST", f"/api/v1/web/children/{int(child_id)}/apps/refresh")
        return resp.json()

    def refresh_child_data(self, child_id: int) -> dict[str, Any]:
        resp = self._request("POST", f"/api/v1/web/children/{int(child_id)}/refresh")
        return resp.json()

    def revoke(self, device_id: str) -> None:
        self._request("POST", f"/api/v1/web/devices/{device_id}/revoke")

    # ------------------------------------------------------------------
    # Policy Management (/api/v1/web/children/{child_id}/policy)
    # ------------------------------------------------------------------

    def get_policy(self, child_id: int) -> Policy:
        resp = self._request("GET", f"/api/v1/web/children/{int(child_id)}/policy")
        return Policy.from_json(resp.json())

    def update_policy(self, child_id: int, patch: dict[str, Any], expected_version: int) -> Policy:
        validate(patch)
        payload = {**patch, "expected_version": int(expected_version)}
        resp = self._request(
            "PUT",
            f"/api/v1/web/children/{int(child_id)}/policy",
            json_body=payload,
        )
        return Policy.from_json(resp.json())

    # ------------------------------------------------------------------
    # Commands & Unlock Requests
    # ------------------------------------------------------------------

    def send_command(self, device_id: str, cmd_type: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self._request(
            "POST",
            f"/api/v1/web/devices/{device_id}/command",
            json_body={"type": cmd_type, "payload": payload or {}},
        )
        return resp.json()

    def list_commands(self, device_id: str, limit: int = 50) -> list[dict[str, Any]]:
        resp = self._request(
            "GET",
            f"/api/v1/web/devices/{device_id}/commands",
            params={"limit": int(limit)},
        )
        return list(resp.json().get("commands", []))

    def list_unlock_requests(self, child_id: int, limit: int = 50) -> list[ExtraTimeRequest]:
        resp = self._request(
            "GET",
            f"/api/v1/web/children/{int(child_id)}/unlock-requests",
            params={"limit": int(limit)},
        )
        status_map = {
            "PENDING": RequestStatus.PENDING,
            "APPROVED": RequestStatus.APPROVED,
            "REJECTED": RequestStatus.REJECTED,
        }
        items: list[ExtraTimeRequest] = []
        for r in resp.json().get("unlock_requests", []):
            items.append(
                ExtraTimeRequest(
                    id=int(r["request_id"]),
                    child_id=int(child_id),
                    device_id=str(r["device_id"]),
                    reason=str(r.get("reason") or ""),
                    created_at=float(r.get("ts") or 0),
                    minutes=int(r.get("requested_minutes") or 15),
                    status=status_map.get(str(r.get("status") or "PENDING").upper(), RequestStatus.PENDING),
                )
            )
        return items

    def decide_unlock_request(
        self,
        request_id: int,
        *,
        approve: bool,
        minutes: int = 15,
        note: str = "",
    ) -> dict[str, Any]:
        resp = self._request(
            "POST",
            f"/api/v1/web/unlock-requests/{int(request_id)}/decision",
            json_body={"approve": bool(approve), "minutes": int(minutes), "note": str(note)},
        )
        return resp.json()

    def remote_demo(self) -> LiveRemoteBridge:
        self.family()
        if self._remote is None:
            self._remote = LiveRemoteBridge(self)
        return self._remote

    # ------------------------------------------------------------------
    # Reports, CSV Export, Audit Logs, Data Wipe (F3)
    # ------------------------------------------------------------------

    def usage(self, child_id: int, previous: bool = False, device_id: str | None = None) -> UsageStatistics:
        days_param = 14 if previous else 7
        resp = self._request(
            "GET",
            f"/api/v1/web/children/{int(child_id)}/reports",
            params={"days": days_param},
        )
        data = resp.json()
        now_day = today()
        start = now_day - timedelta(days=now_day.weekday() + 7 * int(previous))
        day_slots: list[int | None] = [None] * 7
        for row in data.get("daily_usage", []):
            try:
                d = date.fromisoformat(str(row["day"]))
            except (ValueError, KeyError):
                continue
            idx = (d - start).days
            if 0 <= idx < 7:
                day_slots[idx] = max(0, int(round(int(row.get("total_duration_sec") or 0) / 60)))

        apps_map: dict[tuple[str, str, str | None], int] = {}
        for row in data.get("top_apps", []):
            subj = str(row.get("subject") or "unknown")
            mins = max(0, int(round(int(row.get("total_duration_sec") or 0) / 60)))
            apps_map[(subj, device_id or "all", None)] = mins

        devices_map: dict[str, int] = {}
        for dev in self.devices(child_id):
            if device_id in (None, dev.device_id):
                devices_map[dev.device_id] = max(0, dev.quota_used_sec // 60)

        bonus_sec = int(data.get("bonus_quota_sec") or 0)
        eff_sec = data.get("effective_daily_quota_sec")
        rem_sec = data.get("remaining_sec")
        return UsageStatistics(
            start=start,
            days=day_slots,
            groups={},
            apps=apps_map,
            devices=devices_map,
            domains=list(data.get("top_domains", [])),
            blocked_summary=dict(data.get("blocked_summary", {})),
            unlock_requests=list(data.get("unlock_requests", [])),
            bonus_quota_min=max(0, int(round(bonus_sec / 60))),
            effective_quota_min=max(0, int(round(int(eff_sec) / 60))) if eff_sec is not None else None,
            remaining_min=max(0, int(round(int(rem_sec) / 60))) if rem_sec is not None else None,
        )

    def export_report_csv(self, child_id: int, days: int = 7) -> str:
        resp = self._request(
            "GET",
            f"/api/v1/web/children/{int(child_id)}/reports/export",
            params={"days": int(days)},
        )
        return resp.text

    def audit_events(self, child_id: int | None) -> tuple[AuditEvent, ...]:
        if child_id is None:
            profiles = self.children()
            if not profiles:
                return ()
            child_id = profiles[0].child_id
        resp = self._request(
            "GET",
            f"/api/v1/web/children/{int(child_id)}/audit-logs",
            params={"limit": 200, "offset": 0},
        )
        events: list[AuditEvent] = []
        for row in resp.json().get("audit_logs", []):
            events.append(
                AuditEvent(
                    actor=f"{row.get('actor_role', 'parent')} #{row.get('actor_id', 0)}",
                    timestamp=float(row.get("created_at") or 0),
                    target=str(row.get("child_id") if row.get("child_id") is not None else "system"),
                    action=str(row.get("action") or ""),
                    old_value=_parse_json_maybe(row.get("old_value_json")),
                    new_value=_parse_json_maybe(row.get("new_value_json")),
                    child_id=int(row["child_id"]) if row.get("child_id") is not None else None,
                    role=str(row.get("actor_role") or "parent"),
                    ip=str(row.get("ip_address") or ""),
                )
            )
        return tuple(events)

    def wipe_child_data(self, child_id: int) -> dict[str, Any]:
        resp = self._request("DELETE", f"/api/v1/web/children/{int(child_id)}/data")
        return resp.json()
