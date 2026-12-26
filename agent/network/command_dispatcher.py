"""
Bộ điều phối lệnh khẩn thực tế (`CommandDispatcher`) cho Familio Agent (Bước 4b).

Đấu dây trực tiếp qua Dependency Injection với:
- `LocalStorage` (SQLite WAL: kiểm tra & lưu `command_id` chống thực thi trùng ở bảng `processed_commands`)
- `LocalDnsProxy`, `AppController`, `ScreenTimeEnforcer` (3 bộ cưỡng chế thực tế)
- `AuthManager` (giữ nguyên phiên DPAPI khi chạy `WIPE_LOCAL_DATA`; chỉ xóa khi bị thu hồi thật `403/4003`)
- `IpcPipeServer` / `on_add_time` (đẩy kết quả duyệt thêm giờ `extra_time_result` sang Tray UI khi thực thi `ADD_TIME`)
- `on_sync_policy` (callback tải, xác thực HMAC-SHA256 và nạp nóng Policy ngay lập tức)

Hỗ trợ đầy đủ 5 lệnh khẩn theo Hợp đồng 1 (`docs/api_contract_v1.md`):
1. `SYNC_POLICY`
2. `ADD_TIME`
3. `LOCK`
4. `UNLOCK`
5. `WIPE_LOCAL_DATA`
"""

from __future__ import annotations

from collections.abc import Callable
import inspect
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any

from agent.config import DATA_DIR
from agent.enforcer.screentime import lock_workstation
from agent.storage.db import LocalStorage

logger = logging.getLogger(__name__)

VALID_COMMAND_TYPES: frozenset[str] = frozenset({
    "SYNC_POLICY",
    "ADD_TIME",
    "LOCK",
    "UNLOCK",
    "WIPE_LOCAL_DATA",
    "PAUSE",
    "RESUME",
    "REWARD_TASK_CREATED",
    "REFRESH_APPS",
    "REFRESH_STATUS",
})


class CommandDispatchResult(dict[str, Any]):
    """
    Kết quả điều phối một lệnh khẩn từ Server.
    Kế thừa `dict` để tương thích đồng thời cả truy cập kiểu `res["already_processed"]`
    lẫn truy cập thuộc tính `res.already_processed`.
    """

    @property
    def command_id(self) -> int:
        return int(self["command_id"])

    @property
    def cmd_type(self) -> str:
        return str(self["type"])

    @property
    def type(self) -> str:
        return str(self["type"])

    @property
    def status(self) -> str:
        return str(self["status"])

    @property
    def executed_at(self) -> int:
        return int(self["executed_at"])

    @property
    def detail(self) -> str:
        return str(self["detail"])

    @property
    def already_processed(self) -> bool:
        return bool(self["already_processed"])

    @property
    def ws_ack(self) -> dict[str, Any]:
        """Gói xác nhận `ACK` chuẩn WebSocket (Mục 3.2 Hợp đồng 1)."""
        return dict(self["ws_ack"])

    @property
    def rest_ack(self) -> dict[str, Any]:
        """Body JSON xác nhận `ACK` chuẩn REST `POST /api/v1/commands/{id}/ack` (Mục 2.6 Hợp đồng 1)."""
        return dict(self["rest_ack"])


class CommandDispatcher:
    """
    Bộ điều phối lệnh khẩn có chống thực thi trùng (`Idempotent Command Execution`)
    lưu bền vững trong SQLite (`LocalStorage.processed_commands`).
    """

    def __init__(
        self,
        storage: LocalStorage,
        dns_proxy: Any = None,
        app_controller: Any = None,
        screentime: Any = None,
        auth_manager: Any = None,
        on_sync_policy: Callable[..., Any] | None = None,
        safe_mode: bool = False,
        *,
        now_fn: Callable[[], int | float] | None = None,
        pipe_server: Any = None,
        on_add_time: Callable[[dict[str, Any]], None] | None = None,
        on_refresh_apps: Callable[[], Any] | None = None,
        on_refresh_status: Callable[[], Any] | None = None,
    ) -> None:
        self.storage: LocalStorage = storage
        self.dns_proxy: Any = dns_proxy
        self.app_controller: Any = app_controller
        self.screentime: Any = screentime
        self.auth_manager: Any = auth_manager
        self.on_sync_policy: Callable[..., Any] | None = on_sync_policy
        self.safe_mode: bool = bool(safe_mode)
        self._now_fn: Callable[[], int | float] = now_fn or time.time
        self.pipe_server: Any = pipe_server
        self.on_add_time: Callable[[dict[str, Any]], None] | None = on_add_time
        self.on_refresh_apps: Callable[[], Any] | None = on_refresh_apps
        self.on_refresh_status: Callable[[], Any] | None = on_refresh_status
        self._lock = threading.RLock()

        # Thống kê số lần thực thi thực tế (không tính các lần bị chặn do trùng command_id)
        self.execution_counts: dict[str, int] = {t: 0 for t in VALID_COMMAND_TYPES}
        self.duplicate_count: int = 0
        self.simulated_lock_active: bool = False
        self.simulated_lock_reason: str = ""

    def set_sync_policy_callback(self, callback: Callable[..., Any] | None) -> None:
        """Gán hoặc cập nhật callback tải Policy mới khi nhận lệnh `SYNC_POLICY`."""
        self.on_sync_policy = callback

    def set_pipe_server(self, pipe_server: Any) -> None:
        """Gắn `IpcPipeServer` để đẩy sự kiện tức thời (`extra_time_result`) sang Tray UI."""
        self.pipe_server = pipe_server

    def set_add_time_callback(
        self, callback: Callable[[dict[str, Any]], None] | None
    ) -> None:
        """Gán hoặc cập nhật callback thông báo khi thực thi thành công lệnh `ADD_TIME`."""
        self.on_add_time = callback

    @staticmethod
    def _is_production_data_path(target_path: Path | str | None) -> bool:
        """
        Kiểm tra xem `target_path` có nằm trong thư mục hệ thống `C:\\ProgramData\\Familio`
        hay không. Khi `safe_mode=True`, không xóa dữ liệu trong `C:\\ProgramData\\Familio`,
        nhưng cho phép xóa bình thường trong `.runtime/agent` và thư mục test (`tmp_path`).
        """
        if target_path is None:
            return False
        try:
            resolved_target = Path(target_path).resolve()
            resolved_prod = (
                Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Familio"
            ).resolve()
            return (
                resolved_target == resolved_prod
                or resolved_prod in resolved_target.parents
            )
        except Exception:
            return False

    @staticmethod
    def _build_result(
        *,
        command_id: int,
        cmd_type: str,
        status: str,
        executed_at: int,
        detail: str,
        already_processed: bool,
    ) -> CommandDispatchResult:
        clean_status = "EXECUTED" if status.upper() == "EXECUTED" else "FAILED"
        ws_ack = {
            "msg_type": "ACK",
            "command_id": int(command_id),
            "status": clean_status,
            "executed_at": int(executed_at),
            "detail": str(detail),
        }
        rest_ack = {
            "status": clean_status,
            "executed_at": int(executed_at),
            "detail": str(detail),
        }
        return CommandDispatchResult(
            command_id=int(command_id),
            type=str(cmd_type),
            status=clean_status,
            executed_at=int(executed_at),
            detail=str(detail),
            already_processed=bool(already_processed),
            ws_ack=ws_ack,
            rest_ack=rest_ack,
        )

    def _invoke_sync_policy(self, latest_policy_version: int | None) -> Any:
        """Gọi callback `on_sync_policy` linh hoạt theo chữ ký hàm."""
        if self.on_sync_policy is None:
            # Nếu chưa gắn callback mạng, nạp nóng lại từ policy_cache cục bộ vào 3 Enforcer
            cached = self.storage.get_policy()
            policy_obj = cached["policy"] if cached and isinstance(cached.get("policy"), dict) else None
            for enf in (self.dns_proxy, self.app_controller, self.screentime):
                if enf is not None and hasattr(enf, "reload_policy"):
                    enf.reload_policy(policy_obj)
            return True

        cb = self.on_sync_policy
        try:
            sig = inspect.signature(cb)
            params = sig.parameters
            accepts_kwargs = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            kwargs: dict[str, Any] = {}
            if "force" in params or accepts_kwargs:
                kwargs["force"] = True
            if latest_policy_version is not None:
                if "latest_policy_version" in params or accepts_kwargs:
                    kwargs["latest_policy_version"] = int(latest_policy_version)
                elif "expected_version" in params:
                    kwargs["expected_version"] = int(latest_policy_version)
            if kwargs:
                return cb(**kwargs)
            if len(params) >= 1:
                first_param = next(iter(params.values()))
                if first_param.kind in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                ):
                    if latest_policy_version is not None and first_param.name in (
                        "latest_policy_version",
                        "version",
                        "expected_version",
                    ):
                        return cb(int(latest_policy_version))
                    if first_param.name == "force":
                        return cb(True)
            return cb()
        except TypeError:
            return cb()

    def _notify_add_time_result(
        self,
        *,
        command_id: int,
        minutes_f: float,
        payload: dict[str, Any],
    ) -> None:
        """
        Đẩy sự kiện `extra_time_result` chuẩn Hợp đồng 2 (Mục 4.2.E) sang Tray UI
        qua `IpcPipeServer` và/hoặc callback `on_add_time` ngay sau khi thực thi `ADD_TIME`.
        """
        granted_minutes = max(1, int(round(minutes_f)))
        req_id = str(payload.get("request_id") or "").strip()
        if not req_id and self.pipe_server is not None:
            consume_fn = getattr(
                self.pipe_server, "consume_last_extra_time_request_id", None
            )
            if callable(consume_fn):
                try:
                    last_id = consume_fn()
                    if isinstance(last_id, str) and last_id.strip():
                        req_id = last_id.strip()
                except Exception:
                    pass
        if not req_id:
            req_id = f"cmd-{command_id}"

        raw_msg = payload.get("message")
        task_title = str(payload.get("task_title") or "").strip() or None
        reason = str(payload.get("reason") or "").strip() or None
        message = (
            str(raw_msg).strip()
            if isinstance(raw_msg, str) and raw_msg.strip()
            else (
                f"Chúc mừng! Em được thưởng +{granted_minutes} phút vì hoàn thành nhiệm vụ: {task_title}"
                if task_title
                else f"Phụ huynh đã đồng ý cấp thêm {granted_minutes} phút sử dụng."
            )
        )

        event_payload: dict[str, Any] = {
            "request_id": req_id,
            "approved": True,
            "granted_minutes": granted_minutes,
            "message": message,
        }
        if task_title:
            event_payload["task_title"] = task_title
        if reason:
            event_payload["reason"] = reason

        if self.pipe_server is not None:
            try:
                if hasattr(self.pipe_server, "push_extra_time_result") and callable(
                    self.pipe_server.push_extra_time_result
                ):
                    self.pipe_server.push_extra_time_result(
                        request_id=req_id,
                        approved=True,
                        granted_minutes=granted_minutes,
                        message=message,
                        task_title=task_title,
                        reason=reason,
                    )
                elif hasattr(self.pipe_server, "broadcast_event") and callable(
                    self.pipe_server.broadcast_event
                ):
                    self.pipe_server.broadcast_event("extra_time_result", event_payload)
            except Exception as exc:
                logger.warning(
                    "Không thể đẩy sự kiện extra_time_result sang Tray UI (command_id=%s): %s",
                    command_id,
                    exc,
                )

        if callable(self.on_add_time):
            try:
                self.on_add_time({
                    "command_id": int(command_id),
                    **event_payload,
                })
            except Exception as exc:
                logger.warning(
                    "Lỗi trong callback on_add_time (command_id=%s): %s",
                    command_id,
                    exc,
                )

    def _execute_command_action(
        self,
        command_id: int,
        cmd_type: str,
        payload: dict[str, Any],
        exec_ts: int,
    ) -> tuple[str, str]:
        """
        Thực thi hành động tương ứng với từng loại lệnh khẩn.
        Trả về bộ `(status, detail)` theo chuẩn Hợp đồng 1 (`EXECUTED` hoặc `FAILED`).
        """
        if cmd_type == "SYNC_POLICY":
            raw_ver = payload.get("latest_policy_version")
            latest_ver = int(raw_ver) if raw_ver is not None else None
            sync_res = self._invoke_sync_policy(latest_ver)
            if sync_res is False or (
                isinstance(sync_res, dict)
                and (sync_res.get("ok") is False or sync_res.get("hmac_valid") is False)
            ):
                return "FAILED", "Policy sync or HMAC verification failed"
            self.execution_counts["SYNC_POLICY"] = (
                self.execution_counts.get("SYNC_POLICY", 0) + 1
            )
            if (
                isinstance(sync_res, dict)
                and sync_res.get("skipped")
                and self.pipe_server is not None
                and hasattr(self.pipe_server, "push_policy_updated")
            ):
                try:
                    self.pipe_server.push_policy_updated(
                        policy_version=int(sync_res.get("policy_version") or latest_ver or 0),
                    )
                except Exception:
                    pass
            ver_suffix = f" (version={latest_ver})" if latest_ver is not None else ""
            return "EXECUTED", f"Synchronized policy immediately{ver_suffix}"

        if cmd_type == "ADD_TIME":
            raw_minutes = payload.get("minutes")
            if raw_minutes is None:
                raw_minutes = payload.get("extra_minutes", 15)
            try:
                minutes_f = float(raw_minutes)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Trường 'minutes' trong ADD_TIME không hợp lệ: {raw_minutes!r}") from exc

            if minutes_f <= 0:
                raise ValueError(f"Số phút ADD_TIME phải > 0 (nhận được {minutes_f}).")

            minutes_val: int | float = (
                int(minutes_f) if minutes_f.is_integer() else minutes_f
            )
            added_sec = max(1, int(round(minutes_f * 60.0)))

            if self.screentime is not None and hasattr(self.screentime, "add_time"):
                self.screentime.add_time(minutes_val)
            else:
                state = self.storage.get_sync_state()
                current_bonus = int(state.get("bonus_quota_sec") or 0)
                self.storage.update_sync_state(
                    bonus_quota_sec=current_bonus + added_sec
                )

            self.execution_counts["ADD_TIME"] = (
                self.execution_counts.get("ADD_TIME", 0) + 1
            )
            self._notify_add_time_result(
                command_id=command_id,
                minutes_f=minutes_f,
                payload=payload,
            )
            return "EXECUTED", f"Added {minutes_val} minutes to daily quota"

        if cmd_type == "LOCK":
            reason = str(payload.get("reason") or "Phụ huynh yêu cầu tạm nghỉ").strip()
            if self.safe_mode:
                self.simulated_lock_active = True
                self.simulated_lock_reason = reason
                logger.info(
                    "[SAFE_MODE] Thực thi giả lập lệnh LOCK (command_id=%s, reason=%s) — không gọi Win32 LockWorkStation.",
                    command_id,
                    reason,
                )

            # Lệnh LOCK chủ động từ phụ huynh ưu tiên hơn PAUSE -> xóa pause_until trên các enforcer
            for enf in (self.app_controller, self.dns_proxy):
                if enf is not None and hasattr(enf, "set_pause_until"):
                    enf.set_pause_until(0)

            workstation_locked = True
            if self.screentime is not None and hasattr(self.screentime, "lock_now"):
                lock_res = self.screentime.lock_now(reason=reason, safe_mode=self.safe_mode)
                if isinstance(lock_res, dict) and "workstation_locked" in lock_res:
                    workstation_locked = bool(lock_res["workstation_locked"])
            else:
                self.storage.update_sync_state(
                    lock_active=True,
                    lock_reason=reason,
                    pause_until=0,
                )
                if not self.safe_mode:
                    workstation_locked = bool(lock_workstation())

            if not self.safe_mode and not workstation_locked:
                logger.error(
                    "[LOCK] Thực thi lệnh LOCK thất bại (command_id=%s): LockWorkStation() trả về False.",
                    command_id,
                )
                return "FAILED", "Không thể khóa màn hình Windows (LockWorkStation thất bại)"

            self.execution_counts["LOCK"] = (
                self.execution_counts.get("LOCK", 0) + 1
            )
            if self.pipe_server is not None and hasattr(
                self.pipe_server, "push_lock_countdown"
            ):
                try:
                    raw_grace = payload.get("grace_sec", 0)
                    grace_sec = max(0, int(raw_grace)) if isinstance(raw_grace, (int, float)) and not isinstance(raw_grace, bool) else 0
                    self.pipe_server.push_lock_countdown(
                        grace_sec=grace_sec,
                        reason="parent_lock",
                        message=f"Phụ huynh đã tạm khóa máy: {reason}",
                    )
                except Exception as exc:
                    logger.warning(
                        "Không thể đẩy sự kiện lock_countdown sang Tray UI (command_id=%s): %s",
                        command_id,
                        exc,
                    )
            detail_msg = (
                f"[SAFE_MODE] Workstation locked ({reason})"
                if self.safe_mode
                else "Workstation locked"
            )
            return "EXECUTED", detail_msg

        if cmd_type == "UNLOCK":
            reason = str(payload.get("reason") or "parent_unlock").strip()
            if self.safe_mode:
                self.simulated_lock_active = False
                self.simulated_lock_reason = ""
                logger.info(
                    "[SAFE_MODE] Thực thi giả lập lệnh UNLOCK (command_id=%s).",
                    command_id,
                )

            if self.screentime is not None and hasattr(self.screentime, "unlock_now"):
                self.screentime.unlock_now(reason=reason, safe_mode=self.safe_mode)
            else:
                self.storage.update_sync_state(
                    lock_active=False,
                    lock_remaining_sec=0.0,
                    lock_reason="",
                )

            self.execution_counts["UNLOCK"] = (
                self.execution_counts.get("UNLOCK", 0) + 1
            )
            if self.pipe_server is not None and hasattr(
                self.pipe_server, "push_device_unlocked"
            ):
                try:
                    self.pipe_server.push_device_unlocked(reason=reason)
                except Exception as exc:
                    logger.warning(
                        "Không thể đẩy sự kiện device_unlocked sang Tray UI (command_id=%s): %s",
                        command_id,
                        exc,
                    )
            detail_msg = (
                "[SAFE_MODE] Workstation unlocked"
                if self.safe_mode
                else "Workstation unlocked"
            )
            return "EXECUTED", detail_msg

        if cmd_type == "PAUSE":
            raw_until = payload.get("pause_until")
            raw_dur = payload.get("duration_min", 120)
            dur_min = max(1, min(240, int(raw_dur))) if raw_dur is not None else 120
            pause_until = (
                int(raw_until)
                if raw_until is not None and int(raw_until) > 0
                else (exec_ts + dur_min * 60)
            )
            self.storage.update_sync_state(pause_until=pause_until)
            for enf in (self.screentime, self.app_controller, self.dns_proxy):
                if enf is not None and hasattr(enf, "set_pause_until"):
                    enf.set_pause_until(pause_until)
            self.execution_counts["PAUSE"] = self.execution_counts.get("PAUSE", 0) + 1
            if self.pipe_server is not None and hasattr(self.pipe_server, "push_pause_updated"):
                try:
                    self.pipe_server.push_pause_updated(
                        pause_active=True,
                        pause_until=pause_until,
                        message=f"Phụ huynh đã bật chế độ tạm nghỉ ({dur_min} phút). Mọi giới hạn tạm thời được tạm dừng.",
                    )
                except Exception as exc:
                    logger.warning("Không thể đẩy sự kiện pause_updated sang Tray UI: %s", exc)
            return "EXECUTED", f"Paused enforcement until {pause_until} ({dur_min}m)"

        if cmd_type == "RESUME":
            self.storage.update_sync_state(pause_until=0)
            for enf in (self.screentime, self.app_controller, self.dns_proxy):
                if enf is not None and hasattr(enf, "set_pause_until"):
                    enf.set_pause_until(0)
            self.execution_counts["RESUME"] = self.execution_counts.get("RESUME", 0) + 1
            if self.pipe_server is not None and hasattr(self.pipe_server, "push_pause_updated"):
                try:
                    self.pipe_server.push_pause_updated(
                        pause_active=False,
                        pause_until=0,
                        message="Phụ huynh đã kết thúc chế độ tạm nghỉ. Các giới hạn đã được bật lại.",
                    )
                except Exception as exc:
                    logger.warning("Không thể đẩy sự kiện pause_updated sang Tray UI: %s", exc)
            return "EXECUTED", "Resumed enforcement immediately"

        if cmd_type == "WIPE_LOCAL_DATA":
            raw_wipe_ts = payload.get("wipe_before_ts")
            wipe_before_ts = (
                int(raw_wipe_ts)
                if raw_wipe_ts is not None
                else max(exec_ts + 86400, 4102444800)
            )

            deleted_events = 0
            if self.safe_mode and self._is_production_data_path(self.storage.db_path):
                logger.info(
                    "[SAFE_MODE] Bỏ qua xóa SQLite thật trong ProgramData (%s).",
                    self.storage.db_path,
                )
            else:
                deleted_events = self.storage.wipe_local_data(
                    wipe_before_ts=wipe_before_ts
                )

            if self.screentime is not None and hasattr(self.screentime, "reset_cycle"):
                self.screentime.reset_cycle()
            if self.app_controller is not None and hasattr(
                self.app_controller, "reset_usage"
            ):
                self.app_controller.reset_usage()
            if self.dns_proxy is not None and hasattr(self.dns_proxy, "cache"):
                try:
                    self.dns_proxy.cache.clear()
                except Exception:
                    pass

            # Theo Hợp đồng 1 (Mục 3.1): WIPE_LOCAL_DATA chỉ xóa sự kiện & cache hoạt động
            # cục bộ của trẻ, tuyệt đối GIỮ NGUYÊN DPAPI credentials, token trên RAM và
            # device_config để Agent gửi được ACK và tiếp tục đồng bộ vì thiết bị vẫn ACTIVE.
            self.execution_counts["WIPE_LOCAL_DATA"] = (
                self.execution_counts.get("WIPE_LOCAL_DATA", 0) + 1
            )
            if self.pipe_server is not None and hasattr(
                self.pipe_server, "push_data_wiped"
            ):
                try:
                    self.pipe_server.push_data_wiped(deleted_events=deleted_events)
                except Exception as exc:
                    logger.warning(
                        "Không thể đẩy sự kiện data_wiped sang Tray UI (command_id=%s): %s",
                        command_id,
                        exc,
                    )
            return (
                "EXECUTED",
                f"Wiped local activity data and caches (deleted_events={deleted_events})",
            )

        if cmd_type == "REWARD_TASK_CREATED":
            task_id = int(payload.get("task_id") or 0)
            title = str(payload.get("title") or "").strip()
            reward_min = max(1, int(payload.get("reward_min") or 5))
            msg = str(
                payload.get("message")
                or f"Bố mẹ vừa giao nhiệm vụ mới: \"{title}\" (+{reward_min} phút thưởng)."
            )
            self.execution_counts["REWARD_TASK_CREATED"] = (
                self.execution_counts.get("REWARD_TASK_CREATED", 0) + 1
            )
            if self.pipe_server is not None and hasattr(self.pipe_server, "push_reward_task_created"):
                try:
                    self.pipe_server.push_reward_task_created(
                        task_id=task_id,
                        title=title,
                        reward_min=reward_min,
                        message=msg,
                    )
                except Exception as exc:
                    logger.warning("Không thể đẩy reward_task_created sang Tray UI: %s", exc)
            return "EXECUTED", f"Notified reward task #{task_id}"

        if cmd_type == "REFRESH_APPS":
            self.execution_counts["REFRESH_APPS"] = (
                self.execution_counts.get("REFRESH_APPS", 0) + 1
            )
            if callable(self.on_refresh_apps):
                try:
                    self.on_refresh_apps()
                except Exception as exc:
                    logger.warning("Lỗi khi chạy callback on_refresh_apps: %s", exc)
            return "EXECUTED", "Refreshed user app list"

        if cmd_type == "REFRESH_STATUS":
            self.execution_counts["REFRESH_STATUS"] = (
                self.execution_counts.get("REFRESH_STATUS", 0) + 1
            )
            return "EXECUTED", "Refreshed device telemetry and events"

        raise ValueError(f"Loại lệnh khẩn không được hỗ trợ: {cmd_type!r}")

    def dispatch(self, command: dict[str, Any]) -> CommandDispatchResult:
        """
        Điều phối và thực thi một gói lệnh khẩn từ Server (qua WebSocket hoặc Heartbeat `pending_commands`).

        - Kiểm tra `command_id` trong bảng `processed_commands` của `LocalStorage`:
          + Nếu đã tồn tại -> bỏ qua không thực thi lại, tăng `duplicate_count` và trả về
            `CommandDispatchResult(..., already_processed=True)` để caller vẫn gửi `ACK`.
          + Nếu chưa tồn tại -> thực thi lệnh, lưu `command_id` vào SQLite và trả về
            `CommandDispatchResult(..., already_processed=False)`.
        """
        if not isinstance(command, dict):
            raise ValueError("Gói lệnh (command) phải là kiểu dict.")

        raw_id = command.get("command_id")
        if raw_id is None or isinstance(raw_id, bool):
            raise ValueError("Gói lệnh thiếu trường bắt buộc 'command_id'.")
        try:
            command_id = int(raw_id)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Giá trị command_id không hợp lệ: {raw_id!r}") from exc

        if command_id <= 0:
            raise ValueError(f"command_id phải là số nguyên dương (nhận được {command_id}).")

        cmd_type = str(command.get("type") or "").strip().upper()
        if not cmd_type:
            raise ValueError(f"Gói lệnh command_id={command_id} thiếu trường 'type'.")

        raw_payload = command.get("payload")
        payload: dict[str, Any] = (
            dict(raw_payload) if isinstance(raw_payload, dict) else {}
        )
        exec_ts = int(self._now_fn())

        trigger_refresh_status = False
        with self._lock:
            existing = self.storage.get_processed_command(command_id)
            if existing is not None:
                self.duplicate_count += 1
                logger.info(
                    "Bỏ qua lệnh trùng command_id=%s (type=%s) — đã xử lý trước đó, vẫn trả ACK.",
                    command_id,
                    cmd_type,
                )
                return self._build_result(
                    command_id=command_id,
                    cmd_type=existing.get("type") or cmd_type,
                    status=existing.get("status") or "EXECUTED",
                    executed_at=int(existing.get("executed_at") or exec_ts),
                    detail=str(existing.get("detail") or "Already executed"),
                    already_processed=True,
                )

            try:
                status, detail = self._execute_command_action(
                    command_id=command_id,
                    cmd_type=cmd_type,
                    payload=payload,
                    exec_ts=exec_ts,
                )
            except Exception as exc:
                logger.error(
                    "Lỗi khi thực thi lệnh command_id=%s (type=%s): %s",
                    command_id,
                    cmd_type,
                    exc,
                )
                status = "FAILED"
                detail = str(exc)

            self.storage.record_processed_command(
                command_id=command_id,
                cmd_type=cmd_type,
                status=status,
                detail=detail,
                executed_at=exec_ts,
            )

            result = self._build_result(
                command_id=command_id,
                cmd_type=cmd_type,
                status=status,
                executed_at=exec_ts,
                detail=detail,
                already_processed=False,
            )
            if (
                cmd_type == "REFRESH_STATUS"
                and status == "EXECUTED"
                and callable(self.on_refresh_status)
            ):
                trigger_refresh_status = True

        if trigger_refresh_status and callable(self.on_refresh_status):
            refresh_cb = self.on_refresh_status

            def _bg_refresh_status() -> None:
                try:
                    refresh_cb()
                except Exception as exc:
                    logger.warning("Lỗi khi chạy callback on_refresh_status: %s", exc)

            threading.Thread(
                target=_bg_refresh_status,
                name=f"FamilioCmdRefreshStatus-{command_id}",
                daemon=True,
            ).start()

        return result

    handle_command = dispatch
    execute = dispatch
