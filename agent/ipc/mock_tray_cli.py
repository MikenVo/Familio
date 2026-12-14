"""
Công cụ CLI giả lập Tray UI (`python -m agent.ipc.mock_tray_cli`) kiểm thử cục bộ
Windows Named Pipe `\\\\.\\pipe\\FamilioAgent` theo Hợp đồng giao tiếp v2 (`docs/api_contract_v2.md`).

Hỗ trợ:
- Gọi đơn lẻ từng lệnh chuẩn Hợp đồng 2: `ping`, `get_status`, `request_extra_time`, `force_sync`
  (kèm tùy chọn `raw` để kiểm thử gói lỗi / lệnh bị cấm), in JSON định dạng đẹp và độ trễ (ms).
- Chế độ tương tác liên tục (`--interactive` / `-i`) trên cửa sổ PowerShell thứ 2.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import shlex
import sys
import time
from typing import Any
import uuid

import pywintypes
import win32file
import win32pipe
import winerror

from agent.storage.db import TZ_UTC7

DEFAULT_PIPE_NAME: str = r"\\.\pipe\FamilioAgent"
MAX_CLIENT_READ_BYTES: int = 128 * 1024


class PipeClientError(RuntimeError):
    """Lỗi kết nối hoặc truyền nhận trên Windows Named Pipe."""


def _now_iso_utc7() -> str:
    return datetime.now(TZ_UTC7).replace(microsecond=0).isoformat()


def _pretty_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)


class NamedPipeTrayClient:
    """
    Máy khách Named Pipe NDJSON mô phỏng Tray UI (Session 1) kết nối tới Familio Agent.
    """

    def __init__(
        self,
        pipe_name: str = DEFAULT_PIPE_NAME,
        *,
        connect_timeout_sec: float = 5.0,
    ) -> None:
        self.pipe_name: str = pipe_name
        self.connect_timeout_sec: float = max(0.1, float(connect_timeout_sec))
        self._handle: Any = None
        self._recv_buf = bytearray()

    @property
    def is_connected(self) -> bool:
        return self._handle is not None

    def connect(self, timeout_sec: float | None = None) -> None:
        """Mở kết nối đọc/ghi thật tới Windows Named Pipe."""
        if self._handle is not None:
            return

        wait_sec = (
            self.connect_timeout_sec
            if timeout_sec is None
            else max(0.1, float(timeout_sec))
        )
        deadline = time.monotonic() + wait_sec
        last_err: Exception | None = None

        while True:
            try:
                self._handle = win32file.CreateFile(
                    self.pipe_name,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    0,
                    None,
                )
                self._recv_buf.clear()
                return
            except pywintypes.error as exc:
                last_err = exc
                remaining_ms = int((deadline - time.monotonic()) * 1000)
                if remaining_ms <= 0:
                    break
                if exc.winerror == winerror.ERROR_PIPE_BUSY:
                    try:
                        win32pipe.WaitNamedPipe(self.pipe_name, min(remaining_ms, 500))
                    except pywintypes.error:
                        time.sleep(0.05)
                    continue
                if exc.winerror == winerror.ERROR_FILE_NOT_FOUND:
                    time.sleep(0.05)
                    continue
                break

        raise PipeClientError(
            f"Không thể kết nối tới Named Pipe {self.pipe_name}: {last_err}"
        ) from last_err

    def close(self) -> None:
        """Đóng kết nối Named Pipe hiện tại."""
        if self._handle is not None:
            try:
                win32file.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None
        self._recv_buf.clear()

    def __enter__(self) -> NamedPipeTrayClient:
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def send_raw(self, raw_bytes: bytes) -> None:
        """Ghi nguyên khối byte ra Named Pipe."""
        if self._handle is None:
            raise PipeClientError("Chưa kết nối tới Named Pipe.")
        try:
            win32file.WriteFile(self._handle, raw_bytes)
        except pywintypes.error as exc:
            raise PipeClientError(f"Lỗi ghi dữ liệu lên Named Pipe: {exc}") from exc

    def read_line(self) -> bytes:
        """Đọc đúng một dòng NDJSON kết thúc bằng `\\n` từ Named Pipe."""
        if self._handle is None:
            raise PipeClientError("Chưa kết nối tới Named Pipe.")

        while True:
            nl_pos = self._recv_buf.find(b"\n")
            if nl_pos != -1:
                line = bytes(self._recv_buf[:nl_pos])
                del self._recv_buf[: nl_pos + 1]
                if line.endswith(b"\r"):
                    line = line[:-1]
                return line

            if len(self._recv_buf) > MAX_CLIENT_READ_BYTES:
                raise PipeClientError("Phản hồi từ Server vượt quá kích thước cho phép.")

            try:
                _hr, chunk = win32file.ReadFile(self._handle, 4096)
            except pywintypes.error as exc:
                raise PipeClientError(f"Kết nối Named Pipe đã bị đóng: {exc}") from exc

            if not chunk:
                raise PipeClientError("Named Pipe đã đóng trước khi nhận đủ bản tin.")
            self._recv_buf.extend(chunk)

    def read_json(self) -> dict[str, Any]:
        """Đọc và giải mã một bản tin JSON từ Named Pipe."""
        raw_line = self.read_line()
        try:
            parsed = json.loads(raw_line.decode("utf-8"))
        except Exception as exc:
            raise PipeClientError(f"Phản hồi không phải JSON hợp lệ: {exc}") from exc
        if not isinstance(parsed, dict):
            raise PipeClientError("Phản hồi JSON không phải đối tượng (object).")
        return parsed

    def send_raw_text(self, raw_text: str) -> tuple[dict[str, Any], float]:
        """Gửi một chuỗi thô (tự bổ sung `\\n` nếu thiếu) và đo độ trễ phản hồi (ms)."""
        payload = raw_text.encode("utf-8")
        if not payload.endswith(b"\n"):
            payload += b"\n"
        t0 = time.perf_counter()
        self.send_raw(payload)
        resp = self.read_json()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return resp, elapsed_ms

    def send_request(
        self,
        action: str,
        payload: dict[str, Any] | None = None,
        *,
        req_id: str | None = None,
        on_event: Any = None,
    ) -> tuple[dict[str, Any], float]:
        """
        Gửi một bản tin `request` chuẩn Hợp đồng 2 và chờ phản hồi `response` tương ứng.
        Trả về `(response_dict, elapsed_ms)`.
        """
        actual_id = req_id or f"req-{uuid.uuid4().hex[:8]}"
        frame = {
            "kind": "request",
            "id": actual_id,
            "action": action,
            "timestamp": _now_iso_utc7(),
            "payload": dict(payload or {}),
        }
        encoded = (
            json.dumps(frame, separators=(",", ":"), ensure_ascii=False) + "\n"
        ).encode("utf-8")

        t0 = time.perf_counter()
        self.send_raw(encoded)

        while True:
            msg = self.read_json()
            if msg.get("kind") == "event":
                if callable(on_event):
                    on_event(msg)
                continue
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return msg, elapsed_ms


def _print_response(label: str, response: dict[str, Any], elapsed_ms: float) -> None:
    print(f"\n[{label}] Thời gian phản hồi: {elapsed_ms:.2f} ms")
    print(_pretty_json(response))


def _print_interactive_help() -> None:
    print(
        """
Các lệnh hỗ trợ (Hợp đồng giao tiếp v2):
  ping                                  - Kiểm tra kết nối tới Agent
  get_status | status                   - Lấy trạng thái thời gian, khóa, Fail-Open, nhóm ứng dụng
  request_extra_time <phút> [lý do...]  - Gửi yêu cầu xin thêm giờ (5..120 phút, giới hạn 60s/lần)
  extra <phút> [lý do...]               - Viết tắt của request_extra_time
  force_sync | sync                     - Yêu cầu đồng bộ chính sách ngay (giới hạn 10s/lần)
  report_idle <giây>                    - Báo cáo thời gian không thao tác (idle_sec) lên Agent Session 0
  raw <chuỗi JSON hoặc văn bản thô>     - Gửi payload tùy ý để kiểm thử bảo mật/lỗi
  help                                  - Hiển thị hướng dẫn
  quit | exit                           - Thoát chế độ tương tác
""".strip()
    )


def _run_interactive(client: NamedPipeTrayClient) -> int:
    print("=" * 78)
    print("FAMILIO MOCK TRAY CLI — CHẾ ĐỘ TƯƠNG TÁC (HỢP ĐỒNG 2)")
    print(f"- Đã kết nối Named Pipe: {client.pipe_name}")
    print("- Gõ 'help' để xem danh sách lệnh, 'quit' hoặc Ctrl+C để thoát.")
    print("=" * 78)
    _print_interactive_help()

    def _show_event(ev: dict[str, Any]) -> None:
        print("\n[SỰ KIỆN ĐẨY TỪ AGENT]")
        print(_pretty_json(ev))

    while True:
        try:
            line = input("\ntray> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[THOÁT] Đã đóng Mock Tray CLI.")
            return 0

        if not line:
            continue

        if line.lower().startswith("raw "):
            raw_content = line[4:]
            try:
                resp, ms = client.send_raw_text(raw_content)
                _print_response("raw", resp, ms)
            except PipeClientError as exc:
                print(f"[LỖI KẾT NỐI] {exc}")
                return 1
            continue

        try:
            parts = shlex.split(line)
        except ValueError as exc:
            print(f"[LỖI CÚ PHÁP] {exc}")
            continue

        cmd = parts[0].lower()
        if cmd in ("quit", "exit", "q"):
            print("[THOÁT] Đã đóng Mock Tray CLI.")
            return 0
        if cmd in ("help", "?"):
            _print_interactive_help()
            continue

        try:
            if cmd == "ping":
                resp, ms = client.send_request("ping", {}, on_event=_show_event)
                _print_response("ping", resp, ms)
            elif cmd in ("get_status", "status"):
                resp, ms = client.send_request("get_status", {}, on_event=_show_event)
                _print_response("get_status", resp, ms)
            elif cmd in ("force_sync", "sync"):
                resp, ms = client.send_request("force_sync", {}, on_event=_show_event)
                _print_response("force_sync", resp, ms)
            elif cmd in ("report_idle", "report_activity", "tray_heartbeat"):
                if len(parts) < 2:
                    print("Cách dùng: report_idle <số_giây_không_âm> (ví dụ: report_idle 0 hoặc report_idle 320)")
                    continue
                try:
                    idle_sec = float(parts[1])
                except ValueError:
                    print("[LỖI] Giá trị idle_sec phải là số thực không âm (>= 0).")
                    continue
                resp, ms = client.send_request(
                    "report_activity",
                    {"idle_sec": idle_sec},
                    on_event=_show_event,
                )
                _print_response("report_activity", resp, ms)
            elif cmd in ("request_extra_time", "extra"):
                if len(parts) < 2:
                    print("Cách dùng: request_extra_time <số_phút_5_đến_120> [lý do]")
                    continue
                try:
                    mins = int(parts[1])
                except ValueError:
                    print("[LỖI] Số phút phải là số nguyên (5..120).")
                    continue
                reason = " ".join(parts[2:]) if len(parts) > 2 else "Xin thêm giờ học tập"
                resp, ms = client.send_request(
                    "request_extra_time",
                    {"requested_minutes": mins, "reason": reason},
                    on_event=_show_event,
                )
                _print_response("request_extra_time", resp, ms)
            else:
                # Cho phép gửi thẳng tên action lạ để kiểm chứng phản hồi UNKNOWN_ACTION / FORBIDDEN
                resp, ms = client.send_request(parts[0], {}, on_event=_show_event)
                _print_response(parts[0], resp, ms)
        except PipeClientError as exc:
            print(f"[LỖI KẾT NỐI] {exc}")
            print("Gợi ý: Kiểm tra xem `python -m agent.ipc.pipe_server` có đang chạy không.")
            return 1


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m agent.ipc.mock_tray_cli",
        description=(
            "CLI giả lập Tray UI kết nối thực tế vào Windows Named Pipe "
            "(\\\\.\\pipe\\FamilioAgent) theo Hợp đồng giao tiếp v2."
        ),
    )
    parser.add_argument(
        "--pipe-name",
        type=str,
        default=DEFAULT_PIPE_NAME,
        help=f"Tên Windows Named Pipe cần kết nối (mặc định: {DEFAULT_PIPE_NAME}).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Thời gian chờ kết nối tối đa tính bằng giây (mặc định: 5.0).",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Mở chế độ gõ lệnh tương tác liên tục trên cửa sổ PowerShell.",
    )
    parser.add_argument(
        "--action",
        type=str,
        default=None,
        help="Tên hành động cần gọi một lần: ping, get_status, request_extra_time, force_sync (hoặc hành động tùy ý).",
    )
    parser.add_argument(
        "--minutes",
        type=int,
        default=15,
        help="Số phút xin thêm khi gọi action=request_extra_time (5..120, mặc định: 15).",
    )
    parser.add_argument(
        "--reason",
        type=str,
        default="Em cần nộp bài tập Tin học trên web trường",
        help="Lý do xin thêm giờ khi gọi action=request_extra_time (tối đa 200 ký tự).",
    )
    parser.add_argument(
        "--idle-sec",
        type=float,
        default=0.0,
        help="Số giây idle gửi lên khi gọi action=report_activity / report_idle (mặc định: 0.0).",
    )
    parser.add_argument(
        "--raw",
        type=str,
        default=None,
        help="Gửi thẳng một chuỗi bản tin thô (dùng để kiểm thử JSON lỗi / lệnh cấm).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Điểm khởi chạy CLI `python -m agent.ipc.mock_tray_cli`."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = _build_cli_parser()
    args = parser.parse_args(argv)

    if not args.interactive and not args.action and args.raw is None:
        parser.print_help()
        return 0

    try:
        with NamedPipeTrayClient(
            pipe_name=args.pipe_name,
            connect_timeout_sec=float(args.timeout),
        ) as client:
            if args.interactive:
                return _run_interactive(client)

            if args.raw is not None:
                resp, ms = client.send_raw_text(args.raw)
                _print_response("raw", resp, ms)
                return 0 if resp.get("ok") else 1

            action_name = str(args.action).strip()
            alias_map = {
                "status": "get_status",
                "sync": "force_sync",
                "extra": "request_extra_time",
                "report_idle": "report_activity",
            }
            resolved_action = alias_map.get(action_name.lower(), action_name)
            payload: dict[str, Any] = {}
            if resolved_action == "request_extra_time":
                payload = {
                    "requested_minutes": int(args.minutes),
                    "reason": str(args.reason),
                }
            elif resolved_action in ("report_activity", "tray_heartbeat"):
                payload = {"idle_sec": float(args.idle_sec)}

            resp, ms = client.send_request(resolved_action, payload)
            _print_response(resolved_action, resp, ms)
            return 0 if resp.get("ok") else 1
    except PipeClientError as exc:
        print(
            f"[ĐANG KHÔNG KẾT NỐI ĐƯỢC DỊCH VỤ BẢO VỆ] {exc}",
            file=sys.stderr,
        )
        return 2
    except KeyboardInterrupt:
        print("\n[DỪNG] Người dùng hủy thực thi (Ctrl+C).")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
