# Báo cáo Kiểm định, Sửa lỗi & Chuẩn hóa Độc lập — Lượt 1 (Phase 1)

- **Dự án:** Familio (OpenGuard Kids)
- **Nhánh làm việc:** `main`
- **Mốc Backup cục bộ:** Tag `v0-pre-integration` tại SHA `9f1be298b5e661eb0356ba4186919a6e3ffd5f9a`
- **Phạm vi:** Kiểm định, vá lỗi, hoàn thiện và chuẩn hóa độc lập cả 4 phân hệ (Agent, Server, Child Tray UI, Parent UI) theo `docs/api_contract_v1.md`, `docs/api_contract_v2.md` và đặc tả đồ án (F1–F5, M4, M6). Chưa chạy ghép nối live giữa các phân hệ ở lượt này.

---

## 1. Quét tổng thể Repo, Xung đột Git & `.gitignore`

- **Xung đột Git:** `git grep -n -E "^(<<<<<<<|=======|>>>>>>>)"` → **0 dấu xung đột** (chỉ có các đường kẻ ASCII trong tệp log/báo cáo).
- **Cấu trúc 4 phân hệ trên `main`:**
  1. **Agent:** `agent/` (ngoài `agent/tray_ui/`), kiểm thử tại `tests/` (Miniconda `base` — Python 3.13.9).
  2. **Server:** `server/` (FastAPI + Uvicorn + SQLite WAL), môi trường riêng `.server-venv` (Python 3.13.7).
  3. **Child Tray UI:** `agent/tray_ui/` (PySide6 6.12.1 — Figma Child Dashboard), môi trường riêng `.venv` (Python 3.11.17).
  4. **Parent UI (`Parentio`):** `parent_ui/` (PySide6 6.12.1 + `httpx` — desktop app), dùng `.venv` (Python 3.11.17).
- **Rà soát `.gitignore` & tệp theo dõi:**
  - Xác nhận **0 tệp rác/nhạy cảm** (`*.db*`, `*.key`, `*.pem`, `*.dpapi`, `*.meta.json`, `.env`, `.venv/`, `.server-venv/`, `node_modules/`, `__pycache__/`, `.pytest_cache/`, `.tmp_test/`) bị Git theo dõi.
  - Bổ sung tường minh `node_modules/`, `*.db*`, `*.pem` vào `.gitignore`.
  - Xóa sạch `server/certs/jwt_secret.key` tạm phát sinh sau khi test Server.

---

## 2. Gói 1 — Agent (`agent/` ngoài `agent/tray_ui/`)

### Kết quả rà soát & chuẩn hóa
- Đối chiếu 100% với Hợp đồng v1 & v2 (F1–F5, M4, M6, lược đồ F3 7 trường, `group_budgets` với `group_id` & `daily_limit_min: null`, `ALLOWLIST`, `WIPE_LOCAL_DATA` bảo toàn DPAPI, `unlock_request` kèm `reason`, `extra_time_result`, Hybrid Idle `report_activity`, kháng lùi ngày ngoại tuyến).
- **Bổ sung hoàn thiện (Minh bạch F1/F2 cho chặn website):**
  - Thêm `"blocked_domain"` vào `VALID_IPC_EVENT_TYPES` và phương thức `push_domain_blocked(...)` trong `agent/ipc/pipe_server.py`.
  - Nối callback `dns_proxy.on_decision` trong `IpcPipeServer.attach_enforcer_callbacks()` (kèm bộ lọc trùng 5 giây theo SLD và chỉ phát cho `action == "BLOCK"`, bỏ qua probe `BLOCK_CANARY`) để đẩy thông báo chặn website sang Child Tray UI.
  - Bổ sung kiểm thử `test_06_dns_proxy_blocked_domain_pushes_ipc_event_with_dedup` trong `tests/test_ipc_server.py`.

### Kết quả nghiệm thu độc lập (Miniconda `base`)
- `C:\Users\LENOVO\miniconda3\python.exe -m pytest tests/ --ignore=tests/test_tray_ui.py --ignore=tests/test_dashboard.py -v`: **96/96 PASSED** (41.57s).
- `python -W error::RuntimeWarning -m agent.main --help` → exit `0`, 0 `RuntimeWarning`.
- `python -W error::RuntimeWarning -m agent.service --help` → exit `0`, 0 `RuntimeWarning`.

---

## 3. Gói 2 — Server (`server/`)

### Các lỗi phát hiện & đã sửa triệt để
1. **`server/database.py`:** Bổ sung `PRAGMA busy_timeout=5000;` trong `get_connection()` chống `SQLITE_BUSY` khi Agent Heartbeat, WebSocket ACK và Parent UI ghi/đọc đồng thời.
2. **`server/main.py` — Thứ tự Middleware CORS vs RateLimit:** Đổi thứ tự đăng ký `RateLimitMiddleware` trước `CORSMiddleware` để `CORSMiddleware` bọc ngoài cùng và vẫn gắn header CORS ngay cả khi trả về `HTTP 429`; đồng thời bổ sung `expose_headers=["Retry-After", "Content-Disposition"]`.
3. **`server/ws_manager.py` & `server/main.py` — Đóng WebSocket ngay khi thu hồi thiết bị (`4003`):** Bổ sung `ws_manager.close_device(device_id, code=4003)` và gọi trong `POST /api/v1/web/devices/{device_id}/revoke` để ngắt ngay thiết bị đang online theo chuẩn Hợp đồng v1.
4. **`server/main.py` — Lỗi cộng dồn thời lượng `unlock_request` trong báo cáo:** Loại trừ `type NOT IN ('unlock_request', 'override_granted')` khỏi truy vấn `SUM(duration_sec)` của `daily_usage` và `today_duration_sec` trong `GET /api/v1/web/children/{child_id}/reports`.
5. **`server/main.py` — Lỗi parser `unlock_request` không có lý do:** Sửa `_parse_unlock_request_subject()` xử lý đúng cả định dạng 2 phần (`{request_id}:{minutes}m`) lẫn 3 phần (`{request_id}:{minutes}m:{reason}`).
6. **`server/main.py` — Chuẩn hóa Cookie, Email, Validation & WS PING:**
   - Chuẩn hóa `email.strip().lower()`, cấu hình cờ `OGK_COOKIE_SECURE` (mặc định `true`), truyền đủ `httponly=True, secure=..., samesite="lax"` cho `response.delete_cookie("ogk_session", ...)`.
   - Kiểm tra hợp lệ `weekly_schedule` (`7x48` gồm `0`/`1`, lỗi `422 INVALID_SCHEDULE`) và `daily_quota_min` (`0..1440`, lỗi `422 INVALID_QUOTA`) tại `PUT /api/v1/web/children/{child_id}/policy`.
   - Phản hồi phòng thủ `{"msg_type": "PONG", "ts": ...}` nếu Agent gửi JSON `PING` trên WebSocket.

### Kết quả nghiệm thu độc lập (`.server-venv`)
- `.\.server-venv\Scripts\python.exe server\test_contract.py`: **6/6 PASS** (đã bổ sung kiểm thử JSON `PING/PONG`).
- `.\.server-venv\Scripts\python.exe server\test_web_auth.py`: **17/17 PASS** (bổ sung kiểm thử `422` schedule/quota, `today_duration_sec` không cộng `unlock_request`, CORS `expose_headers`, xóa cookie đúng cờ, parser 2/3 phần).
- Đã dọn sạch toàn bộ tệp DB/key tạm trong `server/`.

---

## 4. Gói 3 — Child Tray UI (`agent/tray_ui/`)

### Các lỗi đã sửa & hạng mục hoàn thiện
1. **Thống nhất giao diện chính thức duy nhất (`dashboard_window.py` + `DashboardTray`):**
   - Cập nhật `agent/tray_ui/main.py` dùng `dashboard_window.MainWindow` + `DashboardTray` cho **cả chế độ nối Agent (Named Pipe / TCP) lẫn `--demo`**; nạp font `Be Vietnam Pro` và `brand_icon()` đồng nhất trên Windows.
   - Đảm bảo `from pathlib import Path` và hàm `_acquire_windows_lock()` hoạt động an toàn trên Windows.
   - Giữ `main_window.py` ở mức tương thích ngược cho bộ test cũ mà không chạy song song trong `main.py`.
2. **Phòng thủ âm thanh Windows (`agent/tray_ui/audio/win_audio.py`):**
   - Hỗ trợ đồng thời `pycaw==20240210` (`Activate().QueryInterface(IAudioEndpointVolume)`) lẫn API wrapper `.EndpointVolume` mới hơn, xử lý an toàn trường hợp không có thiết bị loa hoặc COM `RPC_E_CHANGED_MODE`.
3. **Lớp kết nối IPC V2 & Hybrid Idle:**
   - Tạo `agent/tray_ui/ipc_dashboard.py` (`LiveDashboardClient`) nối toàn bộ 14 trường `get_status`, `request_extra_time`, `force_sync`, và toàn bộ sự kiện đẩy (`quota_warning`, `lock_countdown`, `group_warning`, `app_blocked`, `blocked_domain`, `extra_time_result`, `policy_updated`) vào Figma Child Dashboard.
   - Bổ sung `"report_activity"` vào `agent/tray_ui/ipc/base.py`, cơ chế đo nhàn rỗi `GetLastInputInfo` định kỳ 5s trong `agent/tray_ui/ipc/client.py` (tự hạ cấp êm nếu đối phương trả `UNKNOWN_ACTION`), và hỗ trợ `report_activity` + lệnh `web` trong `mock_agent.py`.
4. **Hoàn thiện tính năng còn thiếu theo Figma & Hợp đồng v2:**
   - **Màn hình ghép đôi thiết bị (`agent/tray_ui/dialogs/enrollment.py`):** Hộp thoại `EnrollmentDialog` nhập địa chỉ `OGK-Server` + mã ghép đôi 8 ký tự tự định dạng `XXXX-XXXX`, gắn vào `SettingsPage` và cờ CLI `--enroll`.
   - **Thông báo chặn website (`blocked_domain`), chặn ứng dụng (`app_blocked`), đếm ngược ân hạn 60s (`lock_countdown`) & xin thêm giờ linh hoạt (5–120 phút):** Tích hợp hoàn chỉnh vào `dialogs/child_alert.py`.
   - **Hỗ trợ ngân sách không giới hạn (`daily_limit_min: null`):** Cập nhật `Budget` và `BudgetPage` hiển thị `"Không giới hạn"` an toàn, không lỗi tính toán.

### Kết quả nghiệm thu độc lập (`.venv` Python 3.11)
- `.\.venv\Scripts\python.exe -m pytest tests/test_tray_ui.py tests/test_dashboard.py -v`: **38/38 PASSED** (kèm 16 subtests).
- `--demo --check-startup` → exit `0`; `FAMILIO_IPC_MODE=tcp --agent --check-startup` → exit `0`.

---

## 5. Gói 4 — Parent UI (`parent_ui/` — PySide6 `Parentio`)

> **Lưu ý kiến trúc:** Phân hệ `parent_ui/` trên nhánh `main` là ứng dụng desktop **PySide6 6.12.1** (không dùng Node.js), trước kiểm định chỉ có `MockClient` (`--demo` bắt buộc) và chưa có HTTPS client kết nối `OGK-Server`.

### Các hạng mục đã xây dựng, sửa lỗi & chuẩn hóa
1. **Xây dựng lớp HTTPS Client thực tế (`parent_ui/api/http_client.py`):**
   - `HttpClient` (thuần Python + `httpx`, không phụ thuộc Qt) + `LiveRemoteBridge` ánh xạ 100% bộ `/api/v1/web/*` của `server/main.py`:
     - TLS 1.2+ xác thực bằng Root CA (`FAMILIO_CA_CERT` / `--ca-cert`), base URL linh hoạt (`FAMILIO_SERVER_URL` / `--server`, cấu hình mẫu tại `parent_ui/.env.example`).
     - Lưu Cookie phiên `ogk_session` tự động; tự động đính kèm `X-CSRF-Token` trên mọi thao tác ghi (`POST`/`PUT`/`PATCH`/`DELETE`).
     - Chuẩn hóa xử lý `401` (`SESSION_EXPIRED` / `INVALID_CREDENTIALS`), `403` (`ACCESS_DENIED`), `409` (`POLICY_VERSION_CONFLICT` → `VERSION_CONFLICT`, `ALREADY_DONE`), và `429` đọc `Retry-After`.
   - Bổ sung `httpx>=0.27.0` vào `parent_ui/requirements.txt`.
2. **Hoàn thiện tính năng nghiệp vụ & vá lỗi chế độ Live trên toàn bộ 12 màn hình:**
   - **Mở rộng `parent_ui/pages/categories.py`:** Bổ sung chỉnh sửa chế độ ứng dụng (`BLOCKLIST`/`ALLOWLIST`, `blocked_apps`, `allowed_apps`) và lọc website (`dns_control`: SafeSearch, danh mục chặn, tên miền chặn/cho phép); mở rộng `MockClient.update_policy` cho phép `dns_control`.
   - **Mở rộng `parent_ui/pages/insights.py`:** Bổ sung **Xuất báo cáo CSV** (`GET /reports/export`), **Xóa toàn bộ dữ liệu trẻ (F3)** (`DELETE /data` kèm hộp thoại xác nhận), và bật **Đổi mật khẩu** (`POST /auth/change-password`) ở chế độ Live.
   - **Mở rộng `parent_ui/pages/remote.py`:** Bổ sung nút `SYNC_POLICY`, `WIPE_LOCAL_DATA`, và cập nhật trạng thái ACK lệnh (`GET /commands`).
   - **Vá lỗi tương thích Live (`PolicyPage`, `Devices`, `AuthPage`, `Dashboard`, `ParentWindow`):** Ẩn các điều khiển mô phỏng `"Demo · ..."` và không truy cập thuộc tính chỉ có trên `MockClient` (`policy_error`, `device_error`) khi chạy `HttpClient`.
   - Cập nhật `parent_ui/main.py` hỗ trợ cả `--server <URL>` (mặc định đọc `FAMILIO_SERVER_URL`), `--demo`, và `--check-startup`.

### Kết quả nghiệm thu độc lập (`.venv` Python 3.11)
- `.\.venv\Scripts\python.exe -m pytest parent_ui/tests -v`: **33/33 PASSED** (gồm 31 test P1–P5 hiện có + 2 bộ test mới trong `parent_ui/tests/test_http_client.py` kiểm định toàn bộ hợp đồng Cookie/CSRF/401/403/409/429/F3 và render toàn bộ 12 trang ở chế độ Live).
- `compileall` trên `parent_ui/` và `agent/tray_ui/` → exit `0`.
- `parent_ui.main --demo --check-startup` → exit `0`; `parent_ui.main --server https://127.0.0.1:8443 --check-startup` → exit `0`.
