# Báo cáo Nghiệm thu Lượt 2 — Kiểm tra 2 Chi tiết Kỹ thuật & Ghép nối Tích hợp Live 4 Phân hệ

- **Dự án:** Familio (`D:\Projects\Development\Familio`)
- **Nhánh:** `main`
- **Mốc Backup trước Lượt 2:** Tag `v1-post-phase1` (`71ddcba`)
- **Môi trường kiểm thử tách biệt:**
  - **Agent:** Miniconda `base` (`C:\Users\LENOVO\miniconda3\python.exe`, Python 3.13.9)
  - **Server:** `.server-venv` (Python 3.13.7)
  - **Child Tray UI & Parent UI:** `.venv` (Python 3.11.17, PySide6 6.12.1)
- **Quyền phiên shell kiểm thử:** Non-Admin (`is_admin=False`) — tuân thủ quy tắc an toàn: kiểm chứng live 4 chiều qua kênh `FAMILIO_IPC_MODE=tcp` (`127.0.0.1`-only) và chạy bài kiểm thử riêng xác minh kiểm tra SID chủ sở hữu (`S-1-5-18`, `S-1-5-32-544`) của `agent/tray_ui/ipc/pipe_client.py`.

---

## 1. Kết quả Kiểm tra & Vá 2 Chi tiết Kỹ thuật

### 1.1. Chuẩn hóa luồng `EnrollmentDialog` qua IPC xuống Agent
- **Vấn đề phát hiện ở Lượt 1:** `EnrollmentDialog` trước đó gọi trực tiếp `default_live_enroll()` (`AuthManager.enroll()`) ngay trong tiến trình Tray UI (quyền User thường), gây rủi ro lệch quyền DPAPI khi Agent chạy dưới quyền `SYSTEM` / `Administrators`, đồng thời Agent đang chạy không tự nạp nóng được phiên vừa ghép đôi.
- **Giải pháp đã triển khai:**
  - `agent/ipc/pipe_server.py`:
    - Bổ sung hành động IPC `"enroll"` vào `ALLOWED_ACTIONS`, sự kiện `"device_revoked"` vào `VALID_IPC_EVENT_TYPES`, cơ chế rate-limit `ENROLL_RATE_LIMIT_SEC = 3.0s`, handler `_handle_enroll()` (chuẩn hóa mã `XXXX-XXXX`, ánh xạ lỗi `FORBIDDEN` / `SERVER_UNREACHABLE` / `RATE_LIMITED` và **tuyệt đối lọc bỏ `access_token`, `refresh_token`, `policy_secret` khỏi phản hồi IPC**), và `push_device_revoked()`.
    - Bổ sung chế độ lắng nghe TCP loopback tùy chọn (`tcp_address=("127.0.0.1", port)`, từ chối mọi địa chỉ ngoài loopback) dùng chung toàn bộ logic NDJSON, `broadcast_event`, `send_command`, `active_client_count` với Windows Named Pipe.
  - `agent/main.py`:
    - Thêm `FamilioAgentDaemon.enroll_online(server_url, enroll_code)` gắn vào `IpcPipeServer(on_enroll=...)`: chính tiến trình Agent gọi `AuthManager.enroll(...)`, ghi DPAPI theo đúng `dpapi_path`/`dpapi_scope` của Agent, đồng bộ `device_config` vào SQLite, và **khởi động nóng ngay tầng mạng REST Sync + WebSocket**.
    - Khi phát hiện `DeviceRevokedError` / `ReEnrollmentRequiredError` từ WS (`4003`) hoặc REST (`403`), Agent gọi `_notify_device_revoked()` đẩy sự kiện `device_revoked` sang Tray UI.
    - Thêm cờ CLI `--ipc-mode` (`pipe` | `tcp`) và `--ipc-port` (tương thích biến môi trường `FAMILIO_IPC_MODE` / `FAMILIO_IPC_PORT`).
  - `agent/tray_ui/` (`ipc/base.py`, `ipc/client.py`, `ipc/tcp_client.py`, `ipc_dashboard.py`, `dialogs/enrollment.py`, `dialogs/child_alert.py`, `pages/settings.py`, `mock_agent.py`):
    - `SettingsPage` truyền `live_client` vào `EnrollmentDialog`; ở chế độ live, `EnrollmentDialog.submit()` gửi lệnh IPC `"enroll"` bất đồng bộ qua `LiveDashboardClient.enroll()` (timeout 15s) và nhận kết quả qua signal `enroll_finished`.
    - `LiveDashboardClient` & `ChildAlert` xử lý an toàn sự kiện `"device_revoked"` (hiển thị thông báo tiếng Việt rõ ràng, không crash UI).
- **Kiểm thử bổ sung:**
  - `tests/test_ipc_server.py::test_ipc_enroll_action_security_and_tcp_loopback` (mã hợp lệ + không rò rỉ token/secret, mã sai/hết hạn `FORBIDDEN`, mất kết nối `SERVER_UNREACHABLE`, `device_revoked`, chặn TCP `0.0.0.0`).
  - `tests/test_tray_ui.py::LiveDashboardIpcTests::test_enrollment_dialog_routes_through_ipc_valid_invalid_unreachable_and_revoked`.
  - `tests/test_tray_ui.py::PipeClientSidSecurityTests::test_pipe_client_verifies_trusted_owner_sid` (chấp nhận `S-1-5-18` & `S-1-5-32-544`, từ chối SID user thường bằng `PermissionError` và đóng handle).

### 1.2. Thống nhất `app_control.mode` (`BLOCKLIST` / `ALLOWLIST`) xuyên suốt 3 tầng
- **Chuẩn đối chiếu:** `docs/api_contract_v1.md` quy định `app_control.mode` gồm `"BLOCKLIST"` và `"ALLOWLIST"` (`dns_control` không có trường `mode`). Mã lý do sự kiện F3/IPC v2 `"blacklist"` trên `blocked_app`/`app_blocked` vẫn giữ nguyên theo hợp đồng.
- **Thay đổi đồng bộ 3 tầng:**
  - **Agent** (`agent/enforcer/app_controller.py`): `_parse_app_control_mode()` và mặc định `self.app_control_mode` chuẩn hóa về `"BLOCKLIST"` / `"ALLOWLIST"` (tương thích ngược bí danh cũ `"BLACKLIST"` → `"BLOCKLIST"`).
  - **Server** (`server/main.py`): `PUT /api/v1/web/children/{child_id}/policy` kiểm tra `app_control.mode`, chuẩn hóa `"BLACKLIST"` → `"BLOCKLIST"`, trả `422 INVALID_APP_CONTROL_MODE` khi sai giá trị, và tự động đẩy lệnh `SYNC_POLICY` qua WebSocket tới tất cả thiết bị `ACTIVE` của trẻ. Đồng thời `server/database.py` hỗ trợ biến môi trường `OGK_DB_PATH` để tách DB tạm khi kiểm thử.
  - **Parent UI** (`parent_ui/models/policy.py`, `parent_ui/pages/categories.py`): `validate()` chuẩn hóa `"BLACKLIST"` → `"BLOCKLIST"`, ném `ApiError("INVALID_APP_CONTROL_MODE")` nếu không hợp lệ; UI `CategoriesPage` hiển thị và lưu đúng chuẩn `"BLOCKLIST"` / `"ALLOWLIST"`.
- **Kiểm thử bổ sung:** `tests/test_pre_integration_fixes.py::test_08_app_control_mode_blocklist_allowlist_unification`, `server/test_web_auth.py` (Test 18), `parent_ui/tests/test_http_client.py`.

---

## 2. Kết quả Ghép nối Tích hợp Live 4 Chiều (`127.0.0.1:8443`)

Hạ tầng chạy thật đồng thời trên 1 máy với chứng chỉ CA tạm (`127.0.0.1`), DB Server tạm và Agent `--safe-mode` (thư mục `.tmp_test/phase2/`, đã xóa sạch sau khi nghiệm thu):
- **Server:** Uvicorn HTTPS TLS 1.2+ (`https://127.0.0.1:8443`, `.server-venv`)
- **Agent:** `python -m agent.main --safe-mode --ipc-mode tcp --ipc-port 47891 --dns-port 15353` (Miniconda `base`)
- **Child Tray UI:** `DashboardWindow` + `LiveDashboardClient` + `AgentClient(TcpClient)` (`.venv`)
- **Parent UI:** `HttpClient` xác thực bằng đúng `root_ca.crt` tạm (`.venv`)

| Kịch bản | Luồng kiểm chứng thực tế | Độ trễ đo được | Kết quả |
| :--- | :--- | :--- | :---: |
| **A — Login & Ghép đôi 4 chiều** | Parent UI đăng nhập (`ogk_session` + `X-CSRF-Token`), sinh mã `XXXX-XXXX` → Tray UI `EnrollmentDialog` gửi mã sai (bị từ chối sạch) rồi gửi mã thật qua Agent IPC → Agent enroll HTTPS TLS Pinning, ghi DPAPI & hot-start Sync/WS → Parent UI thấy thiết bị `ACTIVE` / `ONLINE` | `184.9 ms` (IPC enroll E2E); `4.67 s` (cả kịch bản kèm chờ cooldown) | **PASS** |
| **B — Cập nhật Policy 4 chiều** | Parent UI kiểm tra `409 VERSION_CONFLICT` → cập nhật hạn mức ngày (`90/120`), lịch `7×48`, `group_budgets` (`study: null`, `games: 45m`), `BLOCKLIST` + `ALLOWLIST` roundtrip, `dns_control` → Server tăng `policy_version` & đẩy WS `SYNC_POLICY` → Agent xác thực HMAC-SHA256, nạp nóng Enforcers → Child Tray UI nhận đủ **14 trường** `get_status` và hiển thị đúng trên Dashboard | `759.2 ms` (PUT Policy → WS `SYNC_POLICY` → HMAC → Tray UI) | **PASS** |
| **C — Minh bạch, Cảnh báo & Hybrid Idle** | Real `LocalDnsProxy` UDP `15353` chặn `blocked-live.test` (`NXDOMAIN`) + lọc trùng 5s (2 query → 1 sự kiện IPC `blocked_domain`); Real `AppController` (`--safe-mode`) bắt tiến trình `ping.exe` → đẩy `app_blocked`; `AgentClient` gửi `report_activity` (`idle_sec=12.5`) → Agent xác nhận; kiểm chứng `quota_warning` (10/5/1 phút) & ủy quyền `audio_mute`/`audio_restore` | Real-time (< 1s) | **PASS** |
| **D — Xin thêm giờ khép kín (7 chặng)** | Child Tray UI gửi `request_extra_time` (+15p + lý do tiếng Việt `"Con cần thêm thời gian làm nốt bài tập Toán"`) → Agent tạo `unlock_request` 7 trường F3 & đẩy Server → Parent UI thấy đúng lý do tiếng Việt, bấm Duyệt → Server đẩy WS `ADD_TIME` → Agent cộng +900s (`5400s → 6300s`), gửi ACK, đẩy `extra_time_result` sang Child Tray UI | **`1.661 s`** (đạt chuẩn M4 `< 5.0 s`) | **PASS** |
| **E — Lệnh khẩn `LOCK`/`UNLOCK`, CSV, Audit & Xóa dữ liệu F3** | Parent UI gửi `LOCK` → WS push `lock_countdown` + `lock_active=True` + ACK `EXECUTED`; gửi `UNLOCK` → `lock_active=False` + ACK `EXECUTED`; xuất CSV đúng `Content-Disposition: attachment; filename="familio_report_child_3_7d.csv"`; `audit_logs` đủ `CREATE_ENROLL_CODE`, `UPDATE_POLICY`, `DECIDE_UNLOCK_REQUEST`, `DISPATCH_COMMAND`; `DELETE /data` → `WIPE_LOCAL_DATA` xóa sạch `event_queue` (0 dòng), **giữ nguyên DPAPI**, `force_sync` sau wipe vẫn thành công | `LOCK` WS push: **`120.1 ms`** (`lock_status`: `1658.3 ms` gồm chu kỳ poll 1.5s); `UNLOCK` status: `1542.1 ms` | **PASS** |
| **F — Thu hồi thiết bị (`4003` / `403`)** | Parent UI gọi `POST /devices/{id}/revoke` → Server ngắt WS tức thì bằng mã `4003`, `/api/v1/auth/refresh` trả `403 DEVICE_REVOKED` → Agent xóa sạch tệp DPAPI, dừng đồng bộ mạng và đẩy `device_revoked` sang Child Tray UI (hiển thị cảnh báo an toàn, không crash) | **`56.6 ms`** (revoke → WS 4003 → xóa DPAPI → Tray UI nhận `device_revoked`) | **PASS** |

### Lỗi thực tế phát hiện & đã vá trong quá trình ghép nối live
1. **`ScreenTimeEnforcer` tự mở khóa ngay sau lệnh `LOCK` khẩn cấp từ phụ huynh (`agent/enforcer/screentime.py`):**
   - *Nguyên nhân:* Khi phụ huynh gửi lệnh `LOCK` trong lúc trẻ vẫn còn hạn mức ngày và đang ở khung giờ cho phép, nhịp `tick()` kế tiếp (0.5s sau) đánh giá `still_violated = quota_exceeded or not allowed_by_schedule` là `False` nên tự gọi `_exit_lock_and_restore_audio("condition_cleared")`.
   - *Bản vá:* Bổ sung cờ `_manual_lock_active` (khởi tạo lại cả khi khôi phục trạng thái sau Reboot nếu lý do khóa là khóa thủ công của phụ huynh), chỉ gỡ khi nhận lệnh `UNLOCK`, `fail_open`, hoặc sang ngày mới; đồng thời `reload_policy()` không tự mở khóa khẩn cấp của phụ huynh. Đã bổ sung test hồi quy `tests/test_pre_integration_fixes.py::test_09_manual_parent_lock_persists_across_ticks_until_unlock`.
2. **Đẩy sự kiện `lock_countdown` tức thời khi nhận lệnh `LOCK` từ xa (`agent/network/command_dispatcher.py`):**
   - Bổ sung gọi `pipe_server.push_lock_countdown(...)` ngay khi `CommandDispatcher` thực thi `LOCK` giúp Child Tray UI nhận thông báo khóa trong ~120 ms thay vì phải chờ chu kỳ poll `get_status` 1.5s.
3. **Server tự động đẩy `SYNC_POLICY` qua WebSocket khi phụ huynh cập nhật Policy (`server/main.py`):**
   - `PUT /api/v1/web/children/{child_id}/policy` sau khi lưu phiên bản mới lập tức gọi `dispatch_command(did, "SYNC_POLICY", {"latest_policy_version": new_version})` tới mọi thiết bị `ACTIVE` của trẻ.

---

## 3. Tổng hợp Kết quả Hồi quy Toàn Dự án (196 / 196 PASS)

| Phân hệ | Môi trường | Lệnh kiểm thử | Kết quả |
| :--- | :--- | :--- | :---: |
| **Agent** | Miniconda `base` | `pytest tests/ --ignore=tests/test_tray_ui.py --ignore=tests/test_dashboard.py -v` | **99 / 99 PASS** |
| **Agent CLI** | Miniconda `base` | `python -W error::RuntimeWarning -m agent.main --help` & `-m agent.service --help` | **EXIT 0 (0 Warning)** |
| **Server** | `.server-venv` | `server/test_contract.py` (6/6) + `server/test_web_auth.py` (18/18) | **24 / 24 PASS** |
| **Child Tray UI** | `.venv` (Py 3.11) | `pytest tests/test_tray_ui.py tests/test_dashboard.py -v` | **40 / 40 PASS** |
| **Parent UI** | `.venv` (Py 3.11) | `pytest parent_ui/tests -v` | **33 / 33 PASS** |
| **Tổng cộng** | — | — | **196 / 196 PASS (100%)** |

---

## 4. Hướng dẫn Tự Khởi chạy Thủ công 4 Cửa sổ trên Windows (1 Máy)

> Tất cả lệnh bên dưới chạy tại thư mục gốc `D:\Projects\Development\Familio`, dùng chứng chỉ và dữ liệu tạm trong `.tmp_test\manual_demo\` (đã được `.gitignore` chặn, không ảnh hưởng `C:\ProgramData\Familio`, không sửa DNS Windows thật, không làm bẩn Git).

### Cửa sổ 1 — Sinh chứng chỉ `127.0.0.1`, Seed DB & Khởi động Server HTTPS (`127.0.0.1:8443`)
```powershell
cd D:\Projects\Development\Familio
New-Item -ItemType Directory -Force .tmp_test\manual_demo\certs, .tmp_test\manual_demo\agent | Out-Null
.\.server-venv\Scripts\python.exe -c "from pathlib import Path; import sys; sys.path.insert(0, 'server'); from gen_certs import generate_certs; generate_certs('127.0.0.1', Path('.tmp_test/manual_demo/certs'))"
$env:OGK_DB_PATH = "$PWD\.tmp_test\manual_demo\server.db"
$env:OGK_JWT_SECRET = "familio_local_demo_jwt_secret_32bytes_min"
.\.server-venv\Scripts\python.exe server\seed.py
.\.server-venv\Scripts\python.exe -m uvicorn main:app --app-dir server --host 127.0.0.1 --port 8443 --ssl-certfile .tmp_test\manual_demo\certs\server.crt --ssl-keyfile .tmp_test\manual_demo\certs\server.key
```

### Cửa sổ 2 — Khởi động Agent (`--safe-mode`)
- **Cách A (Khuyến nghị — Mở PowerShell bằng quyền Administrator, dùng Windows Named Pipe chuẩn `\\.\pipe\FamilioAgent`):**
```powershell
cd D:\Projects\Development\Familio
C:\Users\LENOVO\miniconda3\python.exe -m agent.main --safe-mode --dns-port 15353 --interval 10 --db-path .tmp_test\manual_demo\agent\agent.db --dpapi-path .tmp_test\manual_demo\agent\creds.dpapi --cert-path .tmp_test\manual_demo\certs\root_ca.crt --pin-path .tmp_test\manual_demo\certs\root_ca_sha256.txt
```
- **Cách B (Không cần quyền Administrator — dùng kênh TCP loopback `127.0.0.1:47890`):**
```powershell
cd D:\Projects\Development\Familio
C:\Users\LENOVO\miniconda3\python.exe -m agent.main --safe-mode --ipc-mode tcp --ipc-port 47890 --dns-port 15353 --interval 10 --db-path .tmp_test\manual_demo\agent\agent.db --dpapi-path .tmp_test\manual_demo\agent\creds.dpapi --cert-path .tmp_test\manual_demo\certs\root_ca.crt --pin-path .tmp_test\manual_demo\certs\root_ca_sha256.txt
```

### Cửa sổ 3 — Khởi động Child Tray UI (Figma Dashboard nối Agent thật)
- Nếu Cửa sổ 2 chạy **Cách A (Admin / Named Pipe)**:
```powershell
cd D:\Projects\Development\Familio
$env:FAMILIO_IPC_MODE = "pipe"
$env:FAMILIO_SERVER_URL = "https://127.0.0.1:8443"
.\.venv\Scripts\python.exe -m agent.tray_ui
```
- Nếu Cửa sổ 2 chạy **Cách B (Non-Admin / TCP loopback)**:
```powershell
cd D:\Projects\Development\Familio
$env:FAMILIO_IPC_MODE = "tcp"
$env:FAMILIO_IPC_PORT = "47890"
$env:FAMILIO_SERVER_URL = "https://127.0.0.1:8443"
.\.venv\Scripts\python.exe -m agent.tray_ui
```

### Cửa sổ 4 — Khởi động Parent UI (nối Server `https://127.0.0.1:8443`)
```powershell
cd D:\Projects\Development\Familio
$env:FAMILIO_SERVER_URL = "https://127.0.0.1:8443"
$env:FAMILIO_CA_CERT = "$PWD\.tmp_test\manual_demo\certs\root_ca.crt"
.\.venv\Scripts\python.exe -m parent_ui
```
> **Tài khoản đăng nhập Parent UI:** `parent@familio.local` / `Familio@2026!`
> Sau khi đăng nhập Parent UI → vào mục **Thiết bị** tạo mã ghép đôi `XXXX-XXXX` cho **Bé Minh** → mở **Cài đặt → Ghép đôi thiết bị** trên Child Tray UI nhập mã để kích hoạt toàn bộ luồng 4 chiều trực tiếp!
> Khi dừng thử nghiệm, xóa gọn thư mục tạm: `Remove-Item -Recurse -Force .tmp_test\manual_demo`.
