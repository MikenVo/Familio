# OGK-Server (Phân hệ Máy chủ — Familio / OpenGuard Kids)

Phụ trách: **Đ (nhánh `server`)**.  
Tuân thủ **Hợp đồng 1 (`docs/api_contract_v1.md`)** với `OGK-Agent` (bạn **N**) và cung cấp bộ **Web API `/api/v1/web/*`** cho Giao diện Phụ huynh (bạn **V**).

---

## 1. Cài đặt & Khởi chạy nhanh (< 5 phút)

Khuyến nghị cài đặt bằng **1 môi trường `.venv` duy nhất (Python 3.11)** từ thư mục gốc dự án qua `.\setup.ps1`, hoặc chạy độc lập như sau:

```powershell
# 1. Thiết lập môi trường ảo Python 3.11 chuẩn của dự án
.\setup.ps1 -WithTests

# 2. Sinh chứng chỉ TLS nội bộ (Root CA + Server cert gắn SAN IP LAN tại .runtime\certs)
.\.venv\Scripts\python.exe server\gen_certs.py

# 3. Khởi tạo DB (SQLite WAL):
#    - Chế độ thật (mặc định, DB trống 0 tài khoản -> tự thiết lập lần đầu):
.\.venv\Scripts\python.exe server\seed.py
#    - Hoặc chế độ Demo (nạp tài khoản mẫu & hồ sơ Bé Minh):
.\.venv\Scripts\python.exe server\seed.py --demo

# 4. Chạy Server HTTPS/WSS cổng 8443 (khuyến nghị qua .\run_familio.ps1 -Role Server)
.\run_familio.ps1 -Role Server -SafeMode -Fresh
```

- **Health check:** `GET https://<SERVER_LAN_IP>:8443/health` → `{"status": "ok"}`
- **Biến môi trường mẫu:** xem tệp `.env.example` ở thư mục gốc (`OGK_JWT_SECRET`, `OGK_CORS_ORIGINS`).
- **Swagger UI (tài liệu API tương tác):** `https://<SERVER_LAN_IP>:8443/docs`
- **Cấu hình CORS cho Frontend của V:** mặc định cho phép `localhost:5173`, `127.0.0.1:5173`, `localhost:3000`, `localhost:8443`. Có thể tùy chỉnh qua biến môi trường `OGK_CORS_ORIGINS` (phân tách bằng dấu phẩy).

---

## 2. Tài khoản Demo (tạo bởi `server/seed.py --demo`)

| Vai trò (`role`) | Email | Mật khẩu | Quyền hạn |
|---|---|---|---|
| `parent` | `parent@familio.local` | `Familio@2026!` | Quản lý toàn bộ trẻ thuộc phụ huynh (mặc định có `Bé Minh`, `child_id=1`) |
| `child-view` | `child@familio.local` | `FamilioChild@2026!` | Chỉ xem báo cáo, chính sách và nhật ký kiểm toán của chính mình (`child_id=1`), bị chặn mọi thao tác sửa/xóa |
| `admin` | `admin@familio.local` | `FamilioAdmin@2026!` | Quản trị toàn bộ hệ thống |

---

## 3. Tài liệu nhanh Web API cho Giao diện Phụ huynh (Bàn giao cho V)

- **Cơ chế phiên (Mục F5):** Đăng nhập thành công nhận Cookie `ogk_session` (`HttpOnly`, `Secure`, `SameSite=Lax`, hạn 12 giờ) và `csrf_token` trong JSON trả về.
- **Yêu cầu bắt buộc phía Frontend:**
  - Gửi kèm cookie (`credentials: "include"` / `withCredentials: true`).
  - Mọi request ghi (`POST`, `PUT`, `PATCH`, `DELETE`) trừ `/api/v1/web/auth/login` bắt buộc gửi header `X-CSRF-Token: <csrf_token>`.
- **Bảo vệ đăng nhập:** Nhập sai mật khẩu 5 lần liên tiếp bị khóa tạm **15 phút** (`HTTP 429`).

| Method | Endpoint | Vai trò | Mô tả |
|---|---|---|---|
| `POST` | `/api/v1/web/auth/login` | Public | Đăng nhập (`{email, password}` ≥ 10 ký tự), trả `csrf_token` + set cookie |
| `POST` | `/api/v1/web/auth/logout` | Tất cả | Hủy phiên phía server + xóa cookie |
| `GET` | `/api/v1/web/auth/me` | Tất cả | Lấy thông tin người dùng hiện tại & `csrf_token` |
| `POST` | `/api/v1/web/auth/change-password` | Tất cả | Đổi mật khẩu (`{current_password, new_password}` ≥ 10 ký tự), băm `scrypt`, hủy các phiên cũ khác |
| `GET` | `/api/v1/web/children` | Tất cả | Danh sách trẻ thuộc quyền xem |
| `POST` | `/api/v1/web/children` | `parent`, `admin` | Thêm hồ sơ trẻ mới (`{name, age_group}`), tự tạo Policy v1 |
| `POST` | `/api/v1/web/children/{child_id}/enroll-code` | `parent`, `admin` | Tạo mã ghép đôi 8 ký tự (`XXXX-XXXX`), hạn 10 phút |
| `GET` | `/api/v1/web/children/{child_id}/devices` | Tất cả | Danh sách thiết bị của trẻ (ẩn `policy_secret`) |
| `POST` | `/api/v1/web/devices/{device_id}/revoke` | `parent`, `admin` | Thu hồi thiết bị (`REVOKED`) + hủy toàn bộ `refresh_tokens` |
| `GET` | `/api/v1/web/children/{child_id}/policy` | Tất cả | Xem chính sách hiện hành của trẻ |
| `PUT` | `/api/v1/web/children/{child_id}/policy` | `parent`, `admin` | Cập nhật chính sách từ xa → tự tăng `policy_version` (hỗ trợ tùy chọn `expected_version`, lệch trả `409 POLICY_VERSION_CONFLICT`) |
| `POST` | `/api/v1/web/devices/{device_id}/command` | `parent`, `admin` | Gửi lệnh khẩn (`LOCK`, `UNLOCK`, `ADD_TIME`, `SYNC_POLICY`, `WIPE_LOCAL_DATA`) qua Dual Delivery |
| `GET` | `/api/v1/web/devices/{device_id}/commands?limit=50` | Tất cả | Đọc danh sách lệnh & trạng thái ACK (`PENDING` / `EXECUTED` / `FAILED`) của thiết bị |
| `GET` | `/api/v1/web/children/{child_id}/unlock-requests?limit=50` | Tất cả | Danh sách yêu cầu xin thêm giờ kèm trạng thái vòng đời (`PENDING` / `APPROVED` / `REJECTED`) |
| `POST` | `/api/v1/web/unlock-requests/{request_id}/decision` | `parent`, `admin` | Duyệt/từ chối yêu cầu thêm giờ (`{approve, minutes, note}`), chống trùng `409 ALREADY_DONE`, tự gửi `ADD_TIME` khi duyệt |
| `GET` | `/api/v1/web/children/{child_id}/reports?days=7` | Tất cả | Thống kê thời lượng ngày/tuần, Top 10 app/domain, số lần bị chặn, yêu cầu `unlock_request` |
| `GET` | `/api/v1/web/children/{child_id}/reports/export?days=7` | Tất cả | Tải báo cáo hoạt động định dạng CSV (UTF-8 BOM) |
| `GET` | `/api/v1/web/children/{child_id}/audit-logs?limit=50&offset=0` | Tất cả | Nhật ký kiểm toán minh bạch (ai sửa, lúc nào, IP nào, giá trị cũ/mới) |
| `DELETE` | `/api/v1/web/children/{child_id}/data` | `parent`, `admin` | Xóa toàn bộ dữ liệu sự kiện của trẻ trên Server + gửi lệnh `WIPE_LOCAL_DATA` xuống thiết bị `ACTIVE` |

---

## 4. Chạy bộ kiểm thử tự động

Bộ kiểm thử phân hệ Server (Auth, AES-256-GCM, SHA-256 session, RBAC 3 vai trò, chống IDOR/CSRF, lockout `web_login` & `change-password`, WebSocket `Origin`, deep merge policy, SLD, chống CSV Formula Injection, dashboard security headers) chạy qua bộ runner chuẩn của dự án:

```powershell
# Chạy riêng bộ kiểm thử phân hệ Server
.\tests\run_tests.ps1 -Suite server

# Hoặc chạy toàn bộ bộ kiểm thử (Agent + Server + UI + Integration E2E)
.\tests\run_tests.ps1 -Suite all
```
