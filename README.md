# Familio (OpenGuard Kids)

Hệ thống bảo vệ & đồng hành cùng trẻ sử dụng máy tính an toàn trên Windows 10/11 (F1–F5), gồm 4 phân hệ tích hợp hoàn chỉnh:
- **OGK-Server (`server/`):** FastAPI + Uvicorn HTTPS/WSS (TLS 1.2+, SQLite WAL, Cookie HttpOnly + CSRF, WebSocket 2 chiều `/api/v1/ws/agent` & `/api/v1/ws/parent`).
- **Familio Agent (`agent/`):** Bộ thực thi thời gian sử dụng (F1), lọc ứng dụng theo SHA-256 + ngân sách nhóm & DNS Proxy chặn web/DoH/cưỡng chế SafeSearch (F2), ghi nhận sự kiện 7 trường minh bạch (F3), IPC Named Pipe/TCP cục bộ, đồng bộ REST/WSS & bảo vệ DPAPI/HMAC (F4–F5).
- **Child Tray UI (`agent/tray_ui/`):** Ứng dụng khay hệ thống PySide6 hiển thị đồng hồ, ngân sách, hoạt động thực tế hôm nay, nhật ký thay đổi minh bạch, xin thêm giờ, cảnh báo chặn & xác thực phụ huynh thật.
- **Parentio (`parent_ui/`):** Ứng dụng desktop PySide6 cho phụ huynh quản lý đa hồ sơ trẻ/thiết bị, lịch `7×48`, lọc ứng dụng/web, điều khiển từ xa `< 5s`, thông báo 2 chiều real-time (WebSocket + chấm đỏ + popup nổi) và báo cáo CSV/PDF.

> **Ghi chú kiến trúc so với đặc tả gốc:** (1) Giao diện phụ huynh `Parentio` được xây dựng bằng ứng dụng desktop **PySide6** kết nối trực tiếp HTTPS/WSS tới `OGK-Server`; (2) Cơ sở dữ liệu phía máy chủ sử dụng **SQLite (chế độ WAL)** gọn nhẹ, triển khai cục bộ tức thì không cần cài dịch vụ DBMS ngoài.

---

## Cài đặt nhanh trên Windows sạch (~15 phút)

Giữ tách biệt 3 môi trường Python (không cài gói Server/UI vào Miniconda `base`):

1. **Agent (Miniconda `base`, Python 3.11+):**
   ```powershell
   pip install -r agent\requirements.txt
   ```
2. **Server (`.server-venv`, Python 3.11+):**
   ```powershell
   python -m venv .server-venv
   .\.server-venv\Scripts\python.exe -m pip install -r server\requirements.txt
   ```
3. **Child Tray UI & Parentio (`.venv`, Python 3.11):**
   ```powershell
   conda create -n familio-ui python=3.11 -y
   & "$env:USERPROFILE\miniconda3\envs\familio-ui\python.exe" -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r agent\tray_ui\requirements.txt -r parent_ui\requirements.txt
   ```

---

## Khởi chạy toàn bộ hệ thống (2 lệnh duy nhất)

Mọi chứng chỉ TLS `127.0.0.1`, cơ sở dữ liệu mẫu và log runtime đều tự động tạo trong `.runtime/` (không làm bẩn Git).

### 1. Chế độ chạy thật (Khóa máy thật, chặn app thật, DNS `127.0.0.1:53`)
Mở PowerShell bằng **Run as Administrator** tại thư mục gốc dự án và chạy:
```powershell
.\run_familio.ps1
```
- Bắt buộc quyền Administrator để lắng nghe DNS cổng `53`, cấu hình Named Pipe `\\.\pipe\FamilioAgent` và khóa màn hình thật (`LockWorkStation`).
- Nhấn `Ctrl+C` sẽ tắt sạch toàn bộ 4 tiến trình con và **tự động khôi phục nguyên trạng DNS gốc của Windows**.

### 2. Chế độ an toàn (Demo, không cần quyền Admin)
```powershell
.\run_familio.ps1 -SafeMode
```
- Đồng hồ thật, đồng bộ thật, thông báo 2 chiều real-time thật; **không** khóa màn hình Windows, **không** sửa DNS hệ thống (DNS chạy cổng an toàn `15353`), **không** đóng tiến trình thật.
- Tự động dùng Named Pipe nếu mở bằng Admin, hoặc tự chuyển TCP loopback (`127.0.0.1:47890`) nếu chạy quyền User thường.
- Thêm cờ `-Fresh` nếu muốn xóa `.runtime/` và khởi tạo lại dữ liệu mẫu sạch từ đầu: `.\run_familio.ps1 -SafeMode -Fresh`.

---

## Tài khoản đăng nhập mẫu (Parentio)

| Vai trò | Email | Mật khẩu |
| :--- | :--- | :--- |
| **Phụ huynh (`parent`)** | `parent@familio.local` | `Familio@2026!` |
| **Trẻ — chỉ xem (`child-view`)** | `child@familio.local` | `FamilioChild@2026!` |
| **Quản trị (`admin`)** | `admin@familio.local` | `FamilioAdmin@2026!` |

> Đăng nhập Parentio → mục **Quản lý thiết bị** → bấm **Thêm thiết bị** tạo mã ghép đôi `XXXX-XXXX` cho **Bé Minh** → trên Child Tray UI vào **Cài đặt → Ghép đôi thiết bị** nhập mã để kích hoạt toàn bộ luồng 4 chiều trực tiếp.

---

## Tài liệu kỹ thuật
- Hợp đồng Agent ↔ Server: [`docs/api_contract_v1.md`](docs/api_contract_v1.md)
- Hợp đồng Agent ↔ Child Tray UI (IPC V2): [`docs/api_contract_v2.md`](docs/api_contract_v2.md)
- Hướng dẫn chi tiết Agent: [`agent/README.md`](agent/README.md) · Server: [`server/README.md`](server/README.md)
