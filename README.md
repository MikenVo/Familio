# Familio (OpenGuard Kids)

Hệ thống bảo vệ, quản lý thời gian sử dụng và đồng hành minh bạch cùng trẻ em trên máy tính Windows 10/11 (đáp ứng nhóm yêu cầu chức năng **F1–F5**).

---

## 1. Giới thiệu & Kiến trúc tổng quan

Familio được tổ chức theo kiến trúc **4 phân hệ độc lập** giao tiếp qua các hợp đồng chuẩn hóa (`docs/api_contract_v1.md`, `docs/api_contract_v2.md`):

```text
+-------------------------+        HTTPS / WSS (TLS 1.2+)         +-------------------------+
|   Parentio (Parent UI)  | <===================================> |       OGK-Server        |
|   parent_ui/ (PySide6)  |  Cookie HttpOnly + CSRF + /ws/parent  | server/ (FastAPI+SQLite)|
+-------------------------+                                       +-------------------------+
                                                                               ^
                                                       HTTPS / WSS (TLS 1.2+   |
                                                       Root CA Pinning + JWT   |
                                                       + Policy HMAC-SHA256)   |
                                                                               v
+-------------------------+   NDJSON IPC (Named Pipe / TCP 127.)  +-------------------------+
|     Child Tray UI       | <===================================> |        OGK-Agent        |
| agent/tray_ui/ (PySide6)|    Owner SID Check + Hybrid Idle      |  agent/ (Enforcers+DNS) |
+-------------------------+                                       +-------------------------+
```

- **OGK-Server (`server/`):** Máy chủ trung tâm FastAPI + Uvicorn chạy HTTPS/WSS cổng `8443`, lưu trữ SQLite chế độ WAL (`13` bảng), xác thực phụ huynh `scrypt` + khóa tạm 15 phút sau 5 lần sai + cookie `HttpOnly/Secure/SameSite=Lax` + chống CSRF + phân quyền 3 vai trò (`parent`, `child-view`, `admin`) + chống IDOR, tự động xóa dữ liệu hoạt động quá 90 ngày và đẩy thông báo real-time qua `/api/v1/ws/parent`.
- **OGK-Agent (`agent/`):** Dịch vụ thực thi Offline-First trên máy trẻ gồm:
  - **F1:** Đếm thời gian bằng Monotonic Clock (chống chỉnh lùi giờ/ngày và Sleep jump), hạn mức ngày thường/cuối tuần, lịch tuần `7×48` (khóa trong `<= 5s` khi ngoài lịch), Hybrid Idle 5 phút, cảnh báo 10/5/1 phút + ân hạn 60 giây, ngân sách nhóm ứng dụng độc lập, chính sách ngoại tuyến `fail-open` sau `4` ngày (`345.600s`, cấu hình qua policy).
  - **F2:** Lọc ứng dụng bằng mã băm **SHA-256** (chống đổi tên file `.exe`, hỗ trợ `BLOCKLIST`/`ALLOWLIST`); Local DNS Proxy (`127.0.0.1:53`) chặn tên miền & toàn bộ subdomain (`NXDOMAIN`), kho **250 tên miền** (6 nhóm sạch chuẩn RFC 2606), cưỡng chế SafeSearch/YouTube Restricted, chặn 15 DoH endpoints + 4 DoH canary, tự động sao lưu và khôi phục DNS Windows khi dừng.
  - **F3–F5:** Lược đồ sự kiện 7 trường / 9 loại (chỉ lưu SLD/tên app), ký HMAC-SHA256 chính sách, lưu bí mật bằng Windows DPAPI + Protected NTFS ACL, và cơ chế chống chạy ẩn **Tray Watchdog** (tự dừng sạch khi vắng biểu tượng khay).
- **Child Tray UI (`agent/tray_ui/`):** Ứng dụng khay hệ thống & bảng điều khiển minh bạch (PySide6) hiển thị thời gian còn lại, lịch tuần, ngân sách, hoạt động thực tế hôm nay, nhật ký thay đổi thật, xin thêm giờ, cảnh báo chặn app/web, ghép đôi qua IPC và xác thực phụ huynh thật.
- **Parentio (`parent_ui/`):** Ứng dụng quản trị phụ huynh (PySide6) gồm 12 màn hình đầy đủ (hồ sơ nhiều trẻ/thiết bị, chính sách & lịch `7×48`, lọc ứng dụng/website, duyệt yêu cầu thêm giờ kèm lý do, điều khiển từ xa `< 5s`, thông báo 2 chiều real-time với chấm đỏ & popup nổi, báo cáo tuần + xuất CSV/PDF, xóa toàn bộ dữ liệu F3).

> **Ghi chú minh bạch các điểm khác biệt hiện tại so với đặc tả gốc:**
> 1. **Giao diện phụ huynh (`parent_ui/`):** Hiện đang được triển khai dưới dạng ứng dụng desktop **PySide6** kết nối trực tiếp HTTPS/WSS tới `OGK-Server` nhằm hoàn thiện trọn vẹn luồng kiểm thử 4 chiều trên Windows; việc tách phiên bản Web mobile `/dashboard` được lên kế hoạch cho **Giai đoạn 3**.
> 2. **Tầng lưu trữ Server (`server/database.py`):** Sử dụng thư viện chuẩn **`sqlite3` thuần** (bật chế độ `WAL`, `busy_timeout=5000`, `foreign_keys=ON`) thay vì ORM SQLAlchemy để tối ưu tốc độ cài đặt trên máy Windows sạch.
> 3. **Ngưỡng `fail-open` ngoại tuyến:** Toàn bộ mã nguồn (`agent/`, `server/`) và hợp đồng `docs/api_contract_v1.md` hiện đồng nhất giá trị mặc định `offline_fail_open_days = 4` ngày (`345.600` giây, nằm gọn trong hạn 7 ngày của `refresh_token`) và hỗ trợ thay đổi động qua trường `offline_fail_open_days` trong chính sách.

---

## 2. Yêu cầu hệ thống & Cài đặt trong 15 phút trên Windows 10/11 sạch

### Yêu cầu hệ thống
- **Hệ điều hành:** Windows 10 hoặc Windows 11 (64-bit), PowerShell 5.1+.
- **Python:** Python `3.11+` (khuyến nghị giữ tách biệt **3 môi trường Python** để không xung đột phụ thuộc giữa Agent, Server và PySide6 UI).
- **Quyền Administrator:** Chỉ bắt buộc khi chạy **chế độ cưỡng chế thật** (`.\run_familio.ps1` dùng UDP cổng `53`, khóa màn hình thật và Named Pipe chuẩn); chế độ demo an toàn (`.\run_familio.ps1 -SafeMode`) chạy được ngay bằng quyền User thường.

### Các bước cài đặt từng môi trường (tại thư mục gốc dự án)

1. **Môi trường Agent (Miniconda `base` hoặc Python hệ thống `3.11+`):**
   ```powershell
   pip install -r agent\requirements.txt
   ```
   *(Lưu ý: Không cài gói của Server hay PySide6 vào môi trường `base` này.)*

2. **Môi trường Server (`.server-venv`, Python `3.11+`):**
   ```powershell
   python -m venv .server-venv
   .\.server-venv\Scripts\python.exe -m pip install -r server\requirements.txt
   ```

3. **Môi trường Child Tray UI & Parentio (`.venv`, Python `3.11`):**
   ```powershell
   conda create -n familio-ui python=3.11 -y
   & "$env:USERPROFILE\miniconda3\envs\familio-ui\python.exe" -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r agent\tray_ui\requirements.txt -r parent_ui\requirements.txt
   ```

4. *(Tùy chọn — chỉ khi cần chạy bộ kiểm thử `/tests`)* Cài `pytest` vào các môi trường chưa có:
   ```powershell
   .\.server-venv\Scripts\python.exe -m pip install -r tests\requirements-test.txt
   .\.venv\Scripts\python.exe -m pip install -r tests\requirements-test.txt
   ```

---

## 3. Khởi chạy hệ thống bằng 2 lệnh duy nhất (`run_familio.ps1`)

Script `run_familio.ps1` tự động tạo thư mục tạm `.runtime/` (đã nằm trong `.gitignore`), sinh chứng chỉ TLS `127.0.0.1` chuẩn RFC 5280 nếu chưa có, seed cơ sở dữ liệu mẫu, khởi động tuần tự đủ 4 thành phần và bắt `Ctrl+C` để **tắt sạch toàn bộ 4 tiến trình con** (kèm khôi phục DNS Windows).

### Lệnh 1 — Chế độ cưỡng chế thật (Yêu cầu PowerShell Run as Administrator)
```powershell
.\run_familio.ps1
```
- Lắng nghe DNS thật tại `127.0.0.1:53`, áp DNS hệ thống + Watchdog, giao tiếp qua Named Pipe `\\.\pipe\FamilioAgent`, khóa màn hình thật (`LockWorkStation`) và đóng ứng dụng vi phạm thật.
- Nhấn `Ctrl+C` để dừng toàn bộ hệ thống và **tự động khôi phục nguyên trạng DNS gốc của Windows**.

### Lệnh 2 — Chế độ an toàn để demo (Không cần quyền Admin)
```powershell
.\run_familio.ps1 -SafeMode
```
- Chạy đầy đủ 4 phân hệ thật (đồng hồ thật, đồng bộ HTTPS/WSS thật, thông báo 2 chiều & popup nổi thật), nhưng chạy DNS trên cổng an toàn `15353` (không sửa DNS Windows), không khóa màn hình và không đóng tiến trình thật.
- Tự động dùng Named Pipe nếu có quyền Admin, hoặc chuyển sang TCP loopback (`127.0.0.1:47890`) nếu chạy bằng User thường.
- **Khởi tạo lại dữ liệu sạch từ đầu (tùy chọn `-Fresh`):**
  ```powershell
  .\run_familio.ps1 -SafeMode -Fresh
  ```

---

## 4. Tài khoản đăng nhập mẫu (Parentio)

| Vai trò | Email | Mật khẩu | Quyền hạn |
| :--- | :--- | :--- | :--- |
| **Phụ huynh (`parent`)** | `parent@familio.local` | `Familio@2026!` | Quản lý toàn bộ hồ sơ trẻ thuộc gia đình mình, chính sách, thiết bị, lệnh từ xa, báo cáo & xóa dữ liệu F3. |
| **Trẻ — chỉ xem (`child-view`)** | `child@familio.local` | `FamilioChild@2026!` | Chỉ xem hồ sơ, báo cáo và nhật ký thay đổi của chính mình (`child_id=3`); mọi thao tác ghi/sửa/xóa bị chặn `403`. |
| **Quản trị (`admin`)** | `admin@familio.local` | `FamilioAdmin@2026!` | Toàn quyền quản trị trên hệ thống kiểm thử. |

**Thao tác nhanh sau khi khởi chạy:** Đăng nhập **Parentio** bằng `parent@familio.local` → mở mục **Quản lý thiết bị** → nhấn **Thêm thiết bị** để tạo mã ghép đôi `XXXX-XXXX` cho **Bé Minh** → trên **Child Tray UI** mở **Cài đặt → Ghép đôi thiết bị** và nhập mã để kích hoạt đồng bộ 4 chiều tức thì.

---

## 5. Cách chạy bộ kiểm thử tự động (`/tests`)

Bộ kiểm thử chuẩn hóa chạy hoàn toàn an toàn trong thư mục tạm `.tmp_test/` (không khóa máy thật, không sửa DNS Windows thật, tự dọn sạch sau khi chạy):

```powershell
# Chạy toàn bộ Unit Test (Agent, Server, UI) và 5 kịch bản Integration live
.\tests\run_tests.ps1

# Hoặc chạy riêng từng phân hệ
.\tests\run_tests.ps1 -Suite agent
.\tests\run_tests.ps1 -Suite server
.\tests\run_tests.ps1 -Suite ui
.\tests\run_tests.ps1 -Suite integration
```

---

## 6. Cấu trúc thư mục dự án

```text
Familio/
├── agent/                  # OGK-Agent (enforcer/, network/, ipc/, storage/, security/, service/, data/)
│   └── tray_ui/            # Child Tray UI (PySide6 Figma Dashboard & System Tray)
├── server/                 # OGK-Server (FastAPI HTTPS/WSS, SQLite WAL, Auth/CSRF/IDOR, gen_certs.py)
├── parent_ui/              # Parentio — Giao diện quản trị phụ huynh (PySide6 desktop; chờ tách web GĐ3)
├── tests/                  # Bộ kiểm thử chuẩn hóa (fixtures/, unit/, integration/, run_tests.ps1)
├── report/                 # Báo cáo tổng hợp nhật ký phát triển (log_agent, log_server, log_ui, FEATURES_SUMMARY)
├── docs/                   # Tài liệu kỹ thuật & tài liệu nộp bài bắt buộc
│   ├── PRIVACY.md          # Chính sách quyền riêng tư & phiên bản dễ hiểu cho trẻ
│   ├── THREATMODEL.md      # Phân tích STRIDE, OWASP ASVS & lập luận fail-open
│   ├── AI_USAGE.md         # Tuyên bố minh bạch AI & bảng phân công Đ, V, N
│   ├── api_contract_v1.md  # Hợp đồng giao tiếp Agent <-> Server
│   ├── api_contract_v2.md  # Hợp đồng giao tiếp Local IPC Agent <-> Child Tray UI
│   └── Technical-report/   # Chứng cứ kỹ thuật (Wireshark, nslookup, benchmark DNS M4)
├── run_familio.ps1         # Script khởi chạy đồng bộ 4 thành phần (Chế độ thật & -SafeMode)
├── .env.example            # Mẫu biến môi trường cho Server
└── README.md               # Tài liệu hướng dẫn chính
```

---

## 7. Danh sách tài liệu nộp & tham chiếu

- Chính sách quyền riêng tư (F3 & Nghị định 13/2023/NĐ-CP): [`docs/PRIVACY.md`](docs/PRIVACY.md)
- Mô hình mối đe dọa STRIDE & OWASP ASVS (F5): [`docs/THREATMODEL.md`](docs/THREATMODEL.md)
- Tuyên bố minh bạch sử dụng AI & phân công nhóm: [`docs/AI_USAGE.md`](docs/AI_USAGE.md)
- Hợp đồng giao tiếp mạng v1 & Local IPC v2: [`docs/api_contract_v1.md`](docs/api_contract_v1.md) · [`docs/api_contract_v2.md`](docs/api_contract_v2.md)
- Bảng tổng hợp tính năng & lệnh chạy thử: [`report/FEATURES_SUMMARY.md`](report/FEATURES_SUMMARY.md)
- Nhật ký phát triển tổng hợp theo phân hệ: [`report/log_agent.txt`](report/log_agent.txt) · [`report/log_server.txt`](report/log_server.txt) · [`report/log_ui.txt`](report/log_ui.txt)
- Hướng dẫn chuyên sâu từng phân hệ: [`agent/README.md`](agent/README.md) · [`server/README.md`](server/README.md)
