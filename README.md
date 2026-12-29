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

- **OGK-Server (`server/`):** Máy chủ trung tâm FastAPI + Uvicorn chạy HTTPS/WSS cổng `8443`, lưu trữ SQLite WAL, xác thực phụ huynh `scrypt` (khóa tạm 15 phút sau 5 lần sai), cookie `HttpOnly/Secure/SameSite=Lax`, chống CSRF, phân quyền 3 vai trò (`parent`, `child-view`, `admin`), chống IDOR, tự động xóa log quá 90 ngày, quản lý hồ sơ trẻ linh hoạt, nhiệm vụ thưởng giờ (F1 bonus), tạm nghỉ 2 giờ (F4 bonus) và đẩy thông báo real-time qua `/api/v1/ws/parent`.
- **OGK-Agent (`agent/`):** Dịch vụ thực thi Offline-First trên máy trẻ: Monotonic Clock chống chỉnh giờ/ngày, lịch tuần `7×48`, Hybrid Idle 5 phút, cảnh báo 10/5/1 phút + ân hạn 60s, ngân sách nhóm app độc lập, `fail-open` ngoại tuyến sau 4 ngày, lọc app bằng SHA-256, Local DNS Proxy (`127.0.0.1:53`, 250 tên miền sạch, SafeSearch, chặn DoH, tự sao lưu & khôi phục DNS Windows), DPAPI và chống chạy ẩn Tray Watchdog.
- **Child Tray UI (`agent/tray_ui/`):** Ứng dụng khay hệ thống PySide6 hiển thị lời chào cá nhân hóa (`Chào [Tên bé]!`), nhắc nghỉ mắt **20-20-20** nhẹ nhàng, đồng hồ còn lại, trạng thái tạm nghỉ, hoạt động hôm nay, nhật ký thay đổi thật, xin thêm giờ và popup thưởng giờ tức thì.
- **Web Dashboard (`/dashboard`) & Parentio Desktop (`parent_ui/` — thành phần mở rộng):** Giao diện phụ huynh chính trên Web (mobile-first, 0 CDN, 0 `innerHTML`, CSP chặt cho điện thoại và máy tính) kèm thành phần mở rộng ứng dụng desktop PySide6 (`parent_ui/`) đồng bộ 7 tab tính năng.

---

## 2. Cài đặt nhanh trong 1 lệnh (`setup.ps1`)

> **Hướng dẫn đầy đủ từ tải mã nguồn, cài đặt, chạy 1 máy/tách máy qua LAN & Cloudflare Tunnel đến xử lý sự cố:** xem [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md).  
> **Phụ lục kỹ thuật mạng & số liệu thực nghiệm (M1–M6):** xem [`docs/NETWORK_APPENDIX_M1_M6.md`](docs/NETWORK_APPENDIX_M1_M6.md).

### Yêu cầu hệ thống
- **Hệ điều hành:** Windows 10 hoặc Windows 11 (64-bit), PowerShell 5.1+.
- **Python:** **Python 3.11** (tương thích đồng bộ PySide6, FastAPI, Uvicorn, WebSockets, Pydantic v2 và Cryptography trong **1 môi trường `.venv` duy nhất**).

### Cài đặt từ đầu
Mở PowerShell tại thư mục gốc dự án và chạy:

```powershell
# Cài đặt môi trường .venv duy nhất (kèm smoke-import kiểm chứng tự động)
.\setup.ps1

# Hoặc cài lại sạch hoàn toàn kèm bộ công cụ kiểm thử pytest
.\setup.ps1 -Force -WithTests
```

Toàn bộ dữ liệu phiên chạy (SQLite DB, chứng chỉ TLS, DPAPI, bản sao lưu DNS, log) đều được gom gọn trong thư mục `.runtime/` của dự án (đã có trong `.gitignore`).

---

## 3. Phân biệt Chế độ Thật (mặc định) vs Chế độ Safe Mode (Demo)

| Tiêu chí | Chế độ Thật (mặc định: `.\run_familio.ps1`) | Chế độ Safe Mode (Demo: `.\run_familio.ps1 -SafeMode`) |
| :--- | :--- | :--- |
| **Cơ sở dữ liệu ban đầu** | **Trống 100%** (0 tài khoản, 0 trẻ, 0 thiết bị, 0 lịch sử). Khi mở Web Dashboard hoặc Parentio lần đầu, phụ huynh tự tạo tài khoản quản trị duy nhất. | Nạp sẵn tài khoản mẫu (`parent@familio.local` / `Familio@2026!`) và hồ sơ **Bé Minh** (`seed.py --demo`). |
| **Cưỡng chế trên máy trẻ** | Khóa màn hình thật (`LockWorkStation`), chặn app thật, DNS Proxy thật cổng `53` (tự khôi phục DNS khi `Ctrl+C`). | Không khóa màn hình thật, không kill app, DNS cổng an toàn `15353` (đồng hồ, chính sách, thông báo 2 chiều chạy thật). |
| **Quyền Administrator** | Bắt buộc khi chạy máy trẻ (`-Role All` hoặc `-Role Child`); **`-Role Server` không cần Admin**. | Không cần quyền Admin (tự dùng TCP loopback `127.0.0.1:47890`). |

---

## 4. Khởi chạy hệ thống theo vai trò (`run_familio.ps1`)

Script tự động chuyển thư mục về gốc repo (`Set-Location $PSScriptRoot`), bắt `Ctrl+C` để diệt sạch cây tiến trình con và tự khôi phục DNS Windows.

### Chạy trọn bộ trên 1 máy (`-Role All`, mặc định)
```powershell
# Chế độ thật (mở PowerShell Run as Administrator) — DB trống 100%, tự thiết lập phụ huynh lần đầu
.\run_familio.ps1

# Chế độ Demo an toàn cho điện thoại qua Wi-Fi LAN (không cần Admin, có sẵn Bé Minh)
.\run_familio.ps1 -SafeMode -Lan -Fresh

# Kèm Cloudflare Quick Tunnel (tự gắn OGK_CORS_ORIGINS, tự cắt dấu / cuối & ?fbclid)
.\run_familio.ps1 -SafeMode -Lan -CloudflareUrl "https://ten-tunnel.trycloudflare.com"
```

### Chạy tách máy: Máy Phụ huynh/Server (`-Role Server`) & Máy Trẻ (`-Role Child`)
1. **Trên máy Server / Phụ huynh** (không cần quyền Admin):
   ```powershell
   # Chế độ thật (DB trống 100%) phát qua LAN Wi-Fi
   .\run_familio.ps1 -Role Server -Lan

   # Hoặc chế độ demo có sẵn Bé Minh
   .\run_familio.ps1 -Role Server -SafeMode -Lan -Fresh
   ```
   *(Nếu thiết bị khác trong mạng Wi-Fi không truy cập được cổng `8443`, mở PowerShell Run as Administrator và chạy 1 lần:)*
   ```powershell
   New-NetFirewallRule -DisplayName "Familio Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow
   ```

2. **Trên máy Trẻ** (sao chép 2 tệp công khai `.runtime\certs\root_ca.crt` và `.runtime\certs\root_ca_sha256.txt` từ máy Server sang):
   ```powershell
   # Chế độ thật (mở PowerShell Run as Administrator)
   .\run_familio.ps1 -Role Child -ServerUrl "https://<LAN_IP_SERVER>:8443" -CertPath ".\root_ca.crt" -PinPath ".\root_ca_sha256.txt"

   # Hoặc chế độ Safe Mode để demo an toàn trên máy trẻ
   .\run_familio.ps1 -Role Child -SafeMode -ServerUrl "https://<LAN_IP_SERVER>:8443" -CertPath ".\root_ca.crt" -PinPath ".\root_ca_sha256.txt"
   ```

> **Lưu ý cờ `-Fresh` và `-RegenCa`:**
> - `-Fresh` xóa sạch DB & trạng thái phiên chạy cũ trong `.runtime\` nhưng **giữ nguyên Root CA** để điện thoại không phải cài lại chứng chỉ.
> - Truyền kèm `-Fresh -RegenCa` khi cần tạo lại Root CA mới hoàn toàn.

### Cài chứng chỉ Root CA cho điện thoại (khi dùng `-Lan`)
- **Android (Chrome):** Truy cập `https://<LAN_IP>:8443/ca.crt` → Cài đặt → Bảo mật → Cài đặt chứng chỉ CA → chọn `familio-root-ca.crt` → mở lại `https://<LAN_IP>:8443/dashboard`.
- **iOS (Safari):** Mở **Safari**, truy cập `https://<LAN_IP>:8443/ca.crt` → Cho phép → Cài đặt hồ sơ trong *Cài đặt* → bật tin cậy trong *Cài đặt chung → Giới thiệu → Cài đặt tin cậy chứng nhận* → mở `https://<LAN_IP>:8443/dashboard`.

### Xử lý lỗi thường gặp trên máy Windows mới
- **Thiếu Python 3.11:** Chạy `winget install --id Python.Python.3.11 -e`, mở lại PowerShell rồi chạy `.\setup.ps1`. Nếu đã có sẵn Python 3.11 ở đường dẫn riêng, dùng `.\setup.ps1 -PythonPath "C:\duong-dan\python.exe"`.
- **Thiếu quyền Administrator (chế độ thật máy trẻ):** Nhấp chuột phải vào PowerShell → chọn **Run as Administrator**, hoặc chạy thử an toàn không cần Admin bằng `.\run_familio.ps1 -SafeMode`.
- **Trùng cổng `8443` hoặc `53`:** Tắt phiên Familio cũ đang chạy (hoặc tắt tạm VPN/Hyper-V đang giữ cổng `53`). Nếu muốn khôi phục nhanh DNS Windows sau sự cố tắt máy đột ngột, chạy `.\.venv\Scripts\python.exe -m agent.enforcer.dns_proxy --restore-dns --backup-path .\.runtime\agent\dns_backup.json`.
- **Máy khác trong LAN không kết nối được:** Kiểm tra cùng mạng Wi-Fi/LAN và mở quy tắc Firewall cổng TCP `8443` như lệnh ở trên; đảm bảo đã thay `<LAN_IP_SERVER>` bằng IP thật (không giữ ký tự `< >`).

---

## 5. Tài khoản mẫu (chỉ có trong `-SafeMode` / `seed.py --demo`)

| Vai trò | Email | Mật khẩu | Quyền hạn |
| :--- | :--- | :--- | :--- |
| **Phụ huynh (`parent`)** | `parent@familio.local` | `Familio@2026!` | Toàn quyền quản lý gia đình, tạo/đổi tên/xóa hồ sơ trẻ, nhiệm vụ thưởng giờ, tạm nghỉ 2 giờ, báo cáo & xóa dữ liệu F3. |
| **Trẻ — chỉ xem (`child-view`)** | `child@familio.local` | `FamilioChild@2026!` | Chỉ xem báo cáo và nhật ký thay đổi của Bé Minh; mọi thao tác ghi bị chặn `403`. |
| **Quản trị (`admin`)** | `admin@familio.local` | `FamilioAdmin@2026!` | Toàn quyền quản trị trên hệ thống kiểm thử. |

*(Ở chế độ thật mặc định không truyền `-SafeMode`, hệ thống không tạo bất kỳ tài khoản mẫu nào.)*

---

## 6. Cách chạy bộ kiểm thử tự động (`/tests`)

Toàn bộ bộ kiểm thử chạy qua duy nhất `.\.venv\Scripts\python.exe`, an toàn tuyệt đối trong `.tmp_test/` và tự dọn sạch sau khi chạy:

```powershell
# Chạy đầy đủ tất cả các suite (Agent + Server + UI + Integration live)
.\tests\run_tests.ps1

# Hoặc chạy riêng từng phân hệ
.\tests\run_tests.ps1 -Suite agent
.\tests\run_tests.ps1 -Suite server
.\tests\run_tests.ps1 -Suite ui
.\tests\run_tests.ps1 -Suite integration
```

---

## 7. Cấu trúc thư mục dự án & Tài liệu nộp

```text
Familio/
├── requirements.txt        # Phụ thuộc hợp nhất duy nhất (Python 3.11, khóa cứng phiên bản)
├── setup.ps1               # Cài đặt .venv 1 lệnh + smoke-import kiểm chứng
├── run_familio.ps1         # Khởi chạy theo vai trò (-Role All | Server | Child, -SafeMode, -Lan, -Fresh)
├── agent/                  # OGK-Agent + Child Tray UI (agent/tray_ui/)
├── server/                 # OGK-Server (FastAPI HTTPS/WSS, SQLite WAL, First-Run Setup, gen_certs.py)
├── dashboard/              # Web Dashboard Phụ huynh mobile-first (0 CDN, 0 innerHTML, CSP chặt)
├── parent_ui/              # Parentio — Thành phần mở rộng ứng dụng desktop phụ huynh (PySide6, 7 tab)
├── demo/                   # Vị trí đặt video trình diễn sản phẩm (/demo/video.mp4, thời lượng 5–7 phút)
├── tests/                  # Bộ kiểm thử chuẩn hóa (requirements-test.txt, run_tests.ps1, benchmark_m4_m6.py, unit/, integration/)
├── report/                 # Báo cáo tổng hợp (FEATURES_SUMMARY.md, log_agent/server/ui)
└── docs/                   # USER_GUIDE.md, NETWORK_APPENDIX_M1_M6.md, benchmark_results.csv, PRIVACY.md, THREATMODEL.md, AI_USAGE.md, api_contract_v1/v2.md
```

- Hướng dẫn tải, cài đặt & sử dụng: [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) · Phụ lục kỹ thuật mạng (M1–M6): [`docs/NETWORK_APPENDIX_M1_M6.md`](docs/NETWORK_APPENDIX_M1_M6.md)
- Chính sách quyền riêng tư: [`docs/PRIVACY.md`](docs/PRIVACY.md) · Mô hình mối đe dọa: [`docs/THREATMODEL.md`](docs/THREATMODEL.md) · Tuyên bố AI: [`docs/AI_USAGE.md`](docs/AI_USAGE.md)
- Hợp đồng API: [`docs/api_contract_v1.md`](docs/api_contract_v1.md) · [`docs/api_contract_v2.md`](docs/api_contract_v2.md) · Tổng hợp tính năng: [`report/FEATURES_SUMMARY.md`](report/FEATURES_SUMMARY.md)
- Video demo (YouTube): https://www.youtube.com/watch?v=q7TeDX2BMWs (bản lưu cục bộ: `demo/video.mp4`)
