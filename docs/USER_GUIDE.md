# Hướng Dẫn Tải, Cài Đặt & Sử Dụng Familio trên Windows 10/11

Tài liệu này hướng dẫn đầy đủ quy trình cài đặt từ đầu trên máy tính Windows 10/11 sạch, triển khai theo mô hình 1 máy hoặc tách máy qua LAN/Cloudflare Tunnel, cách sử dụng cho Phụ huynh và Trẻ em, cùng quy trình xử lý sự cố thường gặp.

---

## 1. Yêu cầu hệ thống & Tải mã nguồn

### 1.1. Phần mềm cần có
- **Hệ điều hành:** Windows 10 hoặc Windows 11 (64-bit), PowerShell 5.1 trở lên.
- **Git for Windows:** dùng để tải mã nguồn (`https://git-scm.com/download/win`).
- **Python 3.11 (bắt buộc đúng nhánh 3.11):** đảm bảo tương thích đồng bộ giữa PySide6, FastAPI, Uvicorn, Pydantic v2, Cryptography và pywin32 trong một môi trường ảo `.venv` duy nhất.
  - Cài nhanh qua `winget`:
    ```powershell
    winget install --id Python.Python.3.11 -e
    ```
  - Hoặc tải bộ cài Python 3.11 từ `python.org`, tích chọn **Add python.exe to PATH**, sau đó mở lại cửa sổ PowerShell mới.
- **Cloudflared (tùy chọn — chỉ cần khi phụ huynh truy cập Web Dashboard ngoài mạng Wi-Fi LAN):**
  ```powershell
  winget install --id Cloudflare.cloudflared -e
  ```

### 1.2. Tải mã nguồn
Mở PowerShell tại thư mục muốn lưu dự án (hỗ trợ cả đường dẫn có dấu cách hoặc ký tự tiếng Việt):

```powershell
git clone https://github.com/MikenVo/Familio.git
cd Familio
```

---

## 2. Cài đặt môi trường (`.venv` duy nhất)

### 2.1. Cho phép chạy script PowerShell (nếu bị chặn chính sách thực thi)
Nếu PowerShell báo lỗi `running scripts is disabled on this system`, cấp quyền thực thi cho phiên người dùng hiện tại:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### 2.2. Chạy `setup.ps1`
```powershell
# Cài đặt đầy đủ gói vận hành
.\setup.ps1

# Hoặc cài kèm bộ công cụ kiểm thử tự động (pytest)
.\setup.ps1 -WithTests

# Dựng lại sạch .venv từ đầu khi chuyển máy hoặc nâng cấp thư viện
.\setup.ps1 -Force -WithTests
```

Nếu máy có nhiều bản Python và muốn chỉ định đích danh Python 3.11:

```powershell
.\setup.ps1 -PythonPath "C:\Duong dan\Python311\python.exe"
```

Script tự động kiểm tra phiên bản Python 3.11, tạo `.venv`, cài `requirements.txt` và chạy smoke-import toàn bộ thư viện cốt lõi. Dữ liệu phiên chạy (SQLite, chứng chỉ TLS, khóa mã hóa, bản sao lưu DNS, log) được lưu tập trung trong `.runtime/`.

---

## 3. Hướng dẫn khởi chạy hệ thống (`run_familio.ps1`)

### 3.1. Phân biệt Chế độ Thật (mặc định) và Chế độ Safe Mode (`-SafeMode`)

| Tiêu chí | Chế độ Thật (mặc định, không truyền `-SafeMode`) | Chế độ Safe Mode (`-SafeMode`) |
| :--- | :--- | :--- |
| **Quyền thực thi** | Bắt buộc **Run as Administrator** khi chạy máy trẻ (`-Role All` hoặc `-Role Child`); `-Role Server` không cần Admin. | Chạy bằng quyền người dùng thường (dùng IPC TCP loopback `127.0.0.1:47890`). |
| **Cơ sở dữ liệu ban đầu** | Trống hoàn toàn (0 tài khoản, 0 hồ sơ trẻ); phụ huynh tự tạo tài khoản quản trị ở lần mở đầu tiên. | Nạp sẵn 3 tài khoản mẫu và hồ sơ **Bé Minh** thông qua `server/seed.py --demo`. |
| **Cưỡng chế trên máy trẻ** | Khóa màn hình thật (`LockWorkStation`), chặn tiến trình thật theo SHA-256, chạy Local DNS Proxy cổng `53` và tự khôi phục DNS gốc khi nhấn `Ctrl+C`. | Không khóa màn hình thật, không tắt ứng dụng, DNS Proxy lắng nghe cổng `15353`; đồng hồ, chính sách và thông báo thời gian thực hoạt động bình thường. |
| **Thoát biểu tượng khay** | Bắt buộc xác thực mật khẩu phụ huynh trước khi thoát Child Tray UI. | Cho phép thoát trực tiếp để thuận tiện kiểm thử. |

### 3.2. Kịch bản A — Chạy trọn bộ trên 1 máy (`127.0.0.1` + tùy chọn Cloudflare Tunnel)

1. **Chế độ thật (mở PowerShell Run as Administrator):**
   ```powershell
   .\run_familio.ps1
   ```
2. **Chế độ Demo an toàn (`-SafeMode`):**
   ```powershell
   .\run_familio.ps1 -SafeMode
   ```
3. **Truy cập từ điện thoại bên ngoài qua Cloudflare Quick Tunnel:**
   - Mở cửa sổ PowerShell thứ nhất để mở đường hầm tới cổng HTTPS cục bộ `8443`:
     ```powershell
     cloudflared tunnel --url https://127.0.0.1:8443 --no-tls-verify
     ```
   - Sao chép địa chỉ `https://<ten-ngau-nhien>.trycloudflare.com` vừa cấp, sau đó chạy ở cửa sổ PowerShell thứ hai:
     ```powershell
     .\run_familio.ps1 -SafeMode -Lan -CloudflareUrl "https://<ten-ngau-nhien>.trycloudflare.com"
     ```
   - Script tự động thêm nguồn hợp lệ vào `OGK_CORS_ORIGINS` (phục vụ cả REST và kiểm tra `Origin` của WebSocket `/api/v1/ws/parent`).

### 3.3. Kịch bản B — Chạy tách máy: Máy Phụ huynh/Server và Máy Trẻ qua Wi-Fi LAN

1. **Trên máy Server / Phụ huynh** (không cần quyền Admin):
   ```powershell
   # Chế độ thật (DB trống, tự tạo tài khoản quản trị lần đầu)
   .\run_familio.ps1 -Role Server -Lan

   # Hoặc chế độ Demo có sẵn dữ liệu mẫu
   .\run_familio.ps1 -Role Server -SafeMode -Lan -Fresh
   ```
2. **Mở tường lửa Windows cổng TCP `8443` trên máy Server** (mở PowerShell Run as Administrator, thực hiện 1 lần):
   ```powershell
   New-NetFirewallRule -DisplayName "Familio Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow
   ```
3. **Sao chép chứng chỉ công khai sang máy Trẻ:**
   - Từ máy Server, sao chép duy nhất 2 tệp công khai sau sang thư mục gốc repo trên máy Trẻ (tuyệt đối không sao chép tệp `*.key`):
     - `.runtime\certs\root_ca.crt` → `root_ca.crt`
     - `.runtime\certs\root_ca_sha256.txt` → `root_ca_sha256.txt`
4. **Trên máy Trẻ:**
   ```powershell
   # Chế độ thật (PowerShell Run as Administrator)
   .\run_familio.ps1 -Role Child -ServerUrl "https://<LAN_IP_SERVER>:8443" -CertPath ".\root_ca.crt" -PinPath ".\root_ca_sha256.txt"

   # Hoặc chế độ Safe Mode
   .\run_familio.ps1 -Role Child -SafeMode -ServerUrl "https://<LAN_IP_SERVER>:8443" -CertPath ".\root_ca.crt" -PinPath ".\root_ca_sha256.txt"
   ```

### 3.4. Làm mới dữ liệu (`-Fresh`) và tạo lại Root CA (`-RegenCa`)
- **Reset cơ sở dữ liệu và log về trạng thái sạch nhưng giữ nguyên Root CA** (điện thoại không cần cài lại chứng chỉ):
  ```powershell
  .\run_familio.ps1 -Role Server -Fresh
  ```
- **Tạo lại cặp chứng chỉ Root CA & Server mới độc lập** (không cần truyền kèm `-Fresh`; vẫn giữ khóa mã hóa dữ liệu cục bộ trừ khi kết hợp `-Fresh`):
  ```powershell
  .\run_familio.ps1 -Role Server -RegenCa
  ```
- **Dừng hệ thống an toàn:** Nhấn `Ctrl+C` tại cửa sổ đang chạy `run_familio.ps1` để đóng toàn bộ tiến trình con và tự động khôi phục cấu hình DNS gốc của Windows.

### 3.5. Cài chứng chỉ Root CA trên điện thoại khi dùng LAN HTTPS (`-Lan`)
- **Android (Chrome):** Truy cập `https://<LAN_IP_SERVER>:8443/ca.crt` → vào *Cài đặt → Bảo mật → Mã hóa & thông tin xác thực → Cài đặt chứng chỉ → Chứng chỉ CA* → chọn tệp vừa tải → truy cập `https://<LAN_IP_SERVER>:8443/dashboard`.
- **iOS (Safari):** Mở **Safari** truy cập `https://<LAN_IP_SERVER>:8443/ca.crt` → chọn *Cho phép* → mở *Cài đặt → Đã tải về hồ sơ* để cài đặt → vào *Cài đặt chung → Giới thiệu → Cài đặt tin cậy chứng nhận* và bật tin cậy cho **Familio Root CA** → mở `https://<LAN_IP_SERVER>:8443/dashboard`.

---

## 4. Hướng dẫn sử dụng

### 4.1. Giao diện Phụ huynh (Web Dashboard `/dashboard` và ứng dụng desktop `Parentio`)
Cả Web Dashboard (mở tại `https://127.0.0.1:8443/dashboard` hoặc `https://<LAN_IP>:8443/dashboard`) và ứng dụng desktop **Parentio** (`parent_ui/`, thành phần mở rộng tự khởi chạy ở `-Role All`) đều đồng bộ 7 khu vực chức năng:

1. **Thiết lập lần đầu & Đăng nhập:**
   - Ở chế độ thật (DB trống), màn hình đầu tiên cho phép tạo tài khoản phụ huynh quản trị duy nhất (mật khẩu tối thiểu 10 ký tự).
   - Ở `-SafeMode`, đăng nhập bằng tài khoản mẫu ở Mục 5.
2. **Tổng quan:**
   - Xem thời gian đã dùng, thời gian còn lại (gồm giờ thưởng), trạng thái trực tuyến của thiết bị trẻ, nút **Khóa ngay**, **Mở khóa**, **+15 phút**, **Tạm nghỉ 2 giờ** và tạo nhanh **Nhiệm vụ thưởng giờ**.
3. **Lịch & Hạn mức:**
   - Thiết lập hạn mức phút riêng cho ngày thường và cuối tuần (từ `0` đến `1440` phút), chỉnh lưới lịch tuần `7×48` (mỗi ô 30 phút) và cấu hình ngân sách theo từng nhóm ứng dụng.
4. **Lọc ứng dụng & Website:**
   - Bật/tắt chặn từng ứng dụng đã ghi nhận trên máy trẻ, bật/tắt nhóm nội dung DNS, cưỡng chế SafeSearch và bổ sung tên miền chặn/cho phép thủ công.
5. **Yêu cầu thêm giờ & Nhiệm vụ thưởng giờ:**
   - Nhận thông báo tức thì khi trẻ gửi yêu cầu xin thêm giờ (kèm lý do) hoặc báo đã hoàn thành nhiệm vụ; duyệt/từ chối để cộng giờ ngay xuống máy trẻ.
6. **Báo cáo & Minh bạch:**
   - Xem biểu đồ sử dụng theo ngày/tuần, Top 10 ứng dụng, Top 10 tên miền, nút **Cập nhật** lấy số liệu mới nhất từ thiết bị, xuất báo cáo **CSV** hoặc lưu/in **PDF**, xem nhật ký thay đổi và kích hoạt nút **Xóa toàn bộ dữ liệu của con** (xóa đồng thời trên Server và Agent).
7. **Thông báo & Cài đặt:**
   - Thêm/đổi tên/xóa hồ sơ trẻ, tạo **mã ghép đôi 8 ký tự (`XXXX-XXXX`, hiệu lực 10 phút)**, thu hồi thiết bị, đổi mật khẩu và chuyển đổi giao diện Sáng/Tối.

### 4.2. Giao diện Trẻ em (`Child Tray UI`)
1. **Ghép đôi thiết bị lần đầu:**
   - Mở biểu tượng **Familio** ở khay hệ thống Windows → vào *Cài đặt → Ghép đôi thiết bị* → nhập địa chỉ máy chủ gia đình và mã 8 ký tự do phụ huynh cung cấp.
2. **Theo dõi minh bạch hằng ngày:**
   - Xem thời gian còn lại, hạn mức ngày thường/cuối tuần, ngân sách nhóm ứng dụng, lưới lịch tuần `7×48`, mục **Hôm nay em đã dùng gì**, **Thông báo** và **Nhật ký thay đổi** (xem toàn bộ thay đổi quy tắc của phụ huynh).
3. **Tương tác cùng phụ huynh:**
   - Gửi yêu cầu **Xin thêm giờ** kèm lý do, đánh dấu hoàn thành **Nhiệm vụ thưởng giờ** và nhận thông báo nhắc nghỉ mắt **20-20-20** cũng như cảnh báo mốc 10/5/1 phút + 60 giây ân hạn trước khi khóa.
4. **Xác thực phụ huynh & Gỡ cài đặt hợp pháp:**
   - Tại mục *Cài đặt* (hoặc khi chọn *Thoát* trên khay ở chế độ thật), hệ thống yêu cầu nhập mật khẩu phụ huynh xác thực trực tiếp trên Server (khóa 15 phút sau 5 lần sai), ghi nhật ký kiểm toán, khôi phục cài đặt DNS Windows và dừng sạch ứng dụng.

---

## 5. Tài khoản mẫu (chỉ có trong `-SafeMode` hoặc `server/seed.py --demo`)

| Vai trò | Email | Mật khẩu | Phạm vi quyền hạn |
| :--- | :--- | :--- | :--- |
| **Phụ huynh (`parent`)** | `parent@familio.local` | `Familio@2026!` | Toàn quyền quản lý hồ sơ trẻ, thiết bị, chính sách, điều khiển từ xa và xóa dữ liệu F3. |
| **Trẻ — chỉ xem (`child-view`)** | `child@familio.local` | `FamilioChild@2026!` | Chỉ đọc chính sách, báo cáo và nhật ký thay đổi của chính hồ sơ được gắn (`child_id=1`); mọi thao tác ghi trả về `403`. |
| **Quản trị (`admin`)** | `admin@familio.local` | `FamilioAdmin@2026!` | Toàn quyền quản trị trên môi trường kiểm thử. |

---

## 6. Xử lý sự cố thường gặp

| Triệu chứng / Lỗi | Nguyên nhân | Cách khắc phục |
| :--- | :--- | :--- |
| **Lỗi khởi chạy khi thư mục chứa dấu cách hoặc tiếng Việt** | Phiên bản script cũ chưa bọc ngoặc kép tham số `Start-Process` hoặc thiếu mã hóa UTF-8. | Cập nhật phiên bản mới nhất của `run_familio.ps1` và `setup.ps1` (đã tích hợp `Format-ProcessArg` và `PYTHONUTF8=1`). |
| **Trùng cổng TCP `8443`** | Phiên `OGK-Server` cũ chưa dừng hoặc phần mềm khác chiếm cổng `8443`. | Đóng cửa sổ Familio cũ hoặc khởi chạy với cổng khác: `.\run_familio.ps1 -ServerPort 9443`. |
| **Trùng cổng UDP `53` (chế độ thật máy trẻ)** | VPN, Hyper-V/ICS, hoặc dịch vụ DNS khác đang chiếm cổng `53`. | Tắt tạm dịch vụ đang giữ cổng `53`, hoặc chạy thử chế độ an toàn `.\run_familio.ps1 -SafeMode` (dùng cổng `15353`). |
| **Mất mạng trên máy trẻ sau khi tắt nguồn đột ngột** | DNS card mạng Windows vẫn đang trỏ về `127.0.0.1` trong khi Agent đã dừng. | Mở PowerShell Run as Administrator tại thư mục dự án và chạy: `.\.venv\Scripts\python.exe -m agent.enforcer.dns_proxy --restore-dns --backup-path .\.runtime\agent\dns_backup.json`. |
| **Điện thoại hoặc máy Trẻ không truy cập được máy Server qua LAN** | Tường lửa Windows chặn cổng `8443`, khác lớp mạng Wi-Fi (Guest Wi-Fi cô lập client), hoặc nhập nhầm `<LAN_IP_SERVER>`. | Kiểm tra hai thiết bị cùng mạng Wi-Fi nội bộ, chạy lệnh `New-NetFirewallRule` mở cổng TCP `8443` ở Mục 3.3 và thay `<LAN_IP_SERVER>` bằng địa chỉ IPv4 thật. |
| **Trình duyệt báo cảnh báo chứng chỉ TLS trên điện thoại** | Chưa cài đặt hoặc chưa bật tin cậy cho tệp `root_ca.crt`. | Thực hiện lại bước cài Root CA tại Mục 3.5; nếu đổi mạng làm đổi IP LAN, khởi động lại Server với `-Lan` (Root CA cũ vẫn giữ nguyên, chỉ ký lại chứng chỉ máy chủ). |
| **Môi trường `.venv` lỗi khi sao chép sang máy khác** | `.venv` chứa đường dẫn tuyệt đối tới bộ cài Python của máy cũ. | Chạy `.\setup.ps1 -Force -WithTests` để tạo lại `.venv` sạch trên máy mới. |
