# Familio Agent (OGK-Agent) — Hướng dẫn Cài đặt & Vận hành Độc lập

`OGK-Agent` là tiến trình nền (Windows Service / Daemon) chịu trách nhiệm thực thi chính sách bảo vệ trẻ em cục bộ theo kiến trúc **Offline-First**:

1. **LocalStorage (`agent/storage/`)**: SQLite chế độ WAL, mã hóa bí mật bằng Windows DPAPI, xác thực toàn vẹn chính sách bằng chữ ký HMAC-SHA256.
2. **3 Bộ cưỡng chế thực tế (`agent/enforcer/`)**:
   - `ScreenTimeEnforcer`: Đếm thời gian sử dụng bằng đồng hồ đơn điệu (chống chỉnh lùi giờ M6, chống ngủ đông/reboot), lịch tuần `7x48` (UTC+7), khóa màn hình xuyên Session 0 (`WTSDisconnectSession`) & Hybrid Idle.
   - `AppController`: Chặn ứng dụng theo mã băm SHA-256 (có LRU cache chống đổi tên `.exe`) & fallback tên tiến trình UWP, hạn mức theo nhóm (`group_budgets`), danh sách bảo vệ tiến trình hệ thống.
   - `LocalDnsProxy` + `WindowsDnsManager`: DNS Proxy cục bộ (`127.0.0.1:53`), lọc 6 nhóm tên miền, chặn DoH/Canary, ép SafeSearch/YouTube Restricted Mode, tự động sao lưu & khôi phục DNS Windows khi thoát.
3. **Local IPC Named Pipe (`agent/ipc/`)**: Giao tiếp với Tray UI qua `\\.\pipe\FamilioAgent` (NDJSON, DACL bảo mật, `PIPE_REJECT_REMOTE_CLIENTS`) theo Hợp đồng v2.
4. **Windows Service (`agent/service/`)**: Chạy dưới tài khoản `LocalSystem`, tự hồi sinh qua SCM Recovery (`5s → 15s → 60s`), khóa cứng NTFS Protected ACL trên `C:\ProgramData\Familio`, xoay vòng log kèm che bí mật tự động.
5. **Tầng đồng bộ mạng (`agent/network/`)**: TLS 1.2+ Certificate Pinning, REST Heartbeat/Policy/Events Batch và WebSocket lệnh khẩn thời gian thực theo Hợp đồng v1.

---

## 1. Yêu cầu hệ thống

- **Hệ điều hành**: Windows 10 hoặc Windows 11 (64-bit / x64).
- **Python**: Python **3.11** trở lên (khuyến nghị Python 3.11 – 3.13 chính thức từ python.org).
- **Quyền thực thi**:
  - Chạy thử chế độ Offline an toàn (`--offline --safe-mode`) và chạy bộ kiểm thử (`pytest`): **không cần** quyền Administrator.
  - Cài đặt/bật/gỡ Windows Service (`agent.service`), khóa NTFS ACL (`C:\ProgramData\Familio`), hoặc trỏ DNS hệ thống thật (`127.0.0.1:53`): **bắt buộc** mở PowerShell bằng **Run as Administrator**.

---

## 2. Cài đặt nhanh trong 15 phút (trên máy Windows 10/11 sạch)

Mở **PowerShell** tại thư mục gốc kho mã nguồn `Familio`:

```powershell
# Bước 1: Tạo môi trường ảo riêng cho Agent (không cài vào Python/Miniconda hệ thống)
python -m venv .venv

# Bước 2: Kích hoạt môi trường ảo
.\.venv\Scripts\Activate.ps1

# Bước 3: Nâng cấp pip và cài đặt đúng các gói phụ thuộc của Agent
python -m pip install --upgrade pip
pip install -r agent/requirements.txt
```

> **Lưu ý khi chuẩn bị cài Windows Service (`LocalSystem`) trên máy cài Python 3.11 theo user (`%LOCALAPPDATA%\Programs\Python\Python311`)**:
> Tài khoản `LocalSystem` không đọc được DLL từ thư mục `AppData` của user nên có thể phát sinh **lỗi 1053** nếu thiếu tệp thực thi/DLL cạnh nhau.
> - Script `.\setup.ps1` và lệnh `python -m agent.service install` đã **tự động sao chép** `pythonservice.exe` cùng 3 DLL (`python311.dll`, `pywintypes311.dll`, `pythoncom311.dll`) vào `.venv\Scripts\`.
> - Nếu tạo `.venv` thủ công không qua `.\setup.ps1`, hãy chạy một lần khối lệnh PowerShell sau (sau khi cài `requirements.txt`):
> ```powershell
> $BasePy = & .\.venv\Scripts\python.exe -c "import sys; print(sys.base_prefix)"
> Copy-Item .\.venv\Lib\site-packages\win32\pythonservice.exe .\.venv\Scripts\ -Force
> Copy-Item "$BasePy\python311.dll" .\.venv\Scripts\ -Force
> Copy-Item .\.venv\Lib\site-packages\pywin32_system32\pywintypes311.dll .\.venv\Scripts\ -Force
> Copy-Item .\.venv\Lib\site-packages\pywin32_system32\pythoncom311.dll .\.venv\Scripts\ -Force
> ```

---

## 3. Chạy thử chế độ Offline an toàn (`--offline --safe-mode`)

Chế độ `--offline --safe-mode` chạy đầy đủ LocalStorage, 3 Enforcer và Named Pipe IPC **hoàn toàn độc lập** (không kết nối Server, không sửa DNS card mạng Windows, không gọi `LockWorkStation`, DNS Proxy lắng nghe cổng UDP ngẫu nhiên):

```powershell
# Chạy thử với tệp SQLite tạm để không ảnh hưởng C:\ProgramData\Familio
python -m agent.main --offline --safe-mode --db-path .tmp_test\offline_demo.db
```

Nhấn **`Ctrl+C`** để dừng tiến trình gọn gàng trong `< 3 giây` (tự động checkpoint SQLite WAL và khôi phục DNS nếu có chỉnh sửa).

Xem toàn bộ tùy chọn CLI của Agent Daemon:

```powershell
python -m agent.main --help
```

---

## 4. Kiểm thử kênh IPC cục bộ bằng `mock_tray_cli`

Trong khi Agent đang chạy ở cửa sổ PowerShell thứ 1 (mục 3), mở cửa sổ PowerShell thứ 2 (đã kích hoạt `.venv`) để giao tiếp trực tiếp qua Named Pipe `\\.\pipe\FamilioAgent`:

```powershell
# Kiểm tra kết nối sống (ping)
python -m agent.ipc.mock_tray_cli --action ping

# Lấy trạng thái tổng hợp 14 trường theo Hợp đồng v2 (get_status)
python -m agent.ipc.mock_tray_cli --action get_status

# Gửi yêu cầu xin thêm giờ (5..120 phút, giới hạn 60s/lần)
python -m agent.ipc.mock_tray_cli --action request_extra_time --minutes 15 --reason "Em cần nộp bài tập"

# Mở phiên dòng lệnh tương tác liên tục
python -m agent.ipc.mock_tray_cli --interactive
```

---

## 5. Quản trị Windows Service (`agent.service`)

Mở PowerShell với quyền **Run as Administrator** (đã kích hoạt `.venv`). Lệnh `install` sẽ tự động kiểm tra và sao chép `pythonservice.exe`, `python311.dll`, `pywintypes311.dll`, `pythoncom311.dll` vào `.venv\Scripts\` và đăng ký trực tiếp `.venv\Scripts\pythonservice.exe` với SCM để tránh lỗi 1053:

```powershell
# 1. Cài đặt Windows Service (LocalSystem, tự khởi động, SCM Recovery 5s->15s->60s, khóa NTFS ACL)
#    Ví dụ cài chạy Offline an toàn để kiểm thử dịch vụ:
python -m agent.service install --startup auto --offline --safe-mode --allow-headless

#    Hoặc cài chạy sản phẩm thực tế kết nối OGK-Server (mặc định BẬT chống chạy ẩn F5):
python -m agent.service install --startup auto --server https://<SERVER_LAN_IP>:8443

# 2. Khởi động dịch vụ
python -m agent.service start

# 3. Xem trạng thái SCM, SCM Recovery, NTFS ACL và service_config.json (hỗ trợ thêm --json)
python -m agent.service status

# 4. Khởi động lại / Dừng dịch vụ an toàn (tự khôi phục DNS Windows)
python -m agent.service restart
python -m agent.service stop

# 5. Gỡ bỏ hoàn toàn Windows Service khỏi SCM (thêm --purge-config để xóa luôn service_config.json)
python -m agent.service uninstall
```

Nhật ký nền của Service được ghi xoay vòng tự động (5 MB × 3 tệp, tự động che bí mật) tại `C:\ProgramData\Familio\logs\agent_service.log` và Windows Event Log.

---

## 6. Chạy bộ kiểm thử tự động (`pytest`)

Chạy toàn bộ bộ kiểm thử đơn vị và tích hợp của Agent:

```powershell
pytest -v
```

Kiểm tra nhanh không phát sinh `RuntimeWarning` trên các điểm vào CLI:

```powershell
python -W error::RuntimeWarning -m agent.main --help
python -W error::RuntimeWarning -m agent.service --help
python -W error::RuntimeWarning -m agent.ipc.mock_tray_cli --help
```

---

## 7. Ghép nối Online với OGK-Server

Khi triển khai kết nối với máy chủ `OGK-Server` (Hợp đồng v1):

1. Đặt cặp tệp chứng chỉ công khai `root_ca.crt` và mã băm ghim `root_ca_sha256.txt` vào `agent/certs/` (tuyệt đối không sao chép `*.key` sang máy trẻ).
2. Ghép đôi thiết bị bằng cờ `--server` (tương ứng trường `server_url` trong `service_config.json`) và `--enroll <MÃ_8_KÝ_TỰ>`:

```powershell
# Chạy thử ghép đôi ở chế độ an toàn
python -m agent.main --server https://<SERVER_LAN_IP>:8443 --enroll ABCD-1234 --safe-mode

# Nếu dùng chung tệp DPAPI cho Windows Service LocalSystem (chạy với quyền Administrator):
python -m agent.main --server https://<SERVER_LAN_IP>:8443 --enroll ABCD-1234 --dpapi-scope local_machine
```

> Bí mật (`refresh_token`, `policy_secret`) được mã hóa bằng Windows DPAPI; `access_token` chỉ tồn tại trên RAM và không bao giờ được ghi xuống ổ đĩa hoặc xuất ra nhật ký.

---

## 8. Tuyên bố minh bạch — Cơ chế chống chạy ẩn (F5)

Familio được thiết kế theo nguyên tắc **bảo vệ trẻ em minh bạch, tuyệt đối không phải phần mềm gián điệp (anti-spyware / anti-stalkerware — yêu cầu F5)**:

- Khi cài đặt dưới dạng **Windows Service** (`agent.service`), cơ chế **Watchdog chống chạy ẩn F5 được BẬT mặc định** (`require_tray=True`, thời gian ân hạn mặc định `--tray-grace-sec 90`).
- Nếu máy đang có người dùng đăng nhập mở khóa (`has_unlocked_interactive_user() == True`) nhưng **không có biểu tượng Tray UI kết nối tới Named Pipe** liên tục quá thời gian ân hạn, Agent sẽ **tự dừng sạch** (`exit_code=0`, không kích hoạt SCM Recovery), lưu trạng thái SQLite WAL, khôi phục nguyên trạng DNS Windows và ghi cảnh báo vào Windows Event Log.
- Khi máy đang ở màn hình khóa hoặc chưa đăng nhập (Login Screen), bộ đếm vắng Tray được đặt lại để tránh tự tắt nhầm.
- Cờ `--allow-headless` chỉ dùng cho mục đích kiểm thử kỹ thuật cục bộ (không dùng trong vận hành thực tế trên máy trẻ em).
