# Familio Tray UI

Tray UI dùng Python 3.11+, PySide6 và NDJSON theo [Hợp đồng V2](../../docs/api_contract_v2.md). Trên Windows, Agent giữ trạng thái hạn mức và xử lý chính sách trong Session 0. Tray chạy trong phiên đăng nhập với quyền của người dùng.

## Chạy thử trên macOS

Từ thư mục gốc repo, chọn interpreter `.venv/bin/python` trong VS Code nếu workspace đã lưu lựa chọn khác. Trên máy chưa có venv, tạo bằng `python3.11 -m venv .venv`.

Terminal 1:

```sh
.venv/bin/python -m pip install -r agent/tray_ui/requirements.txt
.venv/bin/python -m agent.tray_ui.mock_agent
```

Terminal 2:

```sh
FAMILIO_IPC_MODE=tcp .venv/bin/python -m agent.tray_ui.main --preview-schedule
```

Mở Familio từ biểu tượng đồng hồ trên thanh menu. Đóng cửa sổ để ẩn, rồi chọn **Mở Familio**. Cả cửa sổ lẫn menu khay có thể dùng để đồng bộ. Các thông báo do hệ điều hành hiển thị tùy quyền thông báo của ứng dụng.

| Lệnh Mock Agent | Kịch bản |
| --- | --- |
| `10`, `5`, `1` | Cảnh báo sắp hết giờ ngày |
| `lock`, `group`, `block` | Ân hạn 60 giây, hết hạn mức nhóm, đóng ứng dụng |
| `yes`, `no` | Duyệt hoặc từ chối yêu cầu chờ lâu nhất |
| `mute`, `restore` | Kiểm tra phản hồi lệnh âm thanh và `id` trong log |
| `empty`, `server` | Danh sách ứng dụng rỗng, lỗi kết nối Server |
| `drop`, `quit` | Ngắt kết nối hoặc dừng Mock Agent |

Bấm đồng bộ hai lần trong 10 giây hoặc xin giờ hai lần trong 60 giây để thử `RATE_LIMITED`. Khởi động lại Mock Agent để thử tự kết nối. Tray lấy trạng thái mỗi 1,5 giây và thử nối lại mỗi 3 giây. Các yêu cầu chưa biết kết quả không được tự gửi lại.

Chạy kiểm thử tự động trên macOS:

```sh
FAMILIO_TEST_NATIVE_TRAY=1 .venv/bin/python -m unittest discover -s tests -p test_tray_ui.py
```

Trên máy không có phiên đồ họa, dùng `QT_QPA_PLATFORM=offscreen` và bỏ `FAMILIO_TEST_NATIVE_TRAY`. Bộ test cần quyền mở socket loopback.

## Windows 10/11 x64

Từ PowerShell ở thư mục gốc repo:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r agent/tray_ui/requirements.txt
```

Chạy thử TCP trước bằng cùng các module `agent.tray_ui.mock_agent` và `agent.tray_ui.main` trong hai cửa sổ PowerShell. Đặt `$env:FAMILIO_IPC_MODE = "tcp"` trong cửa sổ chạy UI. TCP chỉ dùng âm thanh mô phỏng.

Khi Agent đã mở Named Pipe, chạy:

```powershell
$env:FAMILIO_IPC_MODE = "pipe"
.\.venv\Scripts\python.exe -m agent.tray_ui.main
```

### Bàn giao IPC cho N

- Agent tạo pipe cục bộ `\\.\pipe\FamilioAgent` với chủ sở hữu SYSTEM hoặc Administrators. Tray kiểm tra SID chủ sở hữu trước khi trao đổi dữ liệu. ACL cấp phía client `FILE_GENERIC_READ | FILE_WRITE_DATA` (bao gồm `READ_CONTROL`) cho phiên người dùng hợp lệ. Quyền tạo instance thuộc SYSTEM và Administrators. `FILE_GENERIC_WRITE` bao gồm bit tạo instance, nên tránh cấp quyền này cho tài khoản thường. [Microsoft Win32](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
- Agent áp dụng allowlist bốn action trong V2 và giữ hạn mức khi Tray đóng hay ngắt kết nối. Tray nhận sự kiện bất đồng bộ và trả kết quả âm thanh theo đúng `id`. Khi Agent gửi lệnh tắt tiếng, Agent lưu `was_muted` và gửi lại giá trị này khi mở khóa.
- Tray khởi chạy trong phiên người dùng bằng đăng ký đăng nhập theo tài khoản. Việc hiển thị lại sau khi Agent khởi động lại được xử lý qua reconnect. Tự mở lại Tray sau khi người dùng kết thúc tiến trình cần thống nhất cơ chế giám sát giữa N và V.
- V2 hiện cung cấp hạn mức theo nhóm và danh sách tiến trình đang mở. Nhật ký trong UI là các sự kiện nhận trong phiên. Lịch 7×48 là bản mẫu chỉ đọc trong chế độ TCP với `--preview-schedule`. Lịch thực, thời lượng từng ứng dụng, tên miền, nhật ký kiểm toán lâu dài, ghép nối và sự kiện chặn website cần dữ liệu hoặc quyết định phạm vi từ nhóm.

### Build, cài và gỡ

Sau khi đẩy thay đổi Tray lên nhánh `ui`, mở **Actions → Tray UI Windows x64** trên GitHub. Workflow chạy bộ kiểm thử Mock Agent trên Windows Server x64, build và kiểm tra bản `.exe` có thể khởi tạo giao diện ở chế độ Named Pipe. Khi job thành công, tải artifact `FamilioTray-windows-x64` để cài trên máy nghiệm thu.

Build trên máy Windows x64. Dùng Python 3.11 x64 trong môi trường riêng:

```powershell
.\agent\tray_ui\windows\build.ps1 -Python .\.venv\Scripts\python.exe
.\agent\tray_ui\windows\install.ps1 -Exe .\dist\FamilioTray.exe
.\agent\tray_ui\windows\uninstall.ps1
```

Gói cài gồm `FamilioTray.exe`, `install.ps1` và `uninstall.ps1`. Chạy hai script cài/gỡ bằng tài khoản dùng Tray. Script cài lưu chương trình dưới `%LOCALAPPDATA%\FamilioTray` và đăng ký tự khởi động qua `HKCU`. Script gỡ xóa chương trình và đăng ký của tài khoản đó. Thiết bị chạy gói đã đóng không cần cài Python.

### Nghiệm thu trên Windows sạch

- [ ] Dùng Windows 10/11 x64 sạch và tài khoản thường. Ghi thời gian từ khi bắt đầu cài gói đã build đến khi xuất hiện biểu tượng khay và mở được cửa sổ. Mục tiêu 15 phút.
- [ ] Kiểm tra menu, tiếng Việt, ô nhập và cảnh báo ở DPI 100%, 125%, 150% và 200%.
- [ ] Chạy TCP với Mock Agent, xác nhận tất cả cảnh báo, lỗi phản hồi và kết nối lại. Chạy tiếp với Named Pipe của Agent thật và so sánh quota ngày, quota nhóm với Agent.
- [ ] Thử Agent thật ở tài khoản thường. Nhận cảnh báo tức thời, kiểm tra yêu cầu xin giờ, đồng bộ và giới hạn tần suất. N xác nhận ACL và allowlist phía Agent.
- [ ] Bật media. Kiểm tra Agent dừng media, mute và khôi phục đúng trạng thái trước khóa cho cả loa đang bật và loa đã tắt tiếng sẵn.
- [ ] Đóng và mở lại Tray. Dừng Tray từ Task Manager và xác nhận Agent vẫn đếm giờ, chặn và khóa. Mở lại Tray, đối chiếu thời lượng đã dùng.
- [ ] Khởi động lại máy, đăng nhập và kiểm tra Tray tự hiện, kết nối lại với Agent và nhận đúng quota. Gỡ cài đặt rồi đăng nhập lại để kiểm tra đăng ký tự chạy đã được xóa.
