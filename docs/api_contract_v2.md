# HỢP ĐỒNG GIAO TIẾP NỘI BỘ (API CONTRACT V2): AGENT ↔ TRAY UI

- **Dự án:** Familio (OpenGuard Kids)
- **Phiên bản:** 2.0
- **Ngày ban hành:** 2026-11-27
- **Phạm vi áp dụng:** Phân hệ **Agent** (Windows Service) và Phân hệ **Tray UI** (Giao diện khay hệ thống)
- **Môi trường vận hành chính thức:** Windows 10/11 (64-bit), Python 3.11+

---

## 1. Mục đích và Phân định trách nhiệm

Tài liệu này là bản thỏa thuận duy nhất quy định giao thức trao đổi dữ liệu nội bộ (IPC) giữa **Agent** và **Tray UI** trên máy tính của trẻ, kèm theo hướng dẫn phát triển trên macOS và tích hợp sang Windows.

- **Agent (Máy chủ IPC — Chạy tại Session 0 với quyền SYSTEM):**
  - Thực thi toàn bộ chính sách bảo vệ: đếm thời gian sử dụng, kiểm soát ứng dụng, lọc mạng DNS, khóa màn hình, đồng bộ dữ liệu với Server.
  - Là **nguồn dữ liệu duy nhất** về trạng thái thời gian, nhóm ứng dụng và trạng thái khóa máy.
- **Tray UI (Máy khách IPC — Chạy tại Session 1 thuộc phiên người dùng):**
  - Hiển thị thời gian còn lại trong ngày và theo từng nhóm ứng dụng.
  - Hiển thị thông báo cảnh báo tức thời và hộp thoại đếm ngược trước khi khóa máy.
  - Cung cấp nút **"Xin thêm giờ"** và nút **"Đồng bộ ngay"**.
  - Thực hiện lệnh tắt/mở âm thanh hệ thống theo sự ủy quyền của Agent.

---

## 2. Quy chuẩn Kết nối và Đóng gói dữ liệu

### 2.1. Kênh truyền
Hệ thống sử dụng hai chế độ kết nối có cấu trúc dữ liệu hoàn toàn giống nhau, chuyển đổi thông qua biến môi trường `FAMILIO_IPC_MODE`:

| Môi trường | Giao thức | Địa chỉ mặc định | Giá trị `FAMILIO_IPC_MODE` |
| :--- | :--- | :--- | :--- |
| **Chính thức (Windows)** | Windows Named Pipe | `\\.\pipe\FamilioAgent` | `pipe` (mặc định trên Windows) |
| **Phát triển / Giả lập (macOS)** | Localhost TCP Socket | `127.0.0.1:47890` | `tcp` |

### 2.2. Định dạng gói tin (NDJSON)
- Mọi bản tin trao đổi sử dụng định dạng **NDJSON (Newline-Delimited JSON)**, mã hóa **UTF-8**.
- Mỗi bản tin là **một chuỗi JSON duy nhất nằm trên một dòng** và bắt buộc kết thúc bằng ký tự xuống dòng `\n`.
- Không chèn ký tự xuống dòng thô bên trong nội dung JSON (nếu có văn bản nhiều dòng, phải mã hóa thành `\n` theo chuẩn JSON).
- Kích thước tối đa cho mỗi bản tin là **64 KB**.

### 2.3. Phân loại khung bản tin (`kind`)

| Giá trị `kind` | Chiều truyền | Mục đích |
| :--- | :--- | :--- |
| `request` | Tray UI → Agent | Tray UI gửi yêu cầu lấy thông tin hoặc kích hoạt thao tác hợp lệ. |
| `command` | Agent → Tray UI | Agent ủy quyền Tray UI thực hiện thao tác trên phiên người dùng (điều khiển loa). |
| `response` | Hai chiều | Phản hồi trực tiếp cho một `request` hoặc `command`, bắt buộc khớp trường `id`. |
| `event` | Agent → Tray UI | Agent chủ động đẩy thông báo tức thời sang Tray UI (không cần phản hồi). |

---

## 3. Quy định Bảo mật và Ổn định vận hành

### 3.1. Chống giả mạo và Phân quyền
- **Phân quyền Named Pipe (Windows):** Agent thiết lập Security Descriptor (ACL) chỉ cho phép quyền `SYSTEM` và `Administrators` khởi tạo máy chủ Pipe; tài khoản người dùng thường chỉ được quyền kết nối để đọc/ghi dữ liệu hợp lệ.
- **Danh sách hành động cho phép (Allowlist):** Agent chỉ tiếp nhận đúng 4 hành động từ Tray UI: `get_status`, `request_extra_time`, `force_sync`, và `ping`.
- **Nghiêm cấm can thiệp quyền thực thi:** Tray UI tuyệt đối không có quyền gửi lệnh mở khóa màn hình, thay đổi hạn mức thời gian, bỏ chặn ứng dụng hay dừng dịch vụ. Mọi bản tin không nằm trong danh sách cho phép hoặc cố tình giả mạo sẽ bị từ chối ngay lập tức với mã lỗi `FORBIDDEN` hoặc `UNKNOWN_ACTION`.

### 3.2. Tách biệt vòng đời và Tự động kết nối lại
- **Khi Agent chưa sẵn sàng hoặc khởi động lại:** Tray UI không được báo lỗi dừng chương trình. Giao diện phải chuyển sang trạng thái *"Đang kết nối dịch vụ bảo vệ..."* và tự động thử kết nối lại sau mỗi **3 giây**.
- **Khi Tray UI bị người dùng tắt:** Nếu trẻ dùng Task Manager đóng Tray UI, Agent vẫn tiếp tục đếm giờ, chặn ứng dụng, lọc mạng và khóa màn hình bình thường, không phụ thuộc vào Tray UI.

---

## 4. Đặc tả Chi tiết các Bản tin

### 4.1. Tray UI gửi yêu cầu sang Agent (`request` → `response`)

#### A. Lấy trạng thái tổng hợp (`get_status`)
Tray UI gọi định kỳ mỗi **1 đến 2 giây** để cập nhật đồng hồ đếm ngược và trạng thái các nhóm ứng dụng.

**Yêu cầu (Tray UI → Agent):**
```json
{"kind":"request","id":"req-001","action":"get_status","timestamp":"2026-11-27T14:30:00+07:00","payload":{}}
```

**Phản hồi (Agent → Tray UI):**
```json
{"kind":"response","id":"req-001","ok":true,"payload":{"quota_date":"2026-11-27","daily_quota_sec":7200,"quota_used_sec":3600.5,"quota_remaining_sec":3599.5,"is_counting":true,"is_idle":false,"is_locked_screen":false,"fail_open_active":false,"lock_active":false,"lock_remaining_sec":0.0,"lock_reason":"","next_allowed_time":null,"group_usage":{"games":{"used_sec":1200.0,"limit_sec":2700,"remaining_sec":1500.0,"exceeded":false,"kill_on_lock":true},"creative":{"used_sec":600.0,"limit_sec":3600,"remaining_sec":3000.0,"exceeded":false,"kill_on_lock":false},"study":{"used_sec":1800.0,"limit_sec":7200,"remaining_sec":5400.0,"exceeded":false,"kill_on_lock":false}},"active_monitored_apps":["Solitaire.exe","mspaint.exe"]}}
```

**Ý nghĩa các trường dữ liệu trong `payload`:**
- `quota_date`: Ngày tính hạn mức hiện tại theo múi giờ UTC+7 (`YYYY-MM-DD`).
- `daily_quota_sec`: Tổng thời gian được phép sử dụng trong ngày (giây).
- `quota_used_sec`: Thời gian đã sử dụng trong ngày (giây).
- `quota_remaining_sec`: Thời gian còn lại trong ngày (giây).
- `is_counting`: `true` nếu đồng hồ đang chạy; `false` nếu máy đang nghỉ (`is_idle`) hoặc đang bị khóa.
- `is_idle`: `true` nếu người dùng không thao tác chuột/bàn phím từ 5 phút trở lên.
- `is_locked_screen`: `true` nếu màn hình Windows hiện đang bị khóa.
- `fail_open_active`: `true` nếu thiết bị mất kết nối Server quá 4 ngày và đang tạm nới lỏng hạn chế.
- `lock_active`: `true` nếu Agent đang áp dụng lệnh khóa và chặn đăng nhập lại (Re-lock).
- `lock_remaining_sec`: Số giây khóa còn lại (dùng cho chế độ có thời hạn khóa; bằng `0.0` nếu khóa theo ngày/lịch).
- `lock_reason`: Lý do khóa (`"quota_exceeded"`, `"outside_schedule"`, hoặc `""`).
- `next_allowed_time`: Thời điểm dự kiến được sử dụng lại (chuỗi ISO-8601 hoặc `null` nếu chưa xác định).
- `group_usage`: Thống kê thời gian theo từng nhóm ứng dụng (`used_sec`, `limit_sec`, `remaining_sec`, `exceeded`, `kill_on_lock`).
- `active_monitored_apps`: Danh sách tên tiến trình đang mở thuộc diện theo dõi.

---

#### B. Gửi yêu cầu xin thêm giờ (`request_extra_time`)
Được gửi khi trẻ bấm nút **"Xin thêm giờ"** trên giao diện. Agent tiếp nhận và chuyển tiếp lên Server để phụ huynh phê duyệt.

**Yêu cầu (Tray UI → Agent):**
```json
{"kind":"request","id":"req-002","action":"request_extra_time","timestamp":"2026-11-27T15:50:00+07:00","payload":{"requested_minutes":15,"reason":"Em cần nộp bài tập Tin học trên web trường"}}
```
- `requested_minutes` (số nguyên): Số phút xin thêm, hợp lệ trong khoảng từ `5` đến `120`.
- `reason` (chuỗi): Lý do xin thêm giờ, tối đa `200` ký tự.

**Phản hồi tiếp nhận (Agent → Tray UI):**
```json
{"kind":"response","id":"req-002","ok":true,"payload":{"request_id":"ext-9821","status":"pending","message":"Đã gửi yêu cầu tới phụ huynh. Vui lòng chờ phê duyệt."}}
```

*Quy định giới hạn tần suất:* Tối đa 1 yêu cầu mỗi **60 giây** (nếu gửi nhanh hơn, Agent trả về mã lỗi `RATE_LIMITED`). Kết quả đồng ý hoặc từ chối sẽ được Agent đẩy về sau qua sự kiện `extra_time_result`.

---

#### C. Đồng bộ chính sách ngay lập tức (`force_sync`)
Được gửi khi người dùng chọn **"Đồng bộ ngay"** trên menu khay hệ thống để kéo chính sách mới nhất từ Server về tức thì thay vì chờ chu kỳ định kỳ.

**Yêu cầu (Tray UI → Agent):**
```json
{"kind":"request","id":"req-003","action":"force_sync","timestamp":"2026-11-27T15:52:00+07:00","payload":{}}
```

**Phản hồi (Agent → Tray UI):**
```json
{"kind":"response","id":"req-003","ok":true,"payload":{"synced":true,"policy_version":12,"message":"Đã cập nhật chính sách mới nhất."}}
```

*Quy định giới hạn tần suất:* Tối đa 1 lần mỗi **10 giây** (nếu bấm nhanh hơn, Agent trả về mã lỗi `RATE_LIMITED`).

---

#### D. Kiểm tra kết nối (`ping`)
**Yêu cầu (Tray UI → Agent):**
```json
{"kind":"request","id":"req-004","action":"ping","timestamp":"2026-11-27T15:53:00+07:00","payload":{}}
```

**Phản hồi (Agent → Tray UI):**
```json
{"kind":"response","id":"req-004","ok":true,"payload":{"status":"alive"}}
```

---

### 4.2. Agent chủ động đẩy sự kiện cảnh báo sang Tray UI (`event`)

Tray UI cần lắng nghe liên tục trên kết nối đang mở để hiển thị thông báo (Toast Notification hoặc hộp thoại nổi) ngay khi nhận được các sự kiện sau:

#### A. Cảnh báo sắp hết giờ ngày (`quota_warning`)
Phát ở các mốc còn lại `10 phút`, `5 phút` và `1 phút`.
```json
{"kind":"event","type":"quota_warning","timestamp":"2026-11-27T15:55:00+07:00","payload":{"remaining_min":5,"message":"Bạn chỉ còn 5 phút sử dụng máy tính hôm nay. Hãy lưu lại bài làm."}}
```

#### B. Cảnh báo đếm ngược ân hạn trước khi khóa máy (`lock_countdown`)
Phát ngay trước khi bước vào trạng thái khóa máy (thời gian ân hạn mặc định `60` giây). Tray UI hiển thị hộp thoại nổi ghi rõ thời gian còn lại, lý do khóa và thời điểm mở lại (`next_allowed_time`) để trẻ kịp lưu bài học hoặc bản vẽ.
```json
{"kind":"event","type":"lock_countdown","timestamp":"2026-11-27T15:59:00+07:00","payload":{"grace_sec":60,"reason":"quota_exceeded","next_allowed_time":"2026-11-28T07:00:00+07:00","message":"Đã hết thời gian sử dụng hôm nay. Máy sẽ tự động khóa sau 60 giây."}}
```

#### C. Cảnh báo sắp hết hạn mức nhóm ứng dụng (`group_warning`)
```json
{"kind":"event","type":"group_warning","timestamp":"2026-11-27T14:44:00+07:00","payload":{"group":"games","grace_sec":60,"message":"Nhóm ứng dụng Trò chơi đã hết hạn mức hôm nay và sẽ tự đóng sau 60 giây."}}
```

#### D. Thông báo ứng dụng bị đóng (`app_blocked`)
```json
{"kind":"event","type":"app_blocked","timestamp":"2026-11-27T14:45:00+07:00","payload":{"app_name":"Solitaire.exe","reason":"group_budget_exceeded","message":"Ứng dụng Solitaire.exe đã bị đóng do vượt hạn mức thời gian nhóm Trò chơi."}}
```

#### E. Kết quả phê duyệt xin thêm giờ (`extra_time_result`)
```json
{"kind":"event","type":"extra_time_result","timestamp":"2026-11-27T15:51:30+07:00","payload":{"request_id":"ext-9821","approved":true,"granted_minutes":15,"message":"Phụ huynh đã đồng ý cấp thêm 15 phút sử dụng."}}
```

---

### 4.3. Agent ủy quyền điều khiển âm thanh cho Tray UI (`command` → `response`)

Khi chạy dưới dạng Windows Service tại Session 0, Agent không thể trực tiếp tác động vào thiết bị âm thanh thuộc phiên người dùng (Session 1). Do đó, Agent gửi lệnh ủy quyền cho Tray UI xử lý:

#### A. Dừng phát media và tắt tiếng khi khóa máy (`audio_mute`)
**Lệnh (Agent → Tray UI):**
```json
{"kind":"command","id":"cmd-001","action":"audio_mute","timestamp":"2026-11-27T16:00:00+07:00","payload":{"send_media_stop":true}}
```

**Hành động bắt buộc của Tray UI (trên Windows):**
1. Nếu `send_media_stop` là `true`: Gửi phím hệ thống `VK_MEDIA_STOP` (`0xB2`) để dừng trình phát video/âm thanh đang chạy (không dùng `PLAY_PAUSE` để tránh vô tình phát ngược video đang tạm dừng).
2. Dùng thư viện `pycaw` đọc trạng thái tắt tiếng hiện tại của loa (`was_muted`: `true` hoặc `false`).
3. Đặt loa về trạng thái tắt tiếng (`SetMute(1)`).
4. Gửi phản hồi lại Agent kèm giá trị `was_muted` để Agent lưu xuống SQLite phòng trường hợp máy khởi động lại giữa lúc đang khóa.

**Phản hồi (Tray UI → Agent):**
```json
{"kind":"response","id":"cmd-001","ok":true,"payload":{"was_muted":false,"is_muted":true}}
```

#### B. Khôi phục âm thanh khi mở khóa (`audio_restore`)
**Lệnh (Agent → Tray UI):**
```json
{"kind":"command","id":"cmd-002","action":"audio_restore","timestamp":"2026-11-27T16:30:00+07:00","payload":{"was_muted":false}}
```

**Hành động bắt buộc của Tray UI (trên Windows):**
- Đặt trạng thái loa về đúng giá trị `was_muted` mà Agent truyền xuống (`false` → mở lại loa; `true` → giữ nguyên trạng thái tắt tiếng trước khi khóa).

**Phản hồi (Tray UI → Agent):**
```json
{"kind":"response","id":"cmd-002","ok":true,"payload":{"is_muted":false}}
```

---

### 4.4. Bảng Mã lỗi chuẩn

Khi xử lý yêu cầu hoặc lệnh thất bại, bản tin phản hồi tuân theo định dạng:
```json
{"kind":"response","id":"req-003","ok":false,"error":{"code":"RATE_LIMITED","message":"Vui lòng chờ 10 giây trước khi đồng bộ lại."}}
```

| Mã lỗi (`code`) | Ý nghĩa |
| :--- | :--- |
| `INVALID_JSON` | Bản tin sai cú pháp JSON hoặc thiếu trường dữ liệu bắt buộc. |
| `UNKNOWN_ACTION` | Tên hành động (`action`) không nằm trong hợp đồng. |
| `FORBIDDEN` | Hành động không được phép thực hiện từ phía Tray UI. |
| `RATE_LIMITED` | Gửi yêu cầu quá nhanh (áp dụng cho `force_sync` và `request_extra_time`). |
| `SERVER_UNREACHABLE` | Agent không thể kết nối tới Server để xử lý yêu cầu. |
| `AUDIO_UNAVAILABLE` | Không tìm thấy thiết bị âm thanh hoặc không thể điều khiển loa. |
| `INTERNAL_ERROR` | Lỗi nội bộ không mong muốn. |

---

## 5. Hướng dẫn Phát triển và Chạy thử trên macOS (Dành cho V)

Do macOS không hỗ trợ trực tiếp **Windows Named Pipe** và thư viện âm thanh **pycaw**, toàn bộ mã nguồn Tray UI cần tách riêng lớp giao diện khỏi lớp phụ thuộc hệ điều hành để có thể phát triển và kiểm thử trọn vẹn trên máy Mac.

### 5.1. Công nghệ sử dụng
- **Ngôn ngữ:** Python 3.11+ (đồng nhất với Agent).
- **Thư viện giao diện:** **PySide6** (hoặc **PyQt6**) — hỗ trợ sẵn biểu tượng khay hệ thống (`QSystemTrayIcon`), cửa sổ thông báo và chạy đồng nhất trên cả macOS lẫn Windows.
- **Không sử dụng:** Các thư viện đặc thù của macOS (`rumps`, `pyobjc`) hoặc giao diện độc quyền Windows (`C# WinForms`, `WPF`).

### 5.2. Cấu trúc thư mục tách lớp đề xuất (`ui/`)

```text
ui/
├── main.py                # Điểm khởi chạy chính, chọn kênh IPC & Audio theo hệ điều hành
├── tray_app.py            # Giao diện Tray, cửa sổ đếm ngược, form Xin thêm giờ (chạy chung Mac & Windows)
├── ipc/
│   ├── base.py            # Lớp trừu tượng: connect(), send_request(), listen(), close()
│   ├── tcp_client.py      # Dùng trên macOS khi chạy thử với Mock Agent (127.0.0.1:47890)
│   └── pipe_client.py     # Dùng trên Windows (kết nối \\.\pipe\FamilioAgent qua pywin32)
├── audio/
│   ├── base.py            # Lớp trừu tượng: mute_and_stop() và restore(was_muted)
│   ├── mock_audio.py      # Dùng trên macOS: in log thao tác loa ra Terminal và trả kết quả giả lập
│   └── win_audio.py       # Dùng trên Windows: gọi VK_MEDIA_STOP và pycaw
└── mock_agent.py          # Chương trình giả lập Agent chạy trên macOS để tự kiểm thử toàn bộ luồng
```

### 5.3. Cài đặt môi trường và quản lý thư viện
Trong tệp `requirements.txt`, các thư viện riêng của Windows phải gắn nhãn hệ điều hành (`sys_platform == "win32"`) để máy Mac tự động bỏ qua khi cài đặt:

```text
PySide6>=6.6.0
pywin32>=306; sys_platform == "win32"
pycaw>=20240210; sys_platform == "win32"
comtypes>=1.4.0; sys_platform == "win32"
```

### 5.4. Cách chạy thử toàn bộ tính năng trên macOS
1. **Mở Terminal 1 — Khởi chạy `ui/mock_agent.py`:**
   - Mở máy chủ TCP tại `127.0.0.1:47890`, đọc/ghi theo chuẩn NDJSON ở Mục 4.
   - Cho `quota_remaining_sec` giảm dần mỗi giây để kiểm chứng đồng hồ đếm ngược trên giao diện.
   - Cung cấp menu phím tắt đơn giản trên Terminal 1 để chủ động bắn thử từng sự kiện: `quota_warning`, `lock_countdown`, `group_warning`, `app_blocked`, `extra_time_result`, `audio_mute`, và `audio_restore`.
2. **Mở Terminal 2 — Khởi chạy Tray UI ở chế độ TCP:**
   ```bash
   export FAMILIO_IPC_MODE=tcp
   python -m ui.main
   ```
3. **Các kịch bản cần tự kiểm chứng trên macOS:**
   - Đồng hồ hiển thị đúng thời gian ngày và thời gian từng nhóm (`games`, `creative`, `study`).
   - Thông báo nổi hiện đúng khi nhận từng sự kiện từ Terminal 1.
   - Bấm **"Xin thêm giờ"** và **"Đồng bộ ngay"** gửi đúng định dạng JSON sang Terminal 1 và xử lý đúng phản hồi lỗi `RATE_LIMITED`.
   - Nhận lệnh `audio_mute` / `audio_restore` từ Terminal 1 → `mock_audio.py` in log rõ ràng và gửi lại `response` khớp đúng `id`.
   - Tắt đột ngột Terminal 1 → Tray UI chuyển sang trạng thái *"Đang kết nối dịch vụ bảo vệ..."* (không văng app); bật lại Terminal 1 → Tray UI tự động kết nối lại sau tối đa 3 giây.

---

## 6. Quy trình Chuyển đổi và Tích hợp từ macOS sang Windows

### 6.1. Quy tắc viết mã tương thích chéo
1. **Đường dẫn tệp:** Luôn dùng `pathlib.Path` (ví dụ `Path(__file__).parent / "assets" / "icon.png"`), không nối chuỗi bằng dấu `/` hoặc `\` thủ công.
2. **Biểu tượng khay hệ thống (Icon):** Sử dụng tệp `.png` (kèm `.ico` nếu cần tối ưu hiển thị trên Taskbar Windows) kích thước `32x32` hoặc `64x64`, không dùng tệp `.icns` của macOS.
3. **Nạp thư viện theo điều kiện (Lazy Import):** Chỉ `import win32file`, `win32pipe`, `pycaw`, `comtypes` bên trong `pipe_client.py` và `win_audio.py`, và chỉ gọi hai tệp này khi `sys.platform == "win32"` và `FAMILIO_IPC_MODE == "pipe"`. Điều này giúp mã nguồn không phát sinh lỗi `ModuleNotFoundError` khi chạy trên macOS.
4. **Mã hóa văn bản:** Luôn chỉ định rõ `encoding="utf-8"` khi đọc/ghi tệp và khi truyền/nhận dữ liệu qua Socket hoặc Named Pipe để hiển thị tiếng Việt có dấu chính xác trên Windows.

### 6.2. Quy trình 4 bước đem từ macOS sang Windows tích hợp
Khi V hoàn tất phát triển trên nhánh `ui` và đẩy lên GitHub, việc chạy thử và tích hợp trên máy Windows thực hiện theo đúng trình tự sau:

**Bước 1 — Kéo nhánh `ui` và cài đặt thư viện trên Windows:**
```powershell
git fetch origin
git checkout ui
git pull origin ui
pip install -r requirements.txt
```
*(Trình cài đặt `pip` trên Windows sẽ tự động cài bổ sung `pywin32`, `pycaw` và `comtypes`).*

**Bước 2 — Kiểm tra giao diện trước với Mock Agent (chế độ TCP):**
```powershell
# Cửa sổ PowerShell 1:
$env:FAMILIO_IPC_MODE = "tcp"
python -m ui.mock_agent

# Cửa sổ PowerShell 2:
$env:FAMILIO_IPC_MODE = "tcp"
python -m ui.main
```
*Mục đích:* Xác nhận giao diện PySide6, biểu tượng khay hệ thống Windows, font tiếng Việt và cửa sổ thông báo hiển thị bình thường trước khi nối vào Agent thật.

**Bước 3 — Kiểm thử tích hợp thật với Agent (chế độ Named Pipe):**
- Khởi chạy phân hệ Agent trên Windows (lắng nghe tại `\\.\pipe\FamilioAgent`).
- Khởi chạy Tray UI ở chế độ chính thức:
  ```powershell
  $env:FAMILIO_IPC_MODE = "pipe"
  python -m ui.main
  ```

**Bước 4 — Danh sách kiểm tra nghiệm thu tích hợp (Checklist bắt buộc):**
- [ ] **Kết nối & Trạng thái:** Tray UI kết nối thành công vào `\\.\pipe\FamilioAgent`, hiển thị khớp thời gian còn lại trong ngày và của các nhóm `games`, `creative`, `study`.
- [ ] **Cảnh báo tức thời:** Khi Agent phát `lock_countdown` hoặc `app_blocked` (ví dụ khi đóng `Notepad` / `Solitaire`), thông báo nổi hiện ngay trên màn hình Windows.
- [ ] **Ủy quyền âm thanh thật:** Mở sẵn video YouTube có tiếng → Agent gửi `audio_mute` → Tray UI dừng media và tắt tiếng loa thật của Windows → Agent gửi `audio_restore` → loa tự khôi phục đúng trạng thái trước khi khóa.
- [ ] **Thao tác người dùng:** Gửi **"Xin thêm giờ"** và bấm **"Đồng bộ ngay"** → Agent nhận đúng JSON, trả phản hồi hợp lệ và áp dụng đúng giới hạn chống bấm liên tục (`RATE_LIMITED`).
- [ ] **Bảo mật & Độ bền:** Gửi thử gói tin lạ bị Agent từ chối bằng `FORBIDDEN`/`UNKNOWN_ACTION`; tắt rồi bật lại Agent thì Tray UI tự nối lại sau 3 giây; tắt Tray UI bằng Task Manager thì Agent vẫn tiếp tục đếm giờ và khóa máy bình thường.

---

## 7. Quy định Quản lý phiên bản và Phối hợp nhóm

- Tệp hợp đồng này được lưu trữ thống nhất trên nhánh **`main`** tại đường dẫn `docs/api_contract_v2.md`.
- Mọi đề xuất thay đổi tên trường JSON, bổ sung mã lỗi hoặc thêm hành động mới đều phải được trao đổi trước qua nhóm **Messenger** và được cả hai phụ trách (**Agent** và **Tray UI**) thống nhất trước khi cập nhật lên nhánh `main`.