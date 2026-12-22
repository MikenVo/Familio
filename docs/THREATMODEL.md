# Mô Hình Mối Đe Dọa & Đánh Giá Bảo Mật — Familio (OpenGuard Kids)

Tài liệu này trình bày phân tích mối đe dọa theo phương pháp **STRIDE**, bảng đối chiếu kiểm soát bảo mật theo **OWASP ASVS**, phạm vi sử dụng hợp pháp và lập luận kỹ thuật cho chính sách hết hạn ngoại tuyến (`fail-open`) của hệ thống **Familio (OpenGuard Kids)** (nhóm thực hiện: **Đ**, **V**, **N**).

---

## 1. Kiến trúc bề mặt tấn công (Attack Surface)

Hệ thống gồm 4 thành phần chính và 3 ranh giới tin cậy (Trust Boundaries):
1. **Ranh giới 1 — Kênh mạng WAN/LAN (`OGK-Agent` ↔ `OGK-Server`):** HTTPS/WSS cổng `8443`, TLS 1.2+, Certificate Pinning theo DER SHA-256 của Root CA.
2. **Ranh giới 2 — Giao diện quản trị phụ huynh (`Parentio` ↔ `OGK-Server`):** HTTPS/WSS `/api/v1/web/*` & `/api/v1/ws/parent`, xác thực cookie `ogk_session`, chống CSRF và phân quyền 3 vai trò.
3. **Ranh giới 3 — Nội bộ máy Windows của trẻ (`Session 0 LocalSystem Agent` ↔ `Session 1 User Child Tray UI`):** Windows Named Pipe `\\.\pipe\FamilioAgent` (hoặc TCP loopback khi chạy `-SafeMode`), kho dữ liệu `C:\ProgramData\Familio` và bộ lọc DNS `127.0.0.1:53`.

---

## 2. Phân tích mối đe dọa STRIDE (10 mối đe dọa trọng tâm)

| ID | Nhóm STRIDE | Mối đe dọa & Kịch bản tấn công | Mức độ | Biện pháp giảm thiểu đã cài đặt trong mã nguồn |
| :-: | :--- | :--- | :---: | :--- |
| **T1** | **S** — Spoofing | **Tấn công MITM / giả mạo máy chủ `OGK-Server`** để phát chính sách giả hoặc đánh cắp token khi trẻ dùng Wi-Fi công cộng. | Cao | `agent/network/tls_client.py` khóa cứng TLS 1.2+, **không** nạp Windows Certificate Store mặc định, xác minh DER SHA-256 của `root_ca.crt` bằng `hmac.compare_digest()` trước khi kết nối; `server/gen_certs.py` gắn đầy đủ X.509v3 RFC 5280 (`SKI`, `AKI`, `KeyUsage`, `EKU`). |
| **T2** | **S** — Spoofing | **Giả mạo tiến trình Agent qua Named Pipe** hoặc kết nối Pipe từ máy khác trong mạng LAN. | Cao | `agent/ipc/pipe_server.py` bật cứng `PIPE_REJECT_REMOTE_CLIENTS` và DACL chỉ cấp `GENERIC_READ\|GENERIC_WRITE` cho `Authenticated Users`, `GENERIC_ALL` cho `SYSTEM`/`Administrators`; phía `agent/tray_ui/ipc/pipe_client.py` kiểm tra SID chủ sở hữu Pipe (`S-1-5-18` hoặc `S-1-5-32-544`), từ chối bằng `PermissionError` nếu không khớp. |
| **T3** | **T** — Tampering | **Chính trẻ là người tấn công — Lách hạn mức & lịch bằng chỉnh đồng hồ Windows / Reboot khi đang khóa.** | Cao | `agent/enforcer/screentime.py` đo thời lượng & ân hạn bằng `time.monotonic()` (độc lập đồng hồ tường), chặn bước nhảy Sleep `> 15s`, chỉ reset ngày mới khi `today_str > quota_date`; lưu `lock_active`/`lock_remaining_sec` mỗi `5s` xuống SQLite để Re-lock ngay sau Reboot; `SyncClient` phát hiện lệch `> 120s` và ghi `CLOCK_SKEW_DETECTED` vào `audit_logs`. |
| **T4** | **T** — Tampering | **Chính trẻ là người tấn công — Đổi tên file `.exe`, đổi DNS thủ công hoặc dùng DNS-over-HTTPS (DoH) để vượt lọc F2.** | Cao | `agent/enforcer/app_controller.py` đối chiếu mã băm **SHA-256** (`ExeHashCache`) trước khi dự phòng theo tên `.exe` (đổi `notepad.exe` → `game.exe` vẫn bị chặn); `agent/enforcer/dns_proxy.py` chặn 15 DoH endpoints + 4 DoH canary (`use-application-dns.net` trả `NXDOMAIN`), cưỡng chế SafeSearch và chạy Watchdog 5s ép DNS về `127.0.0.1` nếu bị đổi tay. |
| **T5** | **T** — Tampering | **Chính trẻ là người tấn công — Sửa trực tiếp SQLite `policy_cache` hoặc đánh tráo JSON chính sách.** | Cao | Mọi chính sách từ Server đều kèm chữ ký **HMAC-SHA256** trên Canonical JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`) bằng `policy_secret` lưu trong DPAPI; Agent xác minh trước khi nạp (`verify_policy_hmac`) và từ chối nạp nếu sai; thư mục `C:\ProgramData\Familio` khóa Protected NTFS ACL (`agent/security/fs_acl.py`) chặn hoàn toàn nhóm `Users`. |
| **T6** | **R** — Repudiation | **Phụ huynh hoặc thiết bị phủ nhận thao tác** (thay đổi chính sách, cấp thêm giờ, khóa máy, gỡ cài đặt, lệch đồng hồ). | Trung bình | `server/main.py` ghi đầy đủ `audit_logs` (ai thực hiện, hành động, thời gian, IP, `old_value_json`, `new_value_json`) cho mọi thao tác quản trị & `verify-parent`; trẻ xem lại minh bạch ở trang *Nhật ký thay đổi* (chỉ đọc). |
| **T7** | **I** — Information Disclosure | **Lộ bí mật xác thực (`access_token`, `refresh_token`, `policy_secret`) qua đĩa, log, hoặc kênh IPC sang tiến trình User.** | Cao | `access_token` chỉ tồn tại trên RAM (`auth_manager.py`); `refresh_token` và `policy_secret` mã hóa bằng Windows DPAPI kèm entropy từ `MachineGuid`; `SecretRedactingFilter` che `[REDACTED]` trên log dịch vụ; `IpcPipeServer` lọc tuyệt đối mọi trường token/secret trước khi trả phản hồi cho Tray UI. |
| **T8** | **D** — Denial of Service | **Tấn công dò mật khẩu (brute-force), bão kết nối WebSocket (Thundering Herd) hoặc gửi tràn sự kiện/IPC.** | Trung bình | Server áp dụng `RateLimitMiddleware` (`120 req/phút/IP`, trả `429 Retry-After`) và khóa tài khoản 15 phút sau 5 lần sai (`login_attempts`, `429 ACCOUNT_LOCKED`); `WsClient` dùng Exponential Backoff (`1s..30s`) kèm Random Jitter `±20%`; `IpcPipeServer` giới hạn kích thước khung `64 KiB` và rate-limit `request_extra_time` (60s), `force_sync` (10s), `enroll` (3s). |
| **T9** | **E** — Elevation of Privilege | **IDOR & leo thang vai trò** (phụ huynh nhà A xem/điều khiển trẻ nhà B; tài khoản `child-view` gọi API ghi/xóa; thiết bị gửi sự kiện giả mạo `device_id`/`child_id`). | Cao | `server/auth_web.py` kiểm tra `require_parent_or_admin()` và `verify_child_ownership()` ở tầng truy vấn SQL cho cả 3 vai trò (`parent`, `child-view`, `admin`); `server/auth.py` và `/events/batch` đối chiếu chặt claim JWT với `device_id` (`403 DEVICE_ID_MISMATCH`) và `child_id` (`403 CHILD_ID_MISMATCH`); mọi API ghi Web bắt buộc khớp `X-CSRF-Token`. |
| **T10** | **I / Abuse** — Privacy Abuse | **Sản phẩm bị lạm dụng để theo dõi người lớn / biến thành stalkerware (chạy ngầm lén lút).** | Cao | Tích hợp cơ chế **Chống chạy ẩn F5 (`Tray Watchdog`)** trong `agent/main.py` & `agent/service/win_service.py`: khi phiên người dùng đang mở khóa mà thiếu biểu tượng Child Tray UI quá `90` giây, Agent tự khôi phục DNS và dừng sạch với `exit code 0` (không kích hoạt SCM Recovery hồi sinh); không có tính năng keylogger, chụp màn hình hay lưu URL đầy đủ; mọi quy tắc và nhật ký thay đổi đều hiển thị công khai trên máy trẻ. |

---

## 3. Checklist bảo mật đối chiếu OWASP ASVS

| Nhóm ASVS | Yêu cầu kiểm soát | Trạng thái | Ánh xạ trực tiếp tới mã nguồn |
| :--- | :--- | :---: | :--- |
| **V2 — Authentication** | Băm mật khẩu bằng KDF chống brute-force + salt ngẫu nhiên, độ dài tối thiểu ≥ 10 ký tự. | Đạt | `server/seed.py` & `server/auth_web.py`: `hashlib.scrypt(n=16384, r=8, p=1, dklen=32)` với salt 16 byte ngẫu nhiên; kiểm tra độ dài `>= 10` ở `change-password` và tài khoản mẫu. |
| **V2 — Authentication** | Chống dò mật khẩu bằng khóa tạm thời & giới hạn tần suất có `Retry-After`. | Đạt | `server/auth_web.py` (`MAX_FAILED_ATTEMPTS = 5`, `LOCKOUT_SEC = 900`, HTTP `429 ACCOUNT_LOCKED` + `Retry-After`); áp dụng cho cả đăng nhập Web lẫn `POST /api/v1/device/verify-parent`. |
| **V3 — Session Management** | Cookie phiên bảo vệ đầy đủ cờ an toàn, có hạn sử dụng và hủy phía máy chủ khi đăng xuất/đổi mật khẩu. | Đạt | `server/main.py` & `server/auth_web.py`: cookie `ogk_session` với `httponly=True`, `secure=True` (mặc định), `samesite="lax"`, TTL `12 giờ` (`SESSION_TTL_SEC = 43200`), `revoke_web_session()` khi logout và hủy các phiên khác khi đổi mật khẩu. |
| **V3 / V4 — CSRF & Access Control** | Chống CSRF cho toàn bộ thao tác ghi; kiểm tra vai trò & quyền sở hữu ở tầng dữ liệu (chống IDOR). | Đạt | `get_current_parent()` đối chiếu `X-CSRF-Token` bằng `hmac.compare_digest()` cho `POST`/`PUT`/`PATCH`/`DELETE`; `require_parent_or_admin()` chặn `child-view`; `verify_child_ownership()` truy vấn `children(child_id, parent_id)`. |
| **V3 — Token Lifecycle** | Token thiết bị ngắn hạn, xoay vòng refresh token, lưu dạng băm và thu hồi tức thời. | Đạt | `server/auth.py` & `agent/network/auth_manager.py`: JWT `access_token` `15 phút` (RAM-only); `refresh_token` `7 ngày` lưu `SHA-256` trong DB và xoay vòng khi refresh; thu hồi thiết bị ngắt WS ngay bằng mã `4003`, trả `403 DEVICE_REVOKED`, Agent xóa DPAPI. |
| **V5 — Validation** | Kiểm tra lược đồ đầu vào nghiêm ngặt, chống chèn trường thừa và giá trị ngoài miền. | Đạt | Pydantic `extra="forbid"` cho sự kiện 7 trường F3 (`EventItem`), kiểm tra `weekly_schedule` `7×48` (`422`), `daily_quota_min` `0..1440` (`422`), `app_control.mode` `BLOCKLIST`/`ALLOWLIST` (`422`), `expected_version` chống ghi đè (`409`). |
| **V6 — Cryptography & Secrets** | Không hardcode khóa cố định trong bản triển khai; bảo vệ bí mật tại chỗ bằng cơ chế OS. | Đạt | `OGK_JWT_SECRET` đọc từ biến môi trường (`.env.example`); Agent lưu bí mật bằng Windows DPAPI (`agent/network/auth_manager.py`) kết hợp Protected NTFS ACL (`agent/security/fs_acl.py`); HMAC-SHA256 Canonical JSON xác thực toàn vẹn Policy. |
| **V7 — Logging & Privacy** | Ghi nhật ký kiểm toán đầy đủ, không ghi lộ mật khẩu/token ra log. | Đạt | `audit_logs` trên Server; `SecretRedactingFilter` trong `agent/service/logging_setup.py`; xóa nội dung và lịch sử undo ô mật khẩu trong `agent/tray_ui/dialogs/parent_access.py`. |
| **V9 — Communications** | Mã hóa đường truyền TLS 1.2+ và xác thực chặt chứng chỉ máy chủ. | Đạt | `agent/network/tls_client.py` (`TLSv1_2` minimum, `CERT_REQUIRED`, `check_hostname=True`, Root CA DER SHA-256 pinning); `parent_ui/api/http_client.py` xác thực Root CA qua `FAMILIO_CA_CERT`. |

---

## 4. Phạm vi sử dụng hợp pháp (Legitimate Use Scope)

Familio được thiết kế **chỉ phục vụ mục đích đồng hành và bảo vệ trẻ em (6–15 tuổi) trên máy tính gia đình thuộc quyền quản lý hợp pháp của phụ huynh/người giám hộ**, tuân thủ các giới hạn kỹ thuật sau:
- **Không hỗ trợ cài đặt ẩn hoặc hoạt động không có biểu tượng nhận diện:** Cơ chế `Tray Watchdog` (F5) đảm bảo người sử dụng máy tính luôn nhận biết hệ thống đang bật và có thể xem toàn bộ chính sách, thống kê hoạt động cũng như nhật ký thay đổi.
- **Không tích hợp công cụ giám sát xâm phạm sâu quyền riêng tư:** Tuyệt đối không có tính năng ghi phím (keylogger), chụp ảnh màn hình, quay lén webcam, ghi âm môi trường, giải mã lưu lượng TLS (không cài Root CA lên trình duyệt để nghe lén HTTPS) hay đọc nội dung tệp cá nhân.
- **Quyền dừng và gỡ bỏ rõ ràng:** Phụ huynh có thể thu hồi thiết bị từ xa (`revoke`), xóa toàn bộ dữ liệu lịch sử của trẻ (`DELETE /data`), hoặc xác thực mật khẩu thật trên máy trẻ để gỡ cài đặt Agent kèm khôi phục nguyên trạng cấu hình DNS của Windows.

---

## 5. Lập luận lựa chọn chính sách hết hạn ngoại tuyến (`fail-open` sau `N` ngày)

### 5.1. Cấu hình thực tế trong mã nguồn và hợp đồng
- Trong `docs/api_contract_v1.md` (Mục 1.5 & 2.4), `agent/enforcer/screentime.py` (`FAIL_OPEN_THRESHOLD_SEC = 345600`), `agent/network/sync_client.py`, `server/database.py` và `server/main.py`, hệ thống áp dụng chính sách **`fail-open` với ngưỡng mặc định `N = 4` ngày (`345.600` giây)** mất kết nối liên tục tới `OGK-Server`.
- Ngưỡng này **có thể điều chỉnh động theo chính sách** thông qua trường `policy.offline_fail_open_days` (ví dụ cấu hình từ `4` đến `7` ngày tùy gia đình); giá trị mặc định `4` ngày được chọn nằm gọn bên trong thời hạn `7` ngày (`604.800` giây) của `refresh_token` để thiết bị kích hoạt trạng thái nới lỏng an toàn trước khi phiên chứng thực dài hạn hết hiệu lực.

### 5.2. So sánh đánh đổi giữa `fail-open` và `fail-closed`

| Tiêu chí đánh giá | `fail-open` sau `N` ngày (Lựa chọn của Familio) | `fail-closed` (Khóa cứng khi mất kết nối) |
| :--- | :--- | :--- |
| **Tính khả dụng (Availability)** | **Cao:** Nếu Server gia đình hỏng, mất mạng nhiều ngày hoặc phụ huynh quên gia hạn/đổi mạng khi trẻ đi học xa, máy tính không bị khóa cứng vĩnh viễn; trẻ vẫn dùng được máy để học tập. | **Thấp (Rủi ro cao):** Chỉ cần Server ngừng hoạt động quá `N` ngày, trẻ bị khóa hoàn toàn khỏi máy tính kể cả khi đang làm bài tập, gây gián đoạn học tập nghiêm trọng. |
| **Bảo mật chống lách ngắn hạn** | **Đảm bảo trong cửa sổ `N` ngày:** Trẻ rút dây mạng 1–3 ngày vẫn bị cưỡng chế 100% hạn mức, lịch tuần, chặn app và lọc DNS từ `policy_cache` cục bộ (đã ký HMAC). | Đảm bảo cả dài hạn nhưng đánh đổi trải nghiệm và tạo áp lực phải cài lại máy/phá hệ điều hành khi Server gặp sự cố thật. |
| **Khả năng phát hiện lạm dụng** | Ngay cả khi `fail_open_active = True`, Agent **vẫn tiếp tục ghi nhận đầy đủ sự kiện F3 cục bộ** và gửi cờ `fail_open_active: true` kèm cảnh báo về Server ngay khi có mạng trở lại, nên phụ huynh phát hiện ngay nếu trẻ cố tình ngắt mạng dài ngày. | Không phân biệt được giữa sự cố hạ tầng thật và hành vi cố tình ngắt mạng. |
| **An toàn khi phục hồi** | Khi kết nối Server phục hồi (`fail_open_active` về `False`), nếu quota đã vượt hạn mức, Agent vẫn cấp lại đủ **60 giây ân hạn** để trẻ kịp lưu bài trước khi khóa (không khóa đột ngột). | Không áp dụng. |

**Kết luận bảo vệ trước hội đồng:** Đối với hệ thống bảo vệ trẻ em tại gia đình (không phải hạ tầng mật doanh nghiệp), rủi ro *"khóa nhầm khiến trẻ mất khả năng học tập khi Server sự cố"* nghiêm trọng hơn rủi ro *"ngắt mạng liên tục quá `N` ngày nhưng vẫn bị ghi nhật ký đầy đủ"*. Do đó, chọn **`fail-open` kết hợp cưỡng chế ngoại tuyến chặt trong `N` ngày đầu + tiếp tục ghi log minh bạch + báo cờ `fail_open_active` khi trực tuyến lại** là phương án cân bằng tối ưu giữa **An toàn (Security)**, **Khả dụng (Availability)** và **Minh bạch (Transparency)**.
