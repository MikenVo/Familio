# Chính Sách Quyền Riêng Tư & Bảo Vệ Dữ Liệu — Familio (OpenGuard Kids)

Tài liệu này mô tả phạm vi thu thập, mục đích xử lý, thời hạn lưu trữ, cơ chế kiểm soát truy cập và các quyền bảo vệ dữ liệu cá nhân trong hệ thống **Familio (OpenGuard Kids)** (nhóm thực hiện: **Đ**, **V**, **N**). Nội dung được đối chiếu trực tiếp với lược đồ cơ sở dữ liệu thực tế tại `server/database.py`, `agent/storage/db.py` và hợp đồng giao tiếp `docs/api_contract_v1.md`.

---

## 1. Nguyên tắc thiết kế bảo vệ quyền riêng tư

1. **Tối thiểu hóa dữ liệu (Data Minimization):**
   - Mọi sự kiện hoạt động của thiết bị tuân thủ nghiêm ngặt lược đồ **7 trường cố định** theo yêu cầu F3 (`ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id`).
   - Hệ thống **tuyệt đối không** ghi lại URL đầy đủ (đường dẫn chi tiết, tham số truy vấn), **không** ghi nhận thao tác bàn phím (keylogger), **không** chụp ảnh màn hình, **không** ghi âm hay thu thập nội dung tin nhắn/tệp cá nhân của trẻ.
   - Với hoạt động truy cập web, trường `subject` chỉ lưu **tên miền cấp hai (SLD)** đã chuẩn hóa (ví dụ `khanacademy.org`, `hcmus.edu.vn`), không lưu đường dẫn con hay trang cụ thể.
2. **Minh bạch hai chiều & chống chạy ẩn:**
   - Biểu tượng Familio luôn hiển thị trên khay hệ thống Windows khi có người dùng đăng nhập; nếu biểu tượng bị tắt kéo dài (mặc định quá `90` giây ở phiên mở khóa), dịch vụ Agent tự dừng sạch (cơ chế chống chạy ẩn F5).
   - Trẻ có quyền xem trực tiếp trên **Child Tray UI** toàn bộ chính sách đang áp dụng, dữ liệu *"Hôm nay em đã dùng gì"* và *"Nhật ký thay đổi"* (`audit_logs`) ghi rõ phụ huynh đã thay đổi quy tắc gì và vào lúc nào.
3. **Cơ sở pháp lý & sự đồng ý của phụ huynh (Nghị định 13/2023/NĐ-CP):**
   - Theo Nghị định số 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân (đặc biệt Điều 20 về xử lý dữ liệu cá nhân của trẻ em), việc kích hoạt giám sát thiết bị chỉ diễn ra sau khi phụ huynh (người đại diện hợp pháp) chủ động đăng nhập tài khoản quản trị, tạo hồ sơ trẻ, sinh **mã ghép đôi một lần (`XXXX-XXXX`, hiệu lực 10 phút)** và nhập mã trực tiếp để ghép đôi thiết bị.
   - Mọi hành động tạo hồ sơ, cấp mã ghép đôi, thay đổi chính sách, gửi lệnh điều khiển, xác thực gỡ cài đặt hay thu hồi thiết bị đều được ghi dấu vết vào `audit_logs` kèm thời điểm và địa chỉ IP.

---

## 2. Danh mục dữ liệu thu thập & thời hạn lưu trữ

### 2.1. Bảng lược đồ 7 trường sự kiện hoạt động (F3)

| Trường dữ liệu | Mục đích sử dụng | Thời hạn lưu trữ | Ai có quyền xem |
| :--- | :--- | :--- | :--- |
| `ts` | Ghi nhận mốc thời gian phát sinh sự kiện (Unix timestamp UTC) để thống kê theo ngày/tuần và sắp xếp nhật ký. | Tối đa **90 ngày** trên Server (tự động xóa); xóa trên Agent sau khi đồng bộ thành công hoặc khi phụ huynh yêu cầu xóa. | Phụ huynh chủ sở hữu (`parent`), quản trị hệ thống (`admin`), trẻ xem tổng hợp của chính mình (`child-view` / Child Tray UI). |
| `device_id` | Định danh thiết bị phát sinh sự kiện trong mô hình `1 parent : n children : m devices`. | Tối đa **90 ngày** trong bảng `events`; thông tin thiết bị tồn tại tới khi thu hồi/xóa. | `parent` (sở hữu trẻ), `admin`, `child-view` (chính hồ sơ của mình). |
| `child_id` | Liên kết sự kiện với đúng hồ sơ trẻ để áp dụng chính sách và chống truy cập chéo (IDOR). | Tối đa **90 ngày** trong bảng `events`. | `parent` (chủ sở hữu), `admin`, `child-view` (đúng `linked_child_id`). |
| `type` | Phân loại sự kiện theo đúng 9 giá trị chuẩn (`app_start`, `app_stop`, `domain_query`, `blocked_domain`, `blocked_app`, `quota_warning`, `locked`, `unlock_request`, `override_granted`). | Tối đa **90 ngày** trên Server. | `parent` (chủ sở hữu), `admin`, `child-view` (chính hồ sơ của mình). |
| `subject` | Lưu tên tệp thực thi ứng dụng (ví dụ `mspaint.exe`), tên miền cấp hai SLD (ví dụ `hcmus.edu.vn`), hoặc nội dung tóm tắt yêu cầu thêm giờ (không lưu URL đầy đủ). | Tối đa **90 ngày** trên Server. | `parent` (chủ sở hữu), `admin`, `child-view` (chính hồ sơ của mình). |
| `duration_sec` | Ghi nhận thời lượng sử dụng ứng dụng/phiên (giây) để tổng hợp biểu đồ ngày/tuần và Top 10 ứng dụng. | Tối đa **90 ngày** trên Server. | `parent` (chủ sở hữu), `admin`, `child-view` (chính hồ sơ của mình). |
| `policy_id` | Lưu phiên bản chính sách có hiệu lực tại thời điểm phát sinh sự kiện để đối chiếu minh bạch. | Tối đa **90 ngày** trên Server. | `parent` (chủ sở hữu), `admin`, `child-view` (chính hồ sơ của mình). |

### 2.2. Dữ liệu tài khoản, định danh thiết bị, chính sách và kiểm toán

| Trường dữ liệu | Mục đích sử dụng | Thời hạn lưu trữ | Ai có quyền xem |
| :--- | :--- | :--- | :--- |
| **Tài khoản phụ huynh** (`parents`: `email`, `full_name`, `password_hash` băm `scrypt`, `role`, `linked_child_id`) | Xác thực đăng nhập Web/Parentio, phân quyền 3 vai trò (`parent`, `child-view`, `admin`) và xác thực phụ huynh từ máy trẻ. Không bao giờ lưu mật khẩu dạng rõ. | Trong suốt thời gian tài khoản còn sử dụng. | Chính chủ tài khoản xem thông tin cơ bản qua `/api/v1/web/auth/me`; `password_hash` không bao giờ trả ra API. |
| **Hồ sơ trẻ** (`children`: `child_id`, `parent_id`, `display_name`, `age_group`) | Phân tách chính sách và báo cáo theo từng trẻ trong gia đình. | Trong suốt thời gian hồ sơ còn hoạt động. | `parent` chủ sở hữu, `admin`, `child-view` (chính mình). |
| **Thông tin thiết bị & chứng thực** (`devices`, `refresh_tokens`, DPAPI cục bộ: `device_id`, `device_name`, `os_version`, `fingerprint` = `SHA-256(MachineGuid)`, mã băm `refresh_token`, `policy_secret`) | Định danh thiết bị (không dùng địa chỉ MAC), duy trì phiên HTTPS/WSS, ký/xác thực HMAC-SHA256 chính sách và phát hiện thu hồi thiết bị. | `refresh_token` có hạn **7 ngày** (hủy ngay khi thu hồi); `access_token` chỉ giữ trên RAM (**15 phút**); bản ghi thiết bị giữ trạng thái `ACTIVE`/`REVOKED`. | Phụ huynh chỉ xem thông tin quản lý (`device_name`, `os_version`, trạng thái, `last_heartbeat_at`); không API nào trả token hay `policy_secret`. |
| **Chính sách gia đình** (`policies`: `policy_version`, `daily_quota_min`, `weekly_schedule` `7×48`, `app_control`, `dns_control`, `offline_fail_open_days`) | Cưỡng chế hạn mức thời gian, lịch sử dụng, lọc ứng dụng và lọc DNS theo độ tuổi. | Lưu phiên bản hiện hành trong suốt thời gian áp dụng; bản cache cục bộ được xác thực HMAC-SHA256. | `parent` chủ sở hữu, `admin`, thiết bị của trẻ (đọc qua Agent), trẻ (chỉ xem trên Child Tray UI). |
| **Nhật ký kiểm toán** (`audit_logs`: `actor_type`, `actor_id`, `action`, `old_value_json`, `new_value_json`, `ip_address`, `created_at`) | Đảm bảo minh bạch mọi thay đổi chính sách, lệnh điều khiển từ xa, cảnh báo lệch đồng hồ và yêu cầu xác thực/gỡ cài đặt. | Lưu phục vụ đối chiếu minh bạch (không chứa mật khẩu hay token; lọc bí mật trước khi hiển thị). | `parent` chủ sở hữu, `admin`, trẻ (xem chỉ đọc trên Child Tray UI mục *Nhật ký thay đổi*). |
| **Phiên đăng nhập & bảo vệ chống dò mật khẩu** (`web_sessions`, `login_attempts`) | Quản lý cookie phiên `ogk_session` (12 giờ), mã chống CSRF và khóa tạm 15 phút sau 5 lần sai mật khẩu. | Phiên Web hết hạn sau **12 giờ** (hoặc hủy ngay khi đăng xuất/đổi mật khẩu); khóa sai mật khẩu tự hết sau **15 phút**. | Chỉ nội bộ Server xử lý; không cung cấp API liệt kê toàn bộ phiên của người khác. |

---

## 3. Cơ chế tự động xóa sau 90 ngày & quyền xóa toàn bộ dữ liệu

1. **Tự động xóa dữ liệu quá 90 ngày:**
   - Trên `OGK-Server`, hàm `cleanup_old_events_90d()` chạy tự động **ngay khi máy chủ khởi động** (`lifespan`) và **định kỳ nền mỗi 6 giờ** (`OGK_CLEANUP_INTERVAL_SEC`), tự động xóa toàn bộ bản ghi trong `events`, `event_batches` và `unlock_request_decisions` cũ hơn `90 ngày` (`7.776.000` giây).
   - Trên `OGK-Agent`, hàm `LocalStorage.purge_old_events()` hỗ trợ dọn các sự kiện cũ quá 90 ngày trong bộ đệm cục bộ SQLite.
2. **Quyền *"Xóa toàn bộ dữ liệu của con tôi"* (F3):**
   - Phụ huynh kích hoạt trực tiếp từ màn hình **Báo cáo** trên Parentio (gọi `DELETE /api/v1/web/children/{child_id}/data` kèm xác thực phiên và `X-CSRF-Token`).
   - Máy chủ xóa ngay toàn bộ sự kiện (`events`, `event_batches`, `unlock_request_decisions`) của hồ sơ trẻ trên Server, ghi nhận hành động vào `audit_logs`, đồng thời phát lệnh `WIPE_LOCAL_DATA` xuống tất cả thiết bị `ACTIVE` của trẻ qua Dual Delivery (WebSocket + Heartbeat).
   - Khi nhận `WIPE_LOCAL_DATA`, Agent xóa sạch hàng đợi sự kiện cục bộ (`event_queue`) và bộ đếm hoạt động tạm thời, nhưng **giữ nguyên chứng thực ghép đôi DPAPI (`auth_credentials.dpapi`) và `device_config`** để thiết bị gửi xác nhận `ACK` thành công và không bị mất kết nối đột ngột.

---

## 4. Phiên bản rút gọn, dễ hiểu dành cho người dùng nhỏ tuổi

Mục này giải thích rõ ràng những gì Familio làm trên máy tính của bạn để bạn luôn nắm được quyền của mình:

- **Familio giúp gì?** Familio hoạt động cùng phụ huynh để sắp xếp thời gian dùng máy tính hợp lý (giờ học, giờ chơi, giờ nghỉ) và chặn các trang web hoặc ứng dụng chưa phù hợp lứa tuổi.
- **Familio ghi nhận những gì?**
  - Tổng thời gian dùng máy trong ngày và thời gian mở từng nhóm ứng dụng (như Học tập, Sáng tạo, Trò chơi).
  - Tên ứng dụng bạn mở và **tên trang web chính** (ví dụ `wikipedia.org`, `khanacademy.org`), cũng như các lần bị chặn hoặc khi bạn gửi yêu cầu xin thêm thời gian.
- **Familio KHÔNG làm gì?**
  - **Không** chạy ẩn: biểu tượng Familio luôn nằm ở góc thanh tác vụ để bạn thấy rõ.
  - **Không** đọc nội dung tin nhắn, **không** lưu địa chỉ từng bài viết cụ thể, **không** ghi lại phím bạn gõ, **không** chụp màn hình hay ghi âm.
- **Quyền của bạn trên máy tính:**
  - Bạn có thể mở Familio bất cứ lúc nào để xem thời gian còn lại, lịch sử dụng trong tuần, mục **Hôm nay em đã dùng gì** và **Nhật ký thay đổi** (xem phụ huynh đã đổi quy tắc nào và vào lúc nào).
  - Trước khi hết giờ, Familio luôn nhắc ở các mốc **10 phút, 5 phút, 1 phút** và cho thêm **60 giây** để bạn lưu bài. Nếu cần thêm thời gian để hoàn thành bài học, bạn có thể bấm **Xin thêm giờ** và viết rõ lý do gửi phụ huynh.
  - Mọi dữ liệu hoạt động chỉ lưu tối đa **90 ngày** rồi tự động xóa, và phụ huynh cũng có thể xóa toàn bộ dữ liệu hoạt động của bạn bất cứ lúc nào.
