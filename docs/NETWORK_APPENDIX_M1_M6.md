# Phụ Lục Kỹ Thuật Mạng & Kết Quả Thực Nghiệm (M1–M6) — Familio (OpenGuard Kids)

Tài liệu này trình bày chi tiết phân tích luồng gói tin (M1), so sánh phương án chặn nội dung (M2), đánh giá các kỹ thuật vượt rào (M3), số liệu thực nghiệm hiệu năng (M4), khả năng chịu lỗi (M5), đồng bộ thời gian (M6), cùng phần giải trình khác biệt kiến trúc và giới hạn hệ thống tại mốc mã nguồn `main` (`tests/benchmark_m4_m6.py`, `docs/benchmark_results.csv`).

---

## M1. Luồng gói tin hệ thống (DNS, TLS 1.2+, HTTPS, WSS)

### 1.1. Luồng phân giải & chặn tên miền (F2 — Local DNS Proxy)
```text
[Trình duyệt / Ứng dụng]
        |  (1) Yêu cầu phân giải tên miền (gọi Windows DNS Client / getaddrinfo)
        v
[Windows Stub Resolver (dnscache)]
        |  (2) Gửi gói UDP/53 (A / AAAA / HTTPS) tới DNS máy chủ đã gán: 127.0.0.1:53
        v
[OGK-Agent :: LocalDnsProxy (127.0.0.1:53, thread pool 32 luồng)]
        |  (3) Trích QNAME chuẩn hóa (lowercase, bỏ dấu chấm cuối)
        |  (4) Kiểm tra thứ tự ưu tiên:
        |      a. fail_open hoặc pause_active -> chuyển tiếp Upstream
        |      b. Danh sách DoH Canary / DoH Endpoint -> tạo gói trả lời RCODE=NXDOMAIN
        |      c. SafeSearch (14 tên miền Google/YouTube/Bing/DuckDuckGo) -> trả CNAME + A/AAAA ép SafeSearch
        |      d. Miền cho phép (allowed_domains) -> bỏ qua chặn danh mục
        |      e. Danh mục chặn + miền chặn thủ công (khớp hậu tố ranh giới dấu chấm) -> RCODE=NXDOMAIN
        |         + Ghi sự kiện blocked_domain (SLD) vào SQLite event_queue
        |         + Đẩy thông báo blocked_domain qua IPC lên Child Tray UI (dedup 5s)
        |      f. Tra cứu DNSCache (RAM LRU, TTL 30s..600s) -> Hit trả ngay; Miss gọi Upstream UDP (8.8.8.8 / 1.1.1.1)
        v
[Windows Stub Resolver] ---> [Trình duyệt nhận NXDOMAIN (không tạo kết nối TCP/TLS tới máy chủ đích)]
```

### 1.2. Luồng giao tiếp điều khiển & đồng bộ mạng (TLS 1.2+ / HTTPS / WSS)
```text
[OGK-Agent (máy trẻ)]                              [OGK-Server (HTTPS/WSS :8443)]
   |-- TLS 1.2+ Handshake (Certificate Pinning DER SHA-256 của root_ca.crt) -->|
   |-- POST /api/v1/enroll (mã 8 ký tự, SHA-256 MachineGuid) ----------------->|
   |<-- access_token (15p RAM), refresh_token (7d DPAPI), policy_secret -------|
   |-- WSS /api/v1/ws/agent (Bearer JWT, Ping 30s / Pong 10s) <===============>|
   |<== Push lệnh khẩn (LOCK/UNLOCK/ADD_TIME/SYNC_POLICY/PAUSE/WIPE) ==========|
   |=== ACK thực thi (command_id, EXECUTED/FAILED) ===========================>|
   |-- POST /api/v1/heartbeat (mỗi 60s mặc định; 15s qua run_familio.ps1) ---->|
   |<-- server_time, latest_policy_version, pause_until, pending_commands -----|
   |-- GET /api/v1/policy -> Xác minh HMAC-SHA256 Canonical JSON ------------->|
   |-- POST /api/v1/events/batch (idempotency_key cố định, 7 trường F3) ------>|

[Web /dashboard & Parentio]                        [OGK-Server (HTTPS/WSS :8443)]
   |-- HTTPS REST /api/v1/web/* (Cookie ogk_session + X-CSRF-Token) ---------->|
   |-- WSS /api/v1/ws/parent (Cookie + kiểm tra Origin, đẩy thông báo 2 chiều)>|
```

### 1.3. Minh chứng bắt gói hiện có trong repo
- Tệp bắt gói DNS: [`docs/Technical-report/dns_proxy.pcapng`](Technical-report/dns_proxy.pcapng) — kích thước `4,200` bytes, gồm `30` khung Enhanced Packet Block (`30/30` gói IPv4 UDP cổng `53`, thời lượng ghi nhận `1,648.106` giây).
- Ảnh minh chứng đi kèm: [`docs/Technical-report/wireshark.jpg`](Technical-report/wireshark.jpg), [`docs/Technical-report/nslookup.png`](Technical-report/nslookup.png), [`docs/Technical-report/YouTube-restriction.png`](Technical-report/YouTube-restriction.png), [`docs/Technical-report/Screenshot 2026-11-28 111007.png`](Technical-report/Screenshot%202026-11-28%20111007.png).
- *(Hạng mục thủ công còn lại: xem Mục 8.)*

---

## M2. So sánh các phương án chặn tên miền / nội dung

| Tiêu chí | Tệp `hosts` (`System32\drivers\etc\hosts`) | **DNS Proxy cục bộ (`127.0.0.1:53` — Lựa chọn của Familio)** | Proxy HTTP(S) cục bộ (MITM TLS) | Bộ lọc tầng kernel WFP (Windows Filtering Platform) |
| :--- | :--- | :--- | :--- | :--- |
| **Độ chính xác** | Thấp: không hỗ trợ wildcard/miền con động, phải liệt kê từng hostname; dễ bỏ sót `m.*`, `api.*`. | **Cao:** khớp hậu tố theo ranh giới dấu chấm cho toàn bộ miền con, đạt `100%` (30/30) chặn miền cấm và `0%` (0/20) dương tính giả giáo dục trên bộ 60 miền; hỗ trợ SafeSearch qua CNAME. | Rất cao: đọc được cả đường dẫn URL và nội dung trang sau khi giải mã TLS. | Cao ở tầng IP/cổng/ứng dụng; đọc SNI/HTTP ở tầng sâu cần callout driver. |
| **Khả năng chặn HTTPS** | Có ở mức tên miền đơn lẻ trước bắt tay TLS (không chặn được miền con chưa khai báo). | **Có ở mức tên miền** trước khi tạo kết nối TCP/TLS (`NXDOMAIN`); không giải mã nội dung HTTPS, bảo toàn quyền riêng tư F3. | Có ở mức toàn bộ URL/nội dung, nhưng bắt buộc cài Root CA tin cậy toàn hệ thống để giải mã HTTPS (xâm phạm quyền riêng tư, vỡ HSTS/Certificate Pinning của ứng dụng). | Có ở mức IP/SNI/tiến trình (kể cả truy cập bằng IP trần), nhưng triển khai phân tích SNI/DNS ở kernel phức tạp. |
| **Chi phí hiện thực** | Rất thấp (ghi tệp văn bản), nhưng khó ghi nhật ký truy vấn và không đẩy được thông báo chặn tức thì. | **Thấp–Trung bình:** triển khai hoàn toàn bằng Python (`dnslib`) ở user-mode, không cần ký driver kernel, dễ kiểm thử, tự sao lưu/khôi phục DNS Windows. | Cao: quản lý chứng chỉ động theo từng miền, xử lý HTTP/2, QUIC/HTTP3, WebSocket và lỗi tương thích chứng chỉ. | Rất cao: yêu cầu lập trình C/C++ WFP callout driver, chứng chỉ ký mã EV/WHQL để nạp trên Windows 10/11 bật Secure Boot. |
| **Khả năng bị vượt** | Dễ bị vượt (trình duyệt dùng DoH, đổi hostname con, sửa tệp `hosts` khi có quyền cao). | **Trung bình–Khó với người dùng chuẩn:** chống đổi DNS tay bằng Watchdog, chặn 15 endpoint DoH + 4 canary `NXDOMAIN`; vẫn có thể bị vượt bởi VPN mã hóa, DoT hoặc IP trực tiếp. | Trung bình: ứng dụng dùng Certificate Pinning bị lỗi kết nối; VPN hoặc QUIC bỏ qua cấu hình proxy hệ thống. | Khó bị vượt nhất (chặn trực tiếp ở ngăn xếp TCP/IP kernel cho mọi tiến trình), ngoại trừ quyền quản trị/Safe Mode. |
| **Ảnh hưởng hiệu năng** | Không đáng kể, nhưng tệp `hosts` lớn làm chậm `dnscache`. | **Rất thấp:** Cache Hit RAM `p50 = 0.280 ms`, chặn `NXDOMAIN` `p50 = 0.252 ms`, Cache Miss chỉ cộng thêm vài ms; không đi qua đường dữ liệu tải trang (data plane). | Cao: toàn bộ lưu lượng tải trang/video đi qua proxy và phải giải mã/mã hóa lại TLS. | Rất thấp nếu tối ưu tốt bằng C/C++, nhưng lỗi trong driver có thể gây BSOD toàn hệ thống. |

**Lý do chọn Local DNS Proxy (`127.0.0.1:53`):** Đáp ứng cân bằng tối ưu giữa yêu cầu bảo vệ nội dung F2 (chặn miền + miền con, SafeSearch, chống DoH), nguyên tắc tối thiểu hóa quyền riêng tư F3 (tuyệt đối không giải mã HTTPS hay lưu URL đầy đủ), độ tin cậy (không rủi ro BSOD, không cần chứng chỉ ký driver WHQL) và chi phí triển khai gọn trong phạm vi đồ án trên Windows 10/11 sạch.

---

## M3. Phân tích & Kiểm chứng kỹ thuật vượt rào (9 đường vòng)

| STT | Kỹ thuật vượt rào | Mô tả cách thực hiện | Kết quả thử nghiệm | Biện pháp đối phó đã cài đặt / Lý do chấp nhận rủi ro |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Đổi DNS thủ công** | Mở Network Adapter / `netsh` đổi DNS từ `127.0.0.1` sang `8.8.8.8` hoặc `1.1.1.1`. | **Bị chặn (đã kiểm thử tự động mock + mã nguồn Watchdog).** | Tài khoản Windows chuẩn của trẻ không có quyền đổi DNS card mạng; nếu bị đổi qua quyền cao hơn, `WindowsDnsManager` Watchdog tự phát hiện và ép lại `127.0.0.1` kèm `ipconfig /flushdns`. |
| **2** | **DNS-over-HTTPS (DoH)** | Bật Secure DNS trên Chrome/Edge/Firefox gửi truy vấn DNS qua HTTPS cổng `443`. | **Bị chặn 100% (`5/5` endpoint + canary `NXDOMAIN` trong bộ test F2).** | `LocalDnsProxy` chặn 15 endpoint DoH phổ biến và trả `NXDOMAIN` cho 4 miền canary (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`, `_dns.resolver.arpa`) buộc trình duyệt hạ cấp về DNS hệ thống. |
| **3** | **DNS-over-TLS (DoT)** | Dùng ứng dụng/stub resolver cấu hình DoT trên cổng TCP `853`. | **Chấp nhận rủi ro ở tầng DNS; hạn chế ở tầng tài khoản.** | Local DNS Proxy hoạt động ở user-mode không lọc cổng TCP `853`; biện pháp giảm thiểu là trẻ sử dụng tài khoản Windows Standard User (không cài được dịch vụ DoT hệ thống) và kết hợp chặn ứng dụng theo SHA-256. *(Cần kiểm thử thủ công bổ sung.)* |
| **4** | **VPN / Proxy công cộng** | Cài ứng dụng VPN hoặc bật proxy bên thứ ba để chuyển toàn bộ lưu lượng qua đường hầm mã hóa. | **Chặn một phần (chặn cài đặt/chạy app VPN đã khai báo); chưa chặn mức kernel.** | Standard User không cài được driver TAP/TUN/Wintun; phụ huynh có thể chặn các tệp thực thi VPN qua danh sách chặn ứng dụng F2 (khớp SHA-256). Chặn VPN mức gói tin đòi hỏi WFP kernel driver ngoài phạm vi đồ án. *(Cần thử nghiệm thủ công.)* |
| **5** | **Truy cập trực tiếp bằng địa chỉ IP** | Gõ thẳng địa chỉ IPv4/IPv6 máy chủ đích lên thanh địa chỉ trình duyệt để bỏ qua bước tra DNS. | **Chấp nhận rủi ro có giải trình.** | DNS Proxy không can thiệp kết nối TCP trực tiếp tới IP; tuy nhiên hầu hết dịch vụ web hiện đại dùng CDN đa thuê bao, bắt buộc SNI khớp tên miền và chứng chỉ TLS theo hostname nên truy cập bằng IP trần thường thất bại hoặc trả lỗi TLS/HTTP 403. |
| **6** | **Khởi động Windows Safe Mode** | Vào Windows Safe Mode để dịch vụ bên thứ ba (`FamilioAgent`) không được nạp. | **Ngoài phạm vi bảo vệ phần mềm user/service — chấp nhận rủi ro mức OS.** | Dịch vụ Windows Service thông thường không khởi chạy trong Safe Mode; việc khóa Safe Mode/BitLocker/BIOS thuộc lớp quản trị hệ điều hành của phụ huynh (tài khoản Admin có mật khẩu riêng, trẻ chỉ dùng Standard User). *(Cần thử nghiệm thủ công.)* |
| **7** | **Khởi động từ USB Live / Chỉnh đồng hồ BIOS** | Boot hệ điều hành từ USB ngoài hoặc chỉnh lùi/tiến đồng hồ BIOS trước khi vào Windows. | **Chống chỉnh đồng hồ thành công (`M6` PASS); boot USB ngoài phạm vi phần mềm.** | Mọi chỉnh lùi (`-3h`) hoặc chỉnh tiến (`+1 ngày`) đều bị `ScreenTimeEnforcer` (Monotonic Clock + offset) và `SyncClient` (`server_time + Δmonotonic`, `CLOCK_SKEW_DETECTED`) vô hiệu hóa; boot USB cần khóa thứ tự boot và đặt mật khẩu BIOS/UEFI ở mức phần cứng. *(Cần thử nghiệm thủ công.)* |
| **8** | **Chuyển sang tài khoản Windows khác** | Đăng nhập tài khoản người dùng Windows khác không gắn chính sách hoặc chưa bật Tray UI. | **Bảo vệ một phần khi chạy Windows Service (`LocalSystem`).** | Khi triển khai dạng Windows Service (`LocalSystem`), dịch vụ chạy xuyên phiên Session 0 nhưng chỉ bảo vệ hiệu quả khi phụ huynh quản lý tập trung tài khoản Windows (không cấp tài khoản Guest/Admin cho trẻ). *(Cần thử nghiệm thủ công.)* |
| **9** | **Kết thúc tiến trình (`Task Manager` / `taskkill`) & Đổi tên `.exe`** | Trẻ cố gắng tắt tiến trình Agent, tắt Tray UI, sửa SQLite hoặc đổi tên tệp thực thi game. | **Bị chặn (đã kiểm thử tự động).** | Standard User không có quyền tắt Windows Service `LocalSystem` hay ghi thư mục khóa Protected NTFS ACL; nếu Service bị dừng bất thường, SCM Recovery tự khởi động lại (`5s→15s→60s`); mục `"Thoát"` trên Tray ở chế độ thật yêu cầu mật khẩu phụ huynh; đổi tên `.exe` vẫn bị chặn bằng mã băm SHA-256; sửa `policy_cache` bị từ chối bởi HMAC-SHA256. |

---

## M4. Kết quả đo hiệu năng thực nghiệm (`>= 30` mẫu)

### 4.1. Cấu hình máy đo & Phương pháp
- **Nguồn dữ liệu thô:** [`docs/benchmark_results.csv`](benchmark_results.csv), tái lập độc lập bằng lệnh:
  ```powershell
  .\.venv\Scripts\python.exe tests\benchmark_m4_m6.py
  ```
- **Thông số môi trường đo:** Windows build `10.0.26300` (64-bit), CPU `AMD64 Family 25 Model 97 Stepping 2` (`16` nhân vật lý / `32` luồng logic), RAM `15.30 GB`, Python `3.11.17` (`.venv`).
- **Phương pháp đo CPU/RAM:** Đo trên toàn bộ cây tiến trình (`launcher + child process` qua `psutil.Process` lưu bộ đệm theo PID) với `30` mẫu mỗi pha, khoảng lấy mẫu `0.2s`; CPU (%) được chuẩn hóa trên tổng số luồng logic (`32`), RAM đo theo RSS (MB); Child Tray UI chạy chế độ headless `QT_QPA_PLATFORM=offscreen`.
- **Ghi chú môi trường:** Số liệu dưới đây được đo trên máy phát triển trong lúc IDE và các tiến trình nền đang hoạt động. Nhóm cần chạy lại `tests/benchmark_m4_m6.py` trên máy Windows sạch không mở IDE trước khi chốt bản báo cáo cuối.

### 4.2. Mức tiêu thụ CPU (%) và RAM (MB) lúc rảnh vs lúc cao điểm (`30` mẫu/pha)

| Thành phần | Trạng thái | Số mẫu | CPU Mean (%) | CPU p50 (%) | CPU p95 (%) | CPU Max (%) | RAM p50 (MB) | RAM p95 (MB) | RAM Max (MB) |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **OGK-Server** | Rảnh (Idle) | 30 | 0.000 | 0.000 | 0.000 | 0.000 | 67.406 | 67.406 | 67.406 |
| **OGK-Server** | Cao điểm (Peak) | 30 | 1.256 | 1.559 | 2.128 | 2.453 | 69.996 | 70.762 | 70.762 |
| **OGK-Agent** | Rảnh (Idle) | 30 | 0.056 | 0.000 | 0.234 | 0.447 | 57.637 | 58.478 | 58.488 |
| **OGK-Agent** | Cao điểm (Peak) | 30 | 1.042 | 1.116 | 1.739 | 2.081 | 60.072 | 60.141 | 60.145 |
| **Child Tray UI** | Rảnh (Idle) | 30 | 0.045 | 0.000 | 0.224 | 0.225 | 76.012 | 76.742 | 76.742 |
| **Child Tray UI** | Cao điểm (Peak) | 30 | 0.442 | 0.000 | 2.544 | 3.122 | 91.053 | 92.247 | 96.539 |

*(Tải cao điểm đồng thời gồm: gọi liên tục `GET /reports`, `PUT /policy` đẩy WSS, truy vấn IPC `get_status` và truy vấn DNS chặn tới `LocalDnsProxy`.)*

### 4.3. Độ chính xác và độ trễ phân giải DNS (`35` mẫu/kịch bản)
- **Độ chính xác bộ 60 miền an toàn RFC 2606 (`tests/fixtures/test_domains_60.json`):** chặn miền cấm `30/30` (`100.00%`, yêu cầu `>= 95%`); dương tính giả nhóm giáo dục `0/20` (`0.00%`, yêu cầu `= 0`).

| Kịch bản đo DNS (Upstream định sẵn ~2.5 ms RTT) | Số mẫu | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| 1. Trực tiếp không qua Proxy (Direct Upstream) | 35 | 2.880 | 3.183 | 3.158 | 3.509 | 3.571 |
| 2. Qua `LocalDnsProxy` — Cache Miss (cho phép) | 35 | 7.646 | 8.435 | 8.379 | 9.465 | 11.051 |
| 3. Qua `LocalDnsProxy` — Cache Hit (RAM) | 35 | 0.180 | 0.274 | 0.280 | 0.391 | 0.433 |
| 4. Qua `LocalDnsProxy` — Miền bị chặn (`NXDOMAIN`) | 35 | 0.217 | 0.265 | 0.252 | 0.341 | 0.464 |

### 4.4. Độ trễ áp dụng chính sách đầu cuối E2E (`30` mẫu)
Đo từ thời điểm gọi `PUT /api/v1/web/children/{id}/policy` → Server ký HMAC-SHA256 & đẩy WSS `SYNC_POLICY` → Agent xác minh chữ ký và nạp nóng thành công vào `ScreenTimeEnforcer`:

| Phép đo | Số mẫu | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) | Ngưỡng yêu cầu |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Áp dụng chính sách E2E (`PUT /policy` → Agent hot-reload) | 30 | 28.785 | 37.924 | 35.093 | 39.400 | 138.009 | `<= 60,000 ms` (Đạt) |

---

## M5. Kết quả kiểm thử khả năng chịu lỗi (3 kịch bản tự động)

| Kịch bản chịu lỗi | Diễn biến kiểm thử | Kết quả đo thực tế | Trạng thái |
| :--- | :--- | :--- | :---: |
| **1. Dừng & khởi động lại `OGK-Server`** | Tắt tiến trình `OGK-Server` khi Agent đang kết nối WSS, sau đó khởi động lại trên cùng cổng & CSDL; đo thời gian Agent tự nối lại WS (Exponential Backoff) và gửi lệnh `LOCK` ngay sau phục hồi. | Thời gian từ lúc khởi chạy lại Server đến khi Agent WS kết nối lại: **`1,036.53 ms`**; độ trễ thực thi lệnh `LOCK` qua Dual Delivery sau phục hồi: **`13.23 ms`** (`< 5,000 ms`). | **Đạt** |
| **2. Mất kết nối mạng (giả lập)** | Khi Server ngừng hoạt động, ghi 10 sự kiện hợp lệ vào hàng đợi SQLite `event_queue` với `batch_key` cố định; sau khi khôi phục kết nối gọi `flush_events()` và gửi lặp lại đúng `idempotency_key`. | Lưu đệm đầy đủ **`10/10`** sự kiện cục bộ; gửi thành công khi có mạng lại; gửi trùng `idempotency_key` trả về `duplicate = true`, `accepted = 0` (0 bản ghi trùng lặp). | **Đạt** |
| **3. Kết thúc cưỡng bức tiến trình Agent (`kill`)** | Khởi chạy tiến trình `agent.main` độc lập với chính sách `v3` và `quota_used_sec = 420s`, kết thúc đột ngột bằng `kill()`, sau đó mở lại SQLite kiểm tra tính toàn vẹn. | `PRAGMA integrity_check = ok`; bản ghi `policy_cache` (`v3`) và `sync_state.quota_used_sec` (`>= 420s`) được phục hồi nguyên vẹn không hỏng CSDL. | **Đạt** |

---

## M6. Kết quả kiểm thử đồng bộ thời gian & chống chỉnh đồng hồ

| Tình huống kiểm thử | Cơ chế xác minh | Kết quả đo thực tế | Trạng thái |
| :--- | :--- | :--- | :---: |
| **Lệch đồng hồ trực tuyến (`-300s > 120s`)** | Bơm độ lệch `-300s` vào đồng hồ tường cục bộ của `SyncClient` và gửi Heartbeat tới Server đang kết nối song song với WebSocket phụ huynh `/api/v1/ws/parent`. | Agent phát hiện `clock_skew_detected_sec = 300s`, chuyển sang đồng hồ tin cậy `get_trusted_time()` (sai số thực tế `0.527s` so với giờ chuẩn Server); Server ghi nhận `CLOCK_SKEW_DETECTED` vào `audit_logs` và đẩy cảnh báo `clock_tamper` tới WebSocket phụ huynh sau **`14.25 ms`**. | **Đạt** |
| **Chỉnh lùi đồng hồ ngoại tuyến (`-3 giờ`)** | Tích lũy thời gian dùng trên `ScreenTimeEnforcer` ở chế độ ngoại tuyến, sau đó lùi đồng hồ tường `-3 giờ`. | Giữ nguyên `quota_used_sec` (không tăng thời gian còn lại), ghi nhận sự kiện `clock_tamper_rollback`. | **Đạt** |
| **Chỉnh tiến ngày ngoại tuyến (`+1 ngày`)** | Sau khi tích lũy thời gian dùng, đẩy đồng hồ tường tiến `+1 ngày` trong khi đồng hồ đơn điệu chỉ tăng `1s`. | Giữ nguyên `quota_date` (`2026-03-02`) và `quota_used_sec` (không reset hạn mức về 0), ghi nhận sự kiện `clock_tamper_forward`. | **Đạt** |

---

## 7. Giải trình khác biệt kiến trúc & Giới hạn hệ thống

### 7.1. Các điểm khác biệt kiến trúc được giữ nguyên (`C13–C19`)
1. **`parent_ui/` là thành phần mở rộng song song Web `/dashboard` (`C13`):** Ứng dụng desktop PySide6 `parent_ui/` được giữ nguyên làm kênh quản trị bổ trợ cho Web Dashboard mobile-first, dùng chung toàn bộ REST API Cookie/CSRF và WebSocket `/api/v1/ws/parent`, thống nhất 7 tab chức năng.
2. **Cơ chế chạy kép Windows Service và `run_familio.ps1` + `.runtime/` (`C14`):** Mã nguồn hỗ trợ đầy đủ cài đặt Windows Service (`LocalSystem`, SCM Recovery `5s→15s→60s`, Protected NTFS ACL) tại `agent/service/win_service.py`, đồng thời giữ cơ chế chạy qua `run_familio.ps1` với dữ liệu gom gọn trong `.runtime/` (chuyển sang `C:\ProgramData\Familio` khi đặt `FAMILIO_DATA_DIR`) để có thể cài đặt và tái lập sạch trong 15 phút mà không thay đổi cấu hình hệ thống ngoài dự án.
3. **Chu kỳ Heartbeat mặc định `60s` trên Service và `--interval 15` trong `run_familio.ps1` (`C15`):** Giá trị mặc định trong `agent/main.py` và Windows Service là `60s` theo đặc tả; script trình diễn `run_familio.ps1` truyền tham số CLI `--interval 15` nhằm rút ngắn chu kỳ cập nhật số liệu hiển thị khi kiểm thử thực tế.
4. **Di trú lược đồ SQLite idempotent thay vì Alembic (`C16`):** `server/database.py` dùng `CREATE TABLE IF NOT EXISTS` kết hợp kiểm tra cột `ALTER TABLE` và tự động nâng cấp mã hóa bản ghi cũ trong `init_db()`, giúp khởi chạy một lệnh không cần bước di trú thủ công và giảm phụ thuộc thư viện.
5. **Xuất PDF phía client kết hợp CSV phía Server (`C17`):** Server cung cấp endpoint xuất CSV UTF-8 BOM (đã chống CSV Formula Injection); định dạng PDF được tạo trực tiếp phía client thông qua `@media print` / `window.print()` trên Web Dashboard và `QPrinter` trên `parent_ui/` để tránh phụ thuộc thư viện nhị phân ngoài (như GTK/WeasyPrint) trên máy Windows sạch.
6. **Mã hóa bí mật bằng Windows DPAPI trên Agent kết hợp AES-256-GCM trên Server (`C18`):** Phía Server mã hóa `devices.policy_secret` và `web_sessions.csrf_token` bằng AES-256-GCM (`server/crypto_utils.py`) và băm SHA-256 `web_sessions.session_id`; phía Agent sử dụng Windows DPAPI gắn `MachineGuid` entropy kết hợp Protected NTFS ACL thay vì tự lưu thêm tệp khóa AES riêng trên máy trẻ.
7. **Ẩn địa chỉ IP và JSON thô trên giao diện *Nhật ký thay đổi* của trẻ (`C19`):** Server lưu đủ `ip_address`, `old_value_json`, `new_value_json` trong `audit_logs` và trả đầy đủ qua API; giao diện hiển thị bản tóm tắt tiếng Việt trực quan để phù hợp lứa tuổi trẻ em.

### 7.2. Giới hạn kỹ thuật đã nhận diện
- **Giới hạn Session 0 với `GetForegroundWindow()` (`E18`):** Khi `OGK-Agent` chạy dưới dạng Windows Service ở Session 0 (`LocalSystem`), lời gọi Win32 `user32.GetForegroundWindow()` trả về `0` do cô lập phiên (Session 0 Isolation); thống kê ứng dụng hoạt động ở chế độ Service sẽ quy về nhóm tổng `"Máy tính"` thay vì từng cửa sổ tiền cảnh (trừ khi bổ sung cơ chế báo cửa sổ tiền cảnh qua IPC từ tiến trình Tray UI ở Session 1).
- **Cấu hình nâng cao F2 trên giao diện quản trị:** Tầng thực thi `agent/enforcer/app_controller.py` và `agent/enforcer/dns_proxy.py` đã hỗ trợ đầy đủ đối chiếu mã băm SHA-256, chế độ `ALLOWLIST` và chặn DoH; tuy nhiên giao diện Web Dashboard và Server hiện tập trung vào chế độ `BLOCKLIST` theo tên ứng dụng ghi nhận tự động và bật chặn DoH cố định ở Agent, chưa mở biểu mẫu nhập tay mã băm SHA-256, nút chuyển `ALLOWLIST` hay công tắc bật/tắt DoH riêng trên giao diện phụ huynh.

---

## 8. Danh mục hạng mục nhóm bắt buộc thực hiện thủ công

1. **M1 — Bắt gói tin mạng thực tế giữa 2 máy qua LAN:** Dùng Wireshark/Npcap chụp luồng TLS 1.2+ handshake, HTTPS REST (`/heartbeat`, `/policy`), WSS (`/api/v1/ws/agent`, `/api/v1/ws/parent`) giữa máy Server và máy Trẻ thật, lưu tệp `.pcapng` và ảnh chụp bổ sung vào `docs/Technical-report/`.
2. **M3 — Thử nghiệm vượt rào mức hệ điều hành & phần cứng:** Thực hiện và chụp minh chứng kết quả trên máy Windows thật cho các kịch bản: vào Windows Safe Mode, khởi động USB Live / chỉnh giờ BIOS, đăng nhập tài khoản Windows thứ hai, bật phần mềm VPN thương mại hoặc phát điểm truy cập di động.
3. **M4 — Chạy lại benchmark hiệu năng trên máy Windows sạch không mở IDE:** Đóng toàn bộ IDE/trình duyệt nặng, chạy lại `.\.venv\Scripts\python.exe tests\benchmark_m4_m6.py`, đối chiếu số liệu CPU/RAM trước khi trích dẫn vào báo cáo cuối.
4. **M5 — Kiểm chứng SCM Recovery của Windows Service thật:** Cài dịch vụ thật bằng `python -m agent.service install`, dùng `taskkill /F` dừng tiến trình Agent để xác nhận Windows Service Control Manager tự hồi sinh theo mốc `5s → 15s → 60s` và khôi phục DNS khi dừng chuẩn.
5. **M6 — Thử nghiệm chỉnh tay ngày/giờ hệ thống Windows thật:** Tắt Windows Time Sync trên máy trẻ, chỉnh lùi và chỉnh tiến ngày/giờ trong Windows Settings để chụp ảnh thông báo cảnh báo tức thì và bản ghi `CLOCK_SKEW_DETECTED` phía phụ huynh.
6. **Video demo sản phẩm (`/demo/video.mp4`):** Tự quay video trình diễn toàn bộ luồng F1–F5 có thời lượng 5–7 phút và đặt vào thư mục `demo/`.
