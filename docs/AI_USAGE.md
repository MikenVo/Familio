# Tuyên Bố Minh Bạch Về Việc Sử Dụng AI & Phân Công Nhóm — Familio (OpenGuard Kids)

Tài liệu này khai báo minh bạch các công cụ trí tuệ nhân tạo (AI) đã được sử dụng trong quá trình nghiên cứu, thiết kế, lập trình, kiểm thử và biên soạn tài liệu cho đồ án **Familio (OpenGuard Kids)**, kèm phương pháp kiểm chứng độc lập của nhóm (**Đ**, **V**, **N**).

---

## 1. Danh sách công cụ AI đã sử dụng

| Công cụ AI | Phạm vi sử dụng chính | Ghi chú xác nhận |
| :--- | :--- | :--- |
| **Gemini** | Tra cứu kỹ thuật Windows API (`ctypes`, WTS Session 0, DPAPI, NTFS ACL), rà soát hợp đồng giao tiếp REST/WSS/IPC, gợi ý thiết kế kiến trúc bảo mật và biên tập tài liệu học thuật. | Đã xác nhận trong quá trình phát triển và tích hợp. |
| **Antigravity** | Hỗ trợ lập trình, rà soát lỗi liên phân hệ (Lượt 1, Lượt 2, Giai đoạn 1–2), hoàn thiện cơ chế thực thi F1–F5, WebSocket hai chiều, script khởi chạy `run_familio.ps1`, bộ kiểm thử tự động `/tests` và tổng hợp nhật ký `report/`. | Đã xác nhận trong quá trình phát triển và tích hợp. |
| **Figma MCP** | Đọc metadata/Design Context từ bản thiết kế Figma để chuyển đổi giao diện Child Dashboard (`agent/tray_ui/`) và Parentio (`parent_ui/`) sang PySide6/QSS. | Đã xác nhận bởi **V** (sử dụng trong quá trình phát triển giao diện). |
| **Codex (OpenAI Codex)** | Hỗ trợ lập trình, rà soát và hoàn thiện giao diện PySide6/QSS (`agent/tray_ui/`, `parent_ui/`) trên nhánh giao diện trước khi hợp nhất `main`. | Đã xác nhận bởi **V** (nhóm xác nhận không phát sinh công cụ AI khác ngoài danh sách trên). |

---

## 2. Bảng chi tiết vai trò hỗ trợ của AI & cách nhóm kiểm chứng

| Hạng mục / Phân hệ | Công cụ AI | Vai trò hỗ trợ | Cách nhóm kiểm chứng |
| :--- | :--- | :--- | :--- |
| **OGK-Agent (`agent/`)** — Enforcers F1/F2, DNS Proxy, Windows Service, Session 0 WTS, IPC Named Pipe | Gemini, Antigravity | Đề xuất cấu trúc module, mã mẫu gọi Win32/WTS API qua `ctypes`, tối ưu bộ đệm SQLite WAL, viết và mở rộng unit test. | Nhóm (**N**) trực tiếp rà soát toàn bộ mã nguồn, chạy thực tế trên Windows 10/11 với Notepad/Paint/Solitaire, đo `nslookup`/Wireshark & benchmark 60 tên miền (`docs/benchmark_results.csv`), kiểm chứng tự động bằng `pytest` và `compileall` (0 `RuntimeWarning`). |
| **OGK-Server (`server/`)** — FastAPI HTTPS/WSS, SQLite WAL, Auth/CSRF/IDOR, Dual Delivery, Retention 90 ngày | Gemini, Antigravity | Hỗ trợ hoàn thiện schema 15 bảng, xử lý mã đóng WebSocket `4001`/`4003`, chuẩn hóa RFC 5280 cho `gen_certs.py`, bổ sung `/api/v1/ws/parent` và `/device/verify-parent`. | Nhóm (**Đ**, **N**) kiểm tra từng endpoint theo `docs/api_contract_v1.md`, chạy bộ test tự động bảo mật (`scrypt`, lockout 5 lần, CSRF, IDOR 3 vai trò, `409`, `422`) và thử nghiệm ghép nối live qua LAN & `127.0.0.1:8443`. |
| **Child Tray UI & Parentio (`agent/tray_ui/`, `parent_ui/`)** — Giao diện PySide6, IPC V2, HTTPS/WSS Client, Toast/Badge | Figma MCP, Codex, Gemini, Antigravity | Hỗ trợ chuyển đổi layout Figma sang PySide6/QSS, xây dựng `LiveDashboardClient`, `HttpClient`, `ParentWsClient`, `ParentToast` và sửa 6 lỗi UI thực tế. | Nhóm (**V**, **N**) kiểm tra render đa mức DPI (100%–300%), kiểm thử tự động `QT_QPA_PLATFORM=offscreen` và vận hành trực tiếp 4 cửa sổ song song qua `.\run_familio.ps1 -SafeMode` để kiểm tra popup, chấm đỏ và đồng bộ hai chiều. |
| **Web Dashboard Phụ huynh (`/dashboard`) & LAN HTTPS** | Antigravity | Thiết kế giao diện responsive thuần HTML5/CSS3/ES6 JS (0 CDN, 0 `innerHTML`, CSP chặt, tối ưu cảm ứng Android/iOS), nâng cấp `gen_certs.py` giữ Root CA (395 ngày) và chế độ `run_familio.ps1 -Lan`. | Kiểm thử tự động bảo mật CSP/XSS/responsive/`GET /ca.crt`, kiểm tra cú pháp JS/PowerShell, chạy smoke test live `-SafeMode -Lan` và kiểm chứng trực tiếp trên điện thoại qua Wi-Fi LAN. |
| **Tích hợp 4 phân hệ & Script vận hành (`run_familio.ps1`)** | Antigravity | Thiết kế kịch bản tích hợp live, xử lý khởi động tuần tự, bắt `Ctrl+C` tắt sạch tiến trình con và khôi phục DNS gốc Windows. | Kiểm tra cú pháp AST PowerShell (0 lỗi), chạy smoke test live thực tế xác nhận `/health` 200, WS push tức thì, cổng 8443 được giải phóng và 0 tiến trình con còn sót sau khi dừng. |
| **Bộ kiểm thử chuẩn hóa (`/tests`) & Benchmark M4–M6** | Antigravity | Dựng bộ 60 tên miền mẫu an toàn RFC 2606, viết bộ unit test 3 phân hệ, kịch bản integration live, script `tests/run_tests.ps1` và bộ đo thực nghiệm `tests/benchmark_m4_m6.py`. | Thực thi toàn bộ `.\tests\run_tests.ps1 -Suite all` trên **1 môi trường Python 3.11 `.venv` duy nhất**, đối chiếu toàn bộ bài kiểm thử đạt 100% PASS, chạy benchmark M4–M6 xuất `docs/benchmark_results.csv` và xác nhận dọn sạch `.tmp_test/`. |
| **Tài liệu kỹ thuật (`docs/PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`, `README.md`, `report/`)** | Gemini, Antigravity | Tổng hợp nhật ký lịch sử từ các mốc Git vào `report/`, chuẩn hóa văn phong học thuật và đối chiếu cấu trúc tài liệu theo yêu cầu đề bài. | Nhóm rà soát trực tiếp từng số liệu, mã hàm, bảng lược đồ và chính sách (`fail-open`, 90 ngày, quyền riêng tư trẻ em) khớp 100% với mã nguồn thực tế trước khi duyệt commit. |

---

## 3. Nguyên tắc kiểm soát chất lượng khi sử dụng AI

1. **Không sử dụng mã sinh tự động chưa qua kiểm chứng:** Mọi đoạn mã do AI gợi ý đều được đọc hiểu, kiểm tra cú pháp (`compileall`), kiểm tra bảo mật (không hardcode bí mật, không dùng tên miền nhạy cảm thật, không mở lỗ hổng IDOR/CSRF) và chạy kiểm thử tự động thực tế.
2. **Không bịa đặt số liệu đo đạc:** Toàn bộ số liệu trong `report/`, `docs/NETWORK_APPENDIX_M1_M6.md` và `docs/benchmark_results.csv` đều trích xuất trực tiếp từ kết quả chạy thật (`pytest`, `tests/benchmark_m4_m6.py`, `dns_proxy.pcapng`). Các hạng mục đòi hỏi thao tác thủ công ngoài máy ảo/IDE (ảnh chụp Wireshark/Npcap 2 máy thật, thử nghiệm Safe Mode/USB/VPN, đo lại M4 trên máy sạch không mở IDE) được tách biệt rõ ràng.
3. **Chịu trách nhiệm học thuật:** Toàn bộ 3 thành viên **Đ**, **V**, **N** nắm vững kiến trúc tổng thể, luồng dữ liệu 4 chiều và trực tiếp chịu trách nhiệm giải trình trước hội đồng vấn đáp.

---

## 4. Bảng phân công & tỷ lệ đóng góp thành viên

*(Tỷ lệ phần trăm đóng góp đã được 03 thành viên thống nhất đồng thuận và đồng bộ với Bảng 1.2 trong `docs/BaoCao.docx`.)*

| Thành viên | Phụ trách chính | Hạng mục đóng góp chủ yếu | Tỷ lệ đóng góp |
| :---: | :--- | :--- | :---: |
| **Đ** — Trương Minh Nhật Đăng (`25127028`) | **OGK-Server (`server/`)** | Kiến trúc FastAPI HTTPS/WSS, CSDL SQLite WAL (15 bảng), xác thực JWT/Cookie/CSRF/scrypt, phân quyền 3 vai trò & chống IDOR, Dual Delivery, API Web quản trị & báo cáo, tài liệu Server & báo cáo chính. | **33%** |
| **V** — Nguyễn Triệu Vy (`25127252`) | **Child Tray UI & Parent UI (`agent/tray_ui/`, `parent_ui/`)** | Thiết kế & triển khai giao diện PySide6 theo Figma/Parentio Light Theme, tầng IPC client phía Tray, đóng gói Windows Tray, 7 tab quản trị phụ huynh, thông báo/lịch/biểu đồ, kiểm thử UI & biên tập video demo. | **34%** |
| **N** — Võ Thiện Trí Nhân (`25127113`) | **OGK-Agent (`agent/`) & Tích hợp hệ thống** | Enforcers F1/F2 (ScreenTime, AppController SHA-256, LocalDnsProxy 269 mục), TLS Pinning & DPAPI, Named Pipe IPC Server, Windows Service + Session 0 WTS + Watchdog F5, tích hợp 4 chiều, `run_familio.ps1` và bộ kiểm thử chuẩn hóa `/tests`. | **33%** |
| **Tổng** | — | — | **100%** |
