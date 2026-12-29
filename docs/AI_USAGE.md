# Nhật Ký Sử Dụng AI & Phân Công Nhóm — Familio (OpenGuard Kids)

Tài liệu này ghi nhận minh bạch các công cụ trí tuệ nhân tạo (AI), tiến trình sử dụng theo từng giai đoạn phát triển, các trường hợp AI tạo lỗi được nhóm phát hiện và chỉnh sửa, cùng phương pháp kiểm chứng độc lập trong quá trình xây dựng đồ án **Familio (OpenGuard Kids)** của nhóm gồm **Trương Minh Nhật Đăng** (`25127028`), **Nguyễn Triệu Vy** (`25127252`) và **Võ Thiện Trí Nhân** (`25127113`).

---

## 1. Danh sách công cụ AI đã sử dụng

| Công cụ AI | Thành viên sử dụng | Phạm vi sử dụng chính | Ghi chú xác nhận |
| :--- | :--- | :--- | :--- |
| **Gemini** | Trương Minh Nhật Đăng, Võ Thiện Trí Nhân | Tra cứu kỹ thuật Windows API (`ctypes`, WTS Session 0, DPAPI, NTFS ACL), rà soát hợp đồng giao tiếp REST/WSS/IPC, gợi ý thiết kế kiến trúc bảo mật, soạn hướng dẫn thực nghiệm, rà soát và biên tập tài liệu học thuật. | Đã xác nhận bởi Trương Minh Nhật Đăng và Võ Thiện Trí Nhân. |
| **Antigravity** | Trương Minh Nhật Đăng, Võ Thiện Trí Nhân | Hỗ trợ lập trình, hoàn thiện schema SQLite (15 bảng), cấu trúc API FastAPI/WebSocket và unit test bảo mật (`server/`), rà soát lỗi liên phân hệ, cơ chế thực thi F1–F5, WebSocket hai chiều, script khởi chạy `run_familio.ps1`, bộ kiểm thử tự động `/tests`, tổng hợp nhật ký `report/` và soạn báo cáo (`BaoCao.docx`, `BaoCaoKyThuatMang.tex`). | Đã xác nhận bởi Trương Minh Nhật Đăng và Võ Thiện Trí Nhân. |
| **ChatGPT** | Nguyễn Triệu Vy | Lập kế hoạch, phân tích yêu cầu, viết prompt và rà soát kết quả triển khai của OpenAI Codex trong quá trình phát triển giao diện. | Đã xác nhận bởi Nguyễn Triệu Vy. |
| **OpenAI Codex (VS Code Extension)** | Nguyễn Triệu Vy | Chuyển thiết kế Figma thành giao diện Python PySide6/QSS cho Kidio (`agent/tray_ui/`) và Parentio (`parent_ui/`), xây dựng component tái sử dụng, hỗ trợ tích hợp API, phân tích lỗi và hoàn thiện nhánh giao diện trước khi hợp nhất `main`. | Đã xác nhận bởi Nguyễn Triệu Vy. |
| **Figma MCP** | Nguyễn Triệu Vy | Đọc metadata/Design Context từ bản thiết kế Figma để chuyển đổi giao diện Kidio (`agent/tray_ui/`) và Parentio (`parent_ui/`) sang PySide6/QSS. | Đã xác nhận bởi Nguyễn Triệu Vy. |

---

## 2. Bảng chi tiết vai trò hỗ trợ của AI & cách nhóm kiểm chứng

| Hạng mục / Phân hệ | Thành viên phụ trách | Công cụ AI | Vai trò hỗ trợ | Cách nhóm kiểm chứng |
| :--- | :--- | :--- | :--- | :--- |
| **OGK-Agent (`agent/`)** — Enforcers F1/F2, DNS Proxy, Windows Service, Session 0 WTS, IPC Named Pipe | Võ Thiện Trí Nhân | Gemini, Antigravity | Đề xuất cấu trúc module, mã mẫu gọi Win32/WTS API qua `ctypes`, tối ưu bộ đệm SQLite WAL, viết và mở rộng unit test. | Võ Thiện Trí Nhân trực tiếp rà soát toàn bộ mã nguồn, chạy thực tế trên Windows 10/11 với Notepad/Paint/Solitaire, đo `nslookup`/Wireshark và benchmark 60 tên miền (`docs/benchmark_results.csv`), kiểm chứng tự động bằng `pytest` và `compileall` (0 `RuntimeWarning`). |
| **OGK-Server (`server/`)** — FastAPI HTTPS/WSS, SQLite WAL, Auth/CSRF/IDOR, Dual Delivery, Retention 90 ngày | Trương Minh Nhật Đăng, Võ Thiện Trí Nhân | Gemini, Antigravity | Hỗ trợ hoàn thiện schema 15 bảng, cấu trúc API FastAPI/WebSocket, mã đóng WebSocket `4001`/`4003`, chuẩn hóa RFC 5280 cho `gen_certs.py`, bổ sung `/api/v1/ws/parent` và `/device/verify-parent`. | Trương Minh Nhật Đăng và Võ Thiện Trí Nhân kiểm tra từng endpoint theo `docs/api_contract_v1.md`, chạy bộ test tự động bảo mật (`scrypt`, lockout 5 lần, CSRF, IDOR 3 vai trò, `409`, `422`) và thử nghiệm ghép nối live qua LAN và `127.0.0.1:8443`. |
| **Kidio & Parentio (`agent/tray_ui/`, `parent_ui/`)** — Giao diện PySide6, IPC V2, HTTPS/WSS Client, Toast/Badge | Nguyễn Triệu Vy, Võ Thiện Trí Nhân | ChatGPT, OpenAI Codex (VS Code Extension), Figma MCP, Gemini, Antigravity | Lập kế hoạch/viết prompt, chuyển đổi layout Figma sang PySide6/QSS, xây dựng component tái sử dụng, `LiveDashboardClient`, `HttpClient`, `ParentWsClient`, `ParentToast` và sửa 6 lỗi UI thực tế. | Nguyễn Triệu Vy và Võ Thiện Trí Nhân kiểm tra render đa mức DPI (100%–300%), kiểm thử tự động `QT_QPA_PLATFORM=offscreen` và vận hành trực tiếp 4 cửa sổ song song qua `.\run_familio.ps1 -SafeMode` để kiểm tra popup, chấm đỏ và đồng bộ hai chiều. |
| **Web Dashboard Phụ huynh (`/dashboard`) & LAN HTTPS** | Võ Thiện Trí Nhân | Antigravity | Thiết kế giao diện responsive thuần HTML5/CSS3/ES6 JS (0 CDN, 0 `innerHTML`, CSP chặt, tối ưu cảm ứng Android/iOS), nâng cấp `gen_certs.py` giữ Root CA (395 ngày) và chế độ `run_familio.ps1 -Lan`. | Võ Thiện Trí Nhân chạy kiểm thử tự động bảo mật CSP/XSS/responsive/`GET /ca.crt`, kiểm tra cú pháp JS/PowerShell, smoke test live `-SafeMode -Lan` và kiểm chứng trực tiếp trên điện thoại qua Wi-Fi LAN. |
| **Tích hợp 4 phân hệ & Script vận hành (`run_familio.ps1`)** | Võ Thiện Trí Nhân | Antigravity | Thiết kế kịch bản tích hợp live, xử lý khởi động tuần tự, bắt `Ctrl+C` tắt sạch tiến trình con và khôi phục DNS gốc Windows. | Võ Thiện Trí Nhân kiểm tra cú pháp AST PowerShell (0 lỗi), chạy smoke test live thực tế xác nhận `/health` 200, WS push tức thì, cổng 8443 được giải phóng và 0 tiến trình con còn sót sau khi dừng. |
| **Bộ kiểm thử chuẩn hóa (`/tests`) & Benchmark M4–M6** | Võ Thiện Trí Nhân | Antigravity | Dựng bộ 60 tên miền mẫu an toàn RFC 2606, viết bộ unit test 3 phân hệ, kịch bản integration live, script `tests/run_tests.ps1` và bộ đo thực nghiệm `tests/benchmark_m4_m6.py`. | Thực thi `.\tests\run_tests.ps1 -Suite all` trên một môi trường Python 3.11 `.venv` duy nhất (đạt **93/93 PASS**), chạy benchmark M4–M6 trên máy sạch xuất `docs/benchmark_results.csv` và xác nhận dọn sạch `.tmp_test/`. |
| **Tài liệu kỹ thuật & Báo cáo (`docs/BaoCao.docx`, `BaoCaoKyThuatMang.pdf`, `PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`, `README.md`, `report/`)** | Trương Minh Nhật Đăng, Võ Thiện Trí Nhân | Gemini, Antigravity | Tổng hợp số liệu từ mã nguồn và lịch sử Git vào `report/`, soạn thảo báo cáo chính (Word) và phụ lục kỹ thuật (LaTeX), chuẩn hóa văn phong học thuật và rà soát đối chiếu 11 hạng mục nộp bài. | Trương Minh Nhật Đăng và Võ Thiện Trí Nhân biên dịch kiểm chứng LaTeX, kiểm tra trực tiếp 15 ảnh trong `BaoCao.docx`, đối chiếu từng số liệu, mã hàm, bảng lược đồ và chính sách (`fail-open`, 90 ngày, quyền riêng tư trẻ em) khớp với mã nguồn thực tế trước khi duyệt commit. |

---

## 3. Nhật ký sử dụng AI theo dòng thời gian phát triển

*(Tổng hợp đối chiếu từ lịch sử Git nhánh `main`: 77 commit và 17 tag từ `v0-pre-integration` đến `v15-pre-doc-polish`, tính đến mốc `ba8032c`. Chi tiết nhật ký kỹ thuật từng phân hệ xem thêm tại `report/log_agent.txt`, `report/log_server.txt` và `report/log_ui.txt`.)*

| Giai đoạn / Ngày | Thành viên & Công cụ AI | Nội dung giao AI / Mục tiêu chính | Đầu ra & Mốc Git (Commit / Tag) | Cách kiểm chứng & Chỉnh sửa |
| :--- | :--- | :--- | :--- | :--- |
| **26/11 – 27/11/2026** | Trương Minh Nhật Đăng, Võ Thiện Trí Nhân (Gemini, Antigravity) | Khởi tạo repository, dựng trình tạo chứng chỉ TLS, FastAPI server cổng 8443, lược đồ SQLite WAL, xác thực JWT và WebSocket Dual Delivery. | `cc2a87f`, `683f09a`, `3c2306a`, `65c3512`, `c089a36` | Sửa lỗi đóng kết nối SQLite và chạy bộ contract test đạt 5/5 PASS; thiết lập `.gitignore` và quy ước ghi log. |
| **13/12 – 14/12/2026** | Nguyễn Triệu Vy (ChatGPT, OpenAI Codex, Figma MCP); Trương Minh Nhật Đăng, Võ Thiện Trí Nhân (Gemini, Antigravity) | Chuyển thiết kế Figma sang PySide6/QSS cho Kidio và Parentio; hoàn thiện Web APIs phụ huynh (P6), mã đóng WS `4001`/`4003`; hợp nhất 3 nhánh phân hệ vào `main` và kiểm toán Giai đoạn 1. | `b295cab`, `a629d7d`, `31ecbe8`, `4f2a12f`, `e402f35`, `2177914`, `482b04b`, `9f1be29`, `71ddcba` (`v0-pre-integration`) | Chạy kiểm thử API phụ huynh (22/22 PASS), giải quyết xung đột khi merge, rà soát tích hợp IPC V2 và xuất báo cáo kiểm toán Giai đoạn 1. |
| **15/12 – 22/12/2026** | Võ Thiện Trí Nhân (Gemini, Antigravity) | Tích hợp 4 chiều trực tiếp, hoàn thiện cơ chế thực thi F1–F5, WebSocket hai chiều, `run_familio.ps1`; dựng bộ 60 tên miền mẫu RFC 2606, unit test, E2E test và các tài liệu nền (`PRIVACY.md`, `THREATMODEL.md`, `README.md`, `report/`). | `00ddeef`, `207e238`, `e97c6a2`, `a38c8dc`, `929b556`, `f65885d`, `4ca235c`, `68a988b`, `d602d49` (`v1-post-phase1` → `v2-pre-docs-tests`) | Sửa cơ chế giữ khóa thủ công (`LOCK`), thống nhất chế độ `BLOCKLIST`/`ALLOWLIST`, xóa bộ test cũ thừa và đối chiếu toàn bộ đường dẫn tài liệu. |
| **23/12/2026** | Võ Thiện Trí Nhân (Gemini, Antigravity) | Xây dựng Web Dashboard phụ huynh (`/dashboard`) responsive không dùng CDN, hỗ trợ LAN HTTPS và bổ sung bài kiểm thử bảo mật Dashboard/LAN. | `f7a4550`, `7d28f72` (`v3-pre-dashboard`) | Kiểm tra tự động CSP/XSS, cú pháp JS và chạy smoke test live qua LAN. |
| **24/12 – 25/12/2026** | Võ Thiện Trí Nhân (Gemini, Antigravity) | Chuẩn hóa 1 môi trường Python 3.11 `.venv` duy nhất; tách chế độ chạy thật và demo; bổ sung hồ sơ linh hoạt, nghỉ mắt 20-20-20, nhiệm vụ thưởng 2 chiều, dark mode; sửa lỗi DNS IPv6 blackhole, deadlock hàng đợi `403`, ước lượng giờ sau `ADD_TIME`. | `e366042`, `1b48ca9`, `385b280`, `a20e6d5`, `90acdec`, `56cf137`, `e79cc43`, `cd640da`, `7237480`, `95e304c` (`v4-pre-polish` → `v11-pre-report-refresh-fix`) | Chạy thử thực tế qua nhiều vòng; khi phát hiện giao diện hoặc văn phong chưa phù hợp thì yêu cầu AI sửa ngay (dọn trạng thái trống chưa ghép đôi, sửa lỗi UI trẻ em, gỡ bỏ thuật ngữ kỹ thuật). |
| **27/12 – 28/12/2026** | Võ Thiện Trí Nhân, Trương Minh Nhật Đăng (Gemini, Antigravity) | Khắc phục các mục kiểm toán `C1`–`C4`, `C6`–`C10`; dựng bộ benchmark M4–M6; sửa lỗi UTF-8/DLL Windows Service trên máy sạch; thực nghiệm 2 máy LAN (M1 Wireshark, M6 lệch giờ `+3639` giây); tổng hợp và hoàn thiện `BaoCao.docx` cùng `BaoCaoKyThuatMang.tex`. | `97d7431`, `3a50991`, `d8a63b5`, `906956f`, `a1d1f28`, `b084d9b`, `e8184d9` (`v12-pre-audit-remediation` → `v15-pre-doc-polish`) | Chạy kiểm thử toàn bộ đạt **93/93 PASS**; thu thập 249/249 gói Wireshark (0 rớt); đo lại M4 trên máy sạch không mở IDE; soi lại toàn bộ ảnh/chú thích báo cáo, đồng bộ số liệu M1/M5/M6 và xóa tệp đo cũ `benchmark_m4.txt`. |
| **29/12/2026** | Nguyễn Triệu Vy, Võ Thiện Trí Nhân (Gemini, Antigravity) | Đưa video demo đã nén (`44.46 MB`) vào `demo/video.mp4`, chốt Bảng K.1 trong báo cáo; rà soát dọn dẹp tệp thừa/cache (`__pycache__`, `.pytest_cache`, `demo/.gitkeep`, tài liệu hướng dẫn nội bộ không dùng); hoàn thiện nhật ký `docs/AI_USAGE.md`. | `24ccae1`, `ba8032c` (và commit cập nhật `docs/AI_USAGE.md`) | Kiểm tra dung lượng tệp (< 100 MB), duyệt thủ công danh sách tệp trước khi xóa, kiểm tra toàn bộ liên kết trong `README.md` và rà soát không sót khóa bí mật hay token. |

---

## 4. Các trường hợp AI tạo lỗi & nhóm tự kiểm chứng, điều chỉnh

1. **Lỗi mã LaTeX phụ lục và sai lệch chú thích ảnh trong báo cáo (Trương Minh Nhật Đăng):**
   * *Vấn đề:* Khi xuất `docs/BaoCaoKyThuatMang.tex`, AI sinh ký tự Unicode `≪` (`U+226A`) và thiếu `headheight` gây lỗi biên dịch trên Overleaf. Ngoài ra, trong `docs/BaoCao.docx`, AI viết chú thích Hình 13 dư vế *"ghi nhận sự kiện trong CSDL"* dù ảnh không chụp CSDL.
   * *Xử lý:* Trương Minh Nhật Đăng tự biên dịch thử trên Overleaf để sửa mã LaTeX, kiểm tra toàn bộ 15 ảnh bằng mắt thường, cắt (crop) lại Hình 11 và Hình 14, đồng thời sửa lại chú thích Hình 11 và Hình 13 cho khớp thực tế.

2. **Giao diện bảng lịch giới hạn thời gian 7×48 ô sai hiển thị (Nguyễn Triệu Vy):**
   * *Vấn đề:* AI tạo giao diện bảng lịch 7×48 ô bị nền đen, màu chữ khó đọc và kích thước ô không hợp lý.
   * *Xử lý:* Nguyễn Triệu Vy trực tiếp chạy thử, phát hiện lỗi, xác định rõ yêu cầu chỉnh sửa bảng màu (palette), QSS và bố cục (layout), sau đó yêu cầu AI sửa lại theo đúng thiết kế Figma.

3. **Sự cố ghép đôi 2 máy LAN và 4 thiếu sót khi chạy thực tế (Võ Thiện Trí Nhân, Trương Minh Nhật Đăng):**
   * *Vấn đề:* Trong thực nghiệm 2 máy LAN, kết nối tới `https://<IP>:8443/health` qua Hotspot điện thoại/router bị chặn do môi trường mạng (Client Isolation / Firewall). Khi chạy thực tế thành công, nhóm tiếp tục phát hiện 4 thiếu sót trong mã do AI hỗ trợ sinh: (i) `run_familio.ps1` in cảnh báo giả thiếu rule Firewall khi chạy từ PowerShell thường (không có quyền Administrator); (ii) `dashboard/assets/app.js` (dòng 2938) thiếu ánh xạ `actor_role='agent'` nên ảnh `m6_clock_skew_audit_log.png` hiển thị nhãn *"Phụ huynh"* thay vì *"Máy bé"*; (iii) `server/gen_certs.py` (dòng 77) đặt `NotBefore` chỉ lùi 5 phút khiến thao tác tua lùi đồng hồ ngay sau `-RegenCa` bị tầng TLS chặn sớm (`Bad Certificate`); (iv) `agent/main.py` (dòng 1424 và 1494) dừng hẳn luồng mạng (`_network_active = False`) khi gặp lỗi xác thực chứng chỉ lệch giờ.
   * *Xử lý:* Nhóm khoanh vùng mạng bằng cách chuyển sang Mobile Hotspot trên Windows, mở Firewall TCP cổng 8443 (`Profile Any`), kiểm tra `Test-NetConnection` và `/health` trước khi ghép mã, đồng thời chép đè `root_ca.crt` và `root_ca_sha256.txt` sau mỗi lần `-RegenCa`. Với 4 thiếu sót trong mã, do đã đóng băng mã nguồn sát hạn nộp để tránh phát sinh lỗi mới, nhóm ghi nhận đầy đủ kèm chú thích tại mục *Giới hạn & Hướng phát triển* trong báo cáo (`e8184d9`).

4. **Lệch số liệu phụ trợ và chỉnh sửa UX qua nhiều vòng (Võ Thiện Trí Nhân):**
   * *Vấn đề:* Ở đợt rà soát tài liệu cuối, phát hiện `docs/BaoCaoKyThuatMang.tex` còn dư ký tự `*` Markdown ở dòng 644, mốc thời gian khôi phục M5 lệch giữa `~5 giây` và `~6 giây`, dòng chú thích cũ trong `docs/benchmark_results.csv` và tệp số liệu DNS cũ `docs/Technical-report/benchmark_m4.txt`. Trong giai đoạn hoàn thiện sản phẩm, nhiều chi tiết giao diện và câu chữ do AI sinh chưa tự nhiên hoặc còn lộ thuật ngữ kỹ thuật.
   * *Xử lý:* Nhóm đối chiếu chéo để đồng bộ toàn bộ số liệu về `~6 giây`, sửa chú thích CSV máy sạch, xóa `benchmark_m4.txt` (`e8184d9`), đồng thời chủ động yêu cầu AI sửa lại giao diện/văn phong ngay mỗi khi chạy thử chưa đạt yêu cầu (`385b280`, `90acdec`, `cd640da`).

---

## 5. Một số mẫu prompt tiêu biểu đã sử dụng

*(Tóm tắt cấu trúc yêu cầu thực tế nhóm giao cho AI trong quá trình kiểm thử và hoàn thiện đồ án, không chứa khóa bí mật hay dữ liệu nhạy cảm.)*

1. **Hướng dẫn thực nghiệm 2 máy LAN (M1 & M6) — Gemini:**
   > Đóng vai người hướng dẫn kỹ thuật, dẫn từng bước ngắn gọn kèm lệnh PowerShell để kiểm thử 2 máy Windows LAN (Server và Child): mở Firewall TCP cổng 8443, chạy Server với `-Role Server -Lan -Fresh -RegenCa`, kiểm tra thông mạng bằng `Test-NetConnection` và `/health` trước khi ghép đôi, bắt gói Wireshark `tcp.port == 8443` và kiểm thử cảnh báo lệch đồng hồ trực tuyến.

2. **Rà soát bài nộp ở chế độ chỉ đọc — Antigravity:**
   > Hoạt động ở chế độ chỉ đọc (không sửa, xóa hay commit). Đối chiếu đủ 11 hạng mục nộp bài; kiểm tra `git ls-files` đảm bảo không theo dõi tệp nhạy cảm hoặc tệp vượt 100 MB; kiểm tra cấu trúc XML và số ảnh nhúng trong `docs/BaoCao.docx`; quét nhãn giữ chỗ; đối chiếu chéo số liệu M1–M6 với `docs/benchmark_results.csv` và `docs/NETWORK_APPENDIX_M1_M6.md`.

3. **Chỉnh sửa tài liệu tối thiểu và dọn dẹp repository — Antigravity:**
   > Tạo tag backup cục bộ `v15-pre-doc-polish` trước khi sửa; tuyệt đối không chỉnh sửa mã nguồn ứng dụng; đồng bộ số liệu M1/M5/M6 và 4 hạn chế thực tế vào báo cáo, biên dịch lại LaTeX 2 lượt và dọn tệp tạm. Sau đó quét tệp trùng lặp (SHA-256) và cache ở chế độ chỉ liệt kê chờ duyệt trước khi xóa.

---

## 6. Nguyên tắc kiểm soát chất lượng khi sử dụng AI

1. **Không sử dụng mã sinh tự động chưa qua kiểm chứng:** Mọi đoạn mã do AI gợi ý đều được đọc hiểu, kiểm tra cú pháp (`compileall`), kiểm tra bảo mật (không hardcode bí mật, không dùng tên miền nhạy cảm thật, không mở lỗ hổng IDOR/CSRF) và chạy kiểm thử tự động thực tế.
2. **Không bịa đặt số liệu đo đạc:** Toàn bộ số liệu trong `report/`, `docs/NETWORK_APPENDIX_M1_M6.md` và `docs/benchmark_results.csv` đều trích xuất trực tiếp từ kết quả chạy thật (`pytest`, `tests/benchmark_m4_m6.py`, `dns_proxy.pcapng`, `lan_tls_https_wss.pcapng`). Các thực nghiệm thủ công gồm M1 Wireshark 2 máy LAN (249/249 gói, 0 rớt, `TLS 1.3`), M6 lệch đồng hồ trực tuyến (`+3639` giây), kiểm thử `93/93 PASS` và M4 đo lại trên máy sạch không mở IDE (Intel 8c/16t, RAM 15.73 GB, Python 3.11.9, ngày 28/12/2026) đều đã được thực hiện và tách biệt rõ ràng; các hạng mục ngoài phạm vi mức ứng dụng (Windows Safe Mode, USB Live/BIOS) được ghi nhận là giới hạn mức OS/phần cứng.
3. **Chịu trách nhiệm học thuật:** Cả 3 thành viên **Trương Minh Nhật Đăng**, **Nguyễn Triệu Vy** và **Võ Thiện Trí Nhân** nắm vững kiến trúc tổng thể, luồng dữ liệu 4 chiều và trực tiếp chịu trách nhiệm giải trình trước hội đồng vấn đáp.

---

## 7. Bảng phân công & tỷ lệ đóng góp thành viên

*(Tỷ lệ phần trăm đóng góp đã được 03 thành viên thống nhất đồng thuận và đồng bộ với Bảng 1.2 trong `docs/BaoCao.docx`.)*

| Thành viên | Phụ trách chính | Hạng mục đóng góp chủ yếu | Tỷ lệ đóng góp |
| :---: | :--- | :--- | :---: |
| Trương Minh Nhật Đăng (`25127028`) | **OGK-Server (`server/`)** | Kiến trúc FastAPI HTTPS/WSS, CSDL SQLite WAL (15 bảng), xác thực JWT/Cookie/CSRF/scrypt, phân quyền 3 vai trò & chống IDOR, Dual Delivery, API Web quản trị & báo cáo, tài liệu Server & báo cáo chính. | **33%** |
| Nguyễn Triệu Vy (`25127252`) | **Kidio & Parentio (`agent/tray_ui/`, `parent_ui/`)** | Thiết kế & triển khai giao diện PySide6 theo Figma/Parentio Light Theme, tầng IPC client phía Tray, đóng gói Windows Tray, 7 tab quản trị phụ huynh, thông báo/lịch/biểu đồ, kiểm thử UI & biên tập video demo. | **34%** |
| Võ Thiện Trí Nhân (`25127113`) | **OGK-Agent (`agent/`) & Tích hợp hệ thống** | Enforcers F1/F2 (ScreenTime, AppController SHA-256, LocalDnsProxy 269 mục), TLS Pinning & DPAPI, Named Pipe IPC Server, Windows Service + Session 0 WTS + Watchdog F5, tích hợp 4 chiều, `run_familio.ps1` và bộ kiểm thử chuẩn hóa `/tests`. | **33%** |
| **Tổng** | — | — | **100%** |
