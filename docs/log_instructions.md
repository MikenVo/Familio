### QUY CHUẨN GHI NHẬT KÝ PHÁT TRIỂN (FAMILIO)

Sau khi hoàn thành công việc và chạy kiểm chứng (test) thành công, bắt buộc **ghi nối tiếp (append)** vào cuối tệp `logs.txt` theo đúng cấu trúc dưới đây. Không xóa hay sửa các mục cũ.

#### 1. Định dạng bắt buộc
--------------------------------------------------------------------------------
[YYYY-MM-DD HH:MM] [<PHÂN HỆ>] <Tiêu đề tóm tắt ngắn gọn công việc>
--------------------------------------------------------------------------------
1. Công việc đã thực hiện:
   - Liệt kê rõ đường dẫn tệp đã tạo/cập nhật, tên hàm/class/endpoint/bảng CSDL chính.
   - Ghi rõ lệnh kiểm thử đã chạy và kết quả thực tế (ví dụ: PASS 10/10, 0 lỗi).

2. Lý do thực hiện:
   - Giải thích ngắn gọn lý do kỹ thuật đằng sau thiết kế (tại sao chọn thuật toán, thư viện, giao thức, cấu trúc dữ liệu hoặc cơ chế bảo mật đó).
   - Nêu rõ cách thay đổi này đáp ứng yêu cầu hệ thống hoặc Hợp đồng giao tiếp của Familio.

#### 2. Quy tắc viết
- **Thẻ phân hệ (`<PHÂN HỆ>`):** Chỉ dùng 1 trong 3 nhãn cố định: `AGENT` (máy trẻ), `SERVER` (máy chủ), hoặc `UI` (Tray UI / Dashboard).
- **Thời gian:** Dùng đúng ngày giờ hệ thống hiện tại theo định dạng `YYYY-MM-DD HH:MM`.
- **Tên dự án:** Thống nhất dùng tên **Familio**.
- **Không dán mã nguồn dài:** Chỉ nêu tên tệp, tên hàm và dòng lệnh test, tuyệt đối không sao chép cả khối code vào `logs.txt`.
- **Văn phong:** Tiếng Việt kỹ thuật, trang trọng, khách quan, ngắn gọn để tái sử dụng trực tiếp khi viết báo cáo đồ án.

#### 3. Mẫu chuẩn để bắt chước
--------------------------------------------------------------------------------
[2026-11-26 11:42] [AGENT] Tự động hóa phân quyền ACL bằng Python (`agent/security/acl.py`)
--------------------------------------------------------------------------------
1. Công việc đã thực hiện:
   - Tạo module `agent/security/acl.py` triển khai các hàm `is_admin_or_system()`, `_run_icacls()`, `apply_data_dir_acl()` và `apply_ipc_token_acl()`.
   - Khóa quyền thư mục `C:\ProgramData\Familio` chỉ cấp Full Control cho `SYSTEM` (`*S-1-5-18`) và `Administrators` (`*S-1-5-32-544`).
   - Chạy kiểm chứng bằng `python -m agent.security.acl` và `icacls "C:\ProgramData\Familio"`: xác nhận chỉ còn đúng 2 mục quyền chuẩn.

2. Lý do thực hiện:
   - Tự động hóa thiết lập ACL khi cài đặt hoặc khởi động Windows Service, ngăn tài khoản của trẻ đọc, sửa hoặc xóa CSDL cục bộ.
   - Sử dụng mã SID chuẩn thay cho tên nhóm dạng chữ để đảm bảo tương thích trên mọi phiên bản ngôn ngữ Windows.