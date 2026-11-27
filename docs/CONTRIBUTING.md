# Quy định làm việc nhóm — Dự án Familio

Tài liệu này quy định phân công công việc, quy trình GitHub, ghi nhật ký kỹ thuật và lịch trao đổi của nhóm phát triển **Familio**.

## 1. Phân công công việc & Tuân thủ hợp đồng
- **N (Máy trẻ — Agent):** Triển khai phân hệ máy trẻ, tuân thủ Hợp đồng 1 (`docs/api_contract_v1.md`) và Hợp đồng 2 (`docs/api_contract_v2.md`).
- **Đ (Máy chủ — Server):** Triển khai phân hệ máy chủ, tuân thủ Hợp đồng 1 (`docs/api_contract_v1.md`).
- **V (Giao diện — UI):** Triển khai Tray UI cho máy trẻ và giao diện máy phụ huynh (**ưu tiên hoàn thiện Tray UI máy trẻ trước**), tuân thủ Hợp đồng 2 (`docs/api_contract_v2.md`).

## 2. Quy trình làm việc trên GitHub
- **Đồng bộ mã nguồn:** Cả 3 thành viên `git clone` repository về máy cá nhân và chuyển toàn bộ thư mục, tệp đang thực hiện lên GitHub. Tuyệt đối không làm việc tách rời dưới local.
- **Tạo nhánh riêng tránh xung đột:** Mỗi thành viên tạo và làm việc trên một nhánh (branch) riêng theo phần việc đảm nhận:
  - `agent` — N (Máy trẻ)
  - `server` — Đ (Máy chủ)
  - `ui` — V (Tray UI & Phụ huynh)
- **Kiểm soát và gộp nhánh (Merge):** Các thành viên làm việc trực tiếp trên nhánh của mình. **N** sẽ là người đọc nhật ký, đọc mã nguồn để nắm rõ công việc của các thành viên và thực hiện `merge` các nhánh lại.

## 3. Nhật ký kỹ thuật phục vụ báo cáo
- Mỗi thành viên tự tạo một tệp nhật ký riêng theo phân hệ: `log_agent.txt`, `log_server.txt`, `log_ui.txt`.
- Nhờ AI ghi lại chi tiết các nội dung đã chỉnh sửa kèm mốc thời gian theo định dạng chuẩn của nhóm (sẽ gửi mẫu prompt đính kèm) để làm tư liệu viết báo cáo kỹ thuật.

## 4. Báo cáo định kỳ (3 ngày/lần)
- Định kỳ **3 ngày một lần**, cả nhóm họp để từng thành viên thuyết trình về phần việc mình đảm nhận.
- Mục tiêu: củng cố kiến thức cá nhân và phổ cập kiến thức chéo cho các thành viên còn lại nhằm chuẩn bị cho buổi vấn đáp.

## 5. Trao đổi & Điều chỉnh hợp đồng
- Bất kỳ câu hỏi, bất cập phát sinh hoặc mong muốn chỉnh sửa Hợp đồng 1 / Hợp đồng 2 cần được nhắn **NGAY LẬP TỨC** lên nhóm **Messenger** để nhận hỗ trợ và thống nhất kịp thời.