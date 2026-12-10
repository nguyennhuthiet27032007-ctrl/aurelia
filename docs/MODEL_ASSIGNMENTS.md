# MODEL_ASSIGNMENTS.md — Phân công công việc theo model (kiến trúc lý thuyết)

**Quy tắc cốt lõi:**
- Không giao hai model cùng sửa một file.
- Mỗi nhiệm vụ có Task ID, model phụ trách, model kiểm tra độc lập.
- Không cho phép model tự đánh giá công việc của chính mình là hoàn thành.
- Nhiệm vụ quan trọng phải có ít nhất 2 model độc lập đánh giá.

| Task ID | Mô tả nhiệm vụ | Model phụ trách | Model kiểm tra | Phạm vi file được phép sửa | Trạng thái |
|---|---|---|---|---|---|
| T-01 | Tổng hợp kiến trúc blockchain, review `doc/ARCHITECTURE.md` | Master Architect (Opus 5.5) | Code Review (Sonnet 5.5) | docs/ | Chờ phê duyệt |
| T-02 | Review quy tắc đồng thuận, `doc/CONSENSUS.md` | Reasoning (Opus/Gemini) | Security (Opus) | docs/ | Chờ phê duyệt |
| T-03 | Đánh giá tích hợp ML-DSA-65, `doc/POST_QUANTUM.md` | Security (Opus) | Reasoning (Gemini) | docs/ | Chờ phê duyệt |
| T-04 | Review mã băm crypto, `doc/CRYPTOGRAPHY.md` | Code Review (Sonnet) | Debugging (Sonnet) | docs/ | Chờ phê duyệt |
| T-05 | Review mô hình kinh tế, `doc/ECONOMICS.md` | Reasoning (Opus) | Security (Opus) | docs/ | Chờ phê duyệt |
| T-06 | Review khai thác, `doc/MINING.md` | Senior Coding (Sonnet) | Debugging (Sonnet) | docs/ | Chờ phê duyệt |
| T-07 | Review ví tiền CLI, `doc/WALLET.md` | Senior Coding (Sonnet) | Security (Opus) | docs/ | Chờ phê duyệt |
| T-08 | Review giao thức mạng P2P, `doc/NETWORK_SPEC.md` | Reasoning (Opus) | Security (Opus) | docs/ | Chờ phê duyệt |
| T-09 | Review lưu trữ database, `doc/DATABASE.md` | Senior Coding (Sonnet) | Debugging (Sonnet) | docs/ | Chờ phê duyệt |
| T-10 | Review mô hình đe dọa, `doc/THREAT_MODEL.md` | Security (Opus) | Master Architect (Opus) | docs/ | Chờ phê duyệt |

**Lưu ý:** Các task trên là phân tích/review tài liệu — **không sửa mã nguồn C++** trong giai đoạn này.

## Ghi chú thực thi (cập nhật)

- Môi trường hiện tại chỉ cung cấp **một model miễn phí duy nhất**
  (`openrouter/free`) trong phiên Claude Code này; không có công cụ gọi
  OpenRouter API tới nhiều model và không có `OPENROUTER_API_KEY`. Do đó mọi
  vai trò trong bảng trên (A–G) do **cùng một model free đảm nhiệm tuần tự**:
  tự phân công nội bộ theo chuyên môn từng bước, tự review chéo bằng cách
  đọc lại file đã sửa + chạy build/test làm bằng chứng.
- Bảng phân công theo tên model cụ thể ở trên là **kiến trúc đích** khi có
  orchestrator ngoài với API key thật. Không ghi nhận chi phí/lượt gọi giả:
  cột chi phí trong `TASK_QUEUE.md` giữ nguyên "Chưa có dữ liệu" cho tới khi
  thực sự gọi API.
- Quy tắc fallback (model lỗi/rate-limit → chuyển model dự phòng → tiếp tục)
  áp dụng ở mức vai trò nội bộ: nếu một hướng sửa thất bại sau kiểm thử, đổi
  phương án khác và ghi vào `PROGRESS.md`, không dừng toàn dự án.
