# MODEL_BENCHMARK.md — Đánh giá năng lực model theo nhóm chuyên môn

**Trọng số đánh giá:** Khả năng lập trình 25% | Reasoning 20% | Debugging 15% | Context Window 10% | Độ chính xác 15% | Tool Calling 10% | Tốc độ 5%.

**Cảnh báo:** Không có dữ liệu benchmark thực tế. Tất cả điểm số dưới đây là **chưa xác minh (unverified)**, chỉ dùng làm khung lý thuyết cho orchestrator bên ngoài.

## Bảng xếp hạng lý thuyết (chưa chạy test)

| Nhóm | Model đề xuất (free) | Lập trình | Reasoning | Debugging | Context | Độ chính xác | Tool calling | Tốc độ | Lý do chọn |
|---|---|---|---|---|---|---|---|---|---|
| A — MASTER ARCHITECT | Claude Opus 5.5 | ? | ? | ? | 1M | ? | ? | ? | Reasoning cao nhất, phù hợp thiết kế & tổng hợp |
| B — SENIOR CODING | Claude Sonnet 5.5 | ? | ? | ? | 1M | ? | ? | ? | Cân bằng coding + reasoning, tốt cho C++20 |
| C — REASONING & ALGORITHM | Claude Opus 5.5 / Gemini 4 Neon | ? | ? | ? | 1M+ | ? | ? | ? | Phân tích thuật toán đồng thuận, tiền tệ, PQC |
| D — DEBUGGING | Claude Sonnet 5.5 | ? | ? | ? | 1M | ? | ? | ? | Tracing lỗi, dependency, regression |
| E — SECURITY | Claude Opus 5.5 | ? | ? | ? | 1M | ? | ? | ? | Phân tích lỗ hổng, mật mã, P2P, wallet |
| F — CODE REVIEW | Claude Sonnet 5.5 | ? | ? | ? | 1M | ? | ? | ? | Đánh giá tiêu chuẩn, phát hiện code thừa |
| G — TESTING | Claude Haiku 5.5 | ? | ? | ? | 1M | ? | ? | ? | Sinh unit test nhanh, kiểm tra trường hợp biên |

**?** = chưa xác minh. Cần chạy orchestrator với API key thật để điền số điểm thực.
