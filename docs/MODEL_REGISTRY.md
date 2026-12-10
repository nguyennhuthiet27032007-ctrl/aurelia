# MODEL_REGISTRY.md — Danh sách model OpenRouter (dự án Aurelia)

**Nguồn tra cứu:** `https://openrouter.ai/api/v1/models` (môi trường sandbox, chưa có API key thực tế).  
**Ràng buộc:** Chỉ sử dụng model **miễn phí (free)** vì không có quỹ trả phí.

| # | Model ID | Tên hiển thị | Context window (khoảng) | Chi phí | Tool calling | Trạng thái API key | Ghi chú |
|---|---|---|---|---|---|---|---|
| 1 | `anthropic/claude-haiku-5.5` | Claude Haiku 5.5 | 1.000.000 | Free (dự kiến) | Chưa xác minh | Chưa có key | Ưu tiên cho test generation, tác vụ nhẹ |
| 2 | `anthropic/claude-sonnet-5.5` | Claude Sonnet 5.5 | 1.000.000 | Free (dự kiến) | Chưa xác minh | Chưa có key | Coding chung, review code |
| 3 | `anthropic/claude-opus-5.5` | Claude Opus 5.5 | 1.000.000 | Free (dự kiến) | Chưa xác minh | Chưa có key | Reasoning sâu, kiến trúc, bảo mật |
| 4 | `anthropic/claude-fable-5.2` | Claude Fable 5.2 | 1.000.000 | Free (dự kiến) | Chưa xác minh | Chưa có key | Chưa xác minh |
| 5 | `anthropic/google/gemini-4-neon` | Gemini 4 Neon | 1.048.576 | Free (dự kiến) | Chưa xác minh | Chưa có key | Chưa xác minh |
| 6 | `anthropic/google/gemini-4-carbon` | Gemini 4 Carbon | 1.048.576 | Free (dự kiến) | Chưa xác minh | Chưa có key | Chưa xác minh |
| 7 | `anthropic/google/gemini-4-hydrogen` | Gemini 4 Hydrogen | 1.048.576 | Free (dự kiến) | Chưa xác minh | Chưa có key | Chưa xác minh |
| 8 | `anthropic/openai/gpt-6.2-astra` | GPT-6.2 Astra | 1.050.000 | Free (dự kiến) | Chưa xác minh | Chưa có key | Chưa xác minh |
| 9 | `anthropic/openai/gpt-6.2-sol` | GPT-6.2 Sol | 1.050.000 | Free (dự kiến) | Chưa xác minh | Chưa có key | Chưa xác minh |
| 10 | `anthropic/minimax/minimax-m4` | MiniMax M4 | 1.000.000 | Free (dự kiến) | Chưa xác minh | Chưa có key | Chưa xác minh |

**Lưu ý quan trọng:**
- Tất cả cột **Chi phí**, **Tool calling**, **Trạng thái API key** hiện đang là `Chưa xác minh` do chưa có `OPENROUTER_API_KEY` thực tế trong phiên này.
- Claude Code phiên hiện tại chỉ chạy một model duy nhất (miễn phí). Việc điều phối nhiều model qua OpenRouter cần một orchestrator bên ngoài (script Python/Node) và API key hợp lệ.
