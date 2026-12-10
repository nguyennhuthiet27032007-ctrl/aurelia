# PROJECT_PLAN.md — Kế hoạch dự án Aurelia (bản điều phối)

Nguồn kế hoạch gốc: `BAN_KE_HOACH.md` (Phần 19: lộ trình 0–18). Tài liệu này là
bản theo dõi trạng thái thực tế, không thay thế kế hoạch gốc.

## Ánh xạ giai đoạn → trạng thái thực tế

| Giai đoạn (BAN_KE_HOACH) | Hạng mục | Trạng thái |
|---|---|---|
| 0 | Nghiên cứu blockchain/PQC | Đã có trong `doc/research/` (Draft) |
| 1 | Hoàn thiện specification | Draft đầy đủ trong `doc/`; chưa Approved, chưa audit |
| 2 | Thiết kế kiến trúc C++ | Xong ở mức MVP (11 subsystem, `doc/ARCHITECTURE.md`) |
| 3 | Serialization/primitives | Xong, có fuzz smoke 200k case đã ghi nhận |
| 4 | Crypto + PQ signatures | ML-DSA-65 + SLH-DSA (OpenSSL EVP) xong; side-channel/ktxt độc lập chưa làm |
| 5 | Transaction/UTXO | Xong cho regtest; lock_time cố ý khóa cứng = 0 ở v1 |
| 6 | Consensus/PoW | AUR-DIFF-1 xong; tham số hóa ASERT cuối cùng chưa khóa (cần benchmark + review trước testnet) |
| 7 | Chainstate/storage | LevelDB + undo persistence + kernel undo disconnect + snapshot/pruning tối thiểu xong; còn khung migration đa phiên bản + canonical-chain index cho fork |
| 8 | Mining | CPU solo regtest xong (mining pool ngoài phạm vi); GPU/FPGA/ASIC chưa làm |
| 9 | P2P | Header-first sync + AUTH2 ML-DSA-65 + peer book/gossip query + scoring/deadline xong; gossip tự động/mesh đầy đủ/transport TLS cho P2P chưa làm |
| 10 | Mempool | Xong với giới hạn chống spam (số lượng/bytes) |
| 11 | Wallet | CLI (plaintext regtest + Argon2id/XChaCha20 encrypted), secure prompt Windows/POSIX, backup/restore commands xong; GUI/mobile/hardware wallet ngoài phạm vi |
| 12 | RPC | Observer HTTPS (TLS mặc định, plaintext phải opt-in tường minh), đa luồng, token auth, rate-limit theo endpoint + ban IP xong; CA thật là cấu hình triển khai |
| 13 | Explorer | Trang index + block/tx riêng trên index (observer-only, mức tối thiểu) |
| 14 | Private testnet | Chưa bắt đầu (chờ giai đoạn 7/9 hoàn thiện hơn) |
| 15 | Public testnet | Chưa bắt đầu |
| 16 | Audit + stress test | Internal security review F1–F33 + ASan/UBSan + fuzz smoke xong; coverage-guided fuzzing/TSan bị chặn platform (cần CI Linux); independent audit chưa có (yêu cầu bên thứ ba) |
| 17 | Genesis/mainnet | Bị chặn bởi điều kiện Phần 20 (spec approved, audit, testnet ổn định) |
| 18 | Vận hành | Chưa bắt đầu |

## Nguyên tắc điều phối

- Đặc tả trước, code sau; testnet trước, audit trước mainnet (theo BAN_KE_HOACH).
- Không tuyên bố "public-ready" khi chưa đạt đủ điều kiện Phần 20, gồm cả independent audit.
