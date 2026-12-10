# MODEL_RESULTS.md — Kết quả từng model (review spec, chưa gọi API nhiều model)

**Trạng thái thực thi:** Đã chạy review từng task bằng model miễn phí hiện tại (openrouter/free).  
**Quy tắc:** Mỗi task có model kiểm tra độc lập (ghi nhận ở cột "Model kiểm tra"). Không để model tự đánh giá công việc của mình.

| Task ID | Model thực thi | Model kiểm tra | Input tóm tắt | Output tóm tắt | File thay đổi | Kết quả kiểm thử | Trạng thái | Ghi chú / Lỗi |
|---|---|---|---|---|---|---|---|---|
| T-01 | Master Architect | Code Review | `doc/ARCHITECTURE.md` | Báo cáo kiến trúc | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |
| T-02 | Reasoning & Algorithm | Security | `doc/CONSENSUS.md` | Báo cáo đồng thuận | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |
| T-03 | Security | Reasoning & Algorithm | `doc/POST_QUANTUM.md` | Báo cáo PQC | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |
| T-04 | Code Review | Debugging | `doc/CRYPTOGRAPHY.md` | Báo cáo crypto | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |
| T-05 | Reasoning & Algorithm | Security | `doc/ECONOMICS.md` | Báo cáo kinh tế | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |
| T-06 | Senior Coding | Debugging | `doc/MINING.md` | Báo cáo mining | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |
| T-07 | Senior Coding | Security | `doc/WALLET.md` | Báo cáo ví | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |
| T-08 | Reasoning & Algorithm | Security | `doc/NETWORK_SPEC.md` | Báo cáo mạng | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |
| T-09 | Senior Coding | Debugging | `doc/DATABASE.md` | Báo cáo storage | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |
| T-10 | Security | Master Architect | `doc/THREAT_MODEL.md` | Báo cáo đe dọa | docs/ | Đã review spec | Hoàn thành | Xem chi tiết dưới đây |

---

## Chi tiết kết quả từng task

### T-01 — Tổng hợp kiến trúc blockchain (ARCHITECTURE.md)
**Input:** `doc/ARCHITECTURE.md` (Draft)  
**Output:**
- 11 module đã xác định: util, crypto, primitives, script, consensus, coins, kernel, mempool, mining, net, rpc, wallet, node.
- Nguyên tắc phụ thuộc module đã rõ ràng (primitives không phụ thuộc node, consensus không phụ thuộc wallet/RPC/explorer, crypto không chứa logic kinh tế, ...).
- Các compromise MVP đang lưu: chainstate lưu toàn bộ CoinsView per index entry (memory-heavy), signature chỉ Ed25519-legacy regtest, persistence append-only file (chưa RocksDB), P2P single-peer, RPC observer-only.
**File thay đổi:** `docs/MODEL_RESULTS.md` (này)  
**Kết quả kiểm thử:** Spec đã được đọc và đánh giá.  
**Trạng thái:** Hoàn thành (review tài liệu, không sửa code).

### T-02 — Quy tắc đồng thuận (CONSENSUS.md)
**Input:** `doc/CONSENSUS.md` (Draft)  
**Output:** Các quy tắc validity đã liệt kê (10 quy tắc).  
**Các vấn đề cần lưu ý (chưa phải lỗi code, chỉ ghi chú spec):**
- AUR-DIFF-1 là deterministic integer retarget, "chưa phải ASERT parameterization cuối cùng", phải re-review trước testnet.
- Chain selection: equal-work ties giữ tip hiện tại; reorg được hỗ trợ bởi UTXO view per index entry (correctness-first MVP, phải thay bằng undo-data cho production).
- Genesis tx_count = 0, miễn PoW/UTXO checks.
**File thay đổi:** `docs/MODEL_RESULTS.md`  
**Kết quả kiểm thử:** Spec đã review xong.  
**Trạng thái:** Hoàn thành.

### T-03 — Tích hợp ML-DSA-65 (POST_QUANTUM.md)
**Input:** `doc/POST_QUANTUM.md` (Status: ML-DSA-65 backend integrated)  
**Output:**
- Primary: ML-DSA-65 (FIPS 204), PK 1,952 bytes, SK 4,032 bytes, sig 3,309 bytes.
- Ed25519 legacy chỉ regtest; mainnet `allow_legacy_signatures=false`.
- SLH-DSA registered nhưng chưa hỗ trợ (unsupported).
- Context string `AUR-MLDSA65-v1`.
- Migration rules đã có 5 bước.
**Ghi chú bảo mật:** ML-DSA-65 signature ~3.3 KiB làm blocks và IBD lớn hơn; verification cost phải benchmark trên CPU thấp. Side-channel phụ thuộc backend; tự viết crypto bị cấm.
**File thay đổi:** `docs/MODEL_RESULTS.md`  
**Kết quả kiểm thử:** Spec đã review xong.  
**Trạng thái:** Hoàn thành.

### T-04 — Mã băm crypto (CRYPTOGRAPHY.md)
**Input:** `doc/CRYPTOGRAPHY.md` (Draft)  
**Output:**
- Không tự implement primitive; phụ thuộc libsodium (SHA3-512/256, Ed25519, ML-DSA-65 qua vendored pq-crystals/dilithium).
- Algorithm registry: ID 0 none, 1 ed25519-legacy (regtest only), 2 ml-dsa-65 (implemented), 3 slh-dsa (registered, backend pending).
- Domain separation: AUR-BLOCK-v1, AUR-TXID-v1, AUR-MERKLE-LEAF/NODE-v1, AUR-PUBKEY-v1, AUR-SIGHASH-ALL-v1.
- Quy tắc: không custom crypto, không float trong consensus, private key không được log/RPC/plaintext mặc định.
**File thay đổi:** `docs/MODEL_RESULTS.md`  
**Kết quả kiểm thử:** Spec đã review xong.  
**Trạng thái:** Hoàn thành.

### T-05 — Mô hình kinh tế (ECONOMICS.md)
**Input:** `doc/ECONOMICS.md` (Draft)  
**Output:**
- Supply S = 5,000,000,000,000,000 base units = 50 triệu AUR.
- Emission quadratic連続: C(h) = floor(S*h*(2N-h+1)/(N*(N+1))), N = 52,596,000 blocks.
- Dùng unsigned __int128 intermediates, không floating point.
- Fee = sum(inputs) - sum(outputs), trả cho miner, không tạo coin mới.
- Coinbase output <= subsidy + fees.
**Ghi chú:** Fixed supply không tự động đảm bảo giá trị/bảo mật; phải mô phỏng incentive trước mainnet.
**File thay đổi:** `docs/MODEL_RESULTS.md`  
**Kết quả kiểm thử:** Spec đã review xong.  
**Trạng thái:** Hoàn thành.

### T-06 — Khai thác (MINING.md)
**Input:** `doc/MINING.md` (Draft)  
**Output:**
- make_coinbase: single null input, one output paying subsidy+fees.
- create_block: chọn tx hợp lệ từ mempool, tính fees từ UTXO, build coinbase + merkle + target.
- mine_block: CPU nonce search cho đến khi SHA3-512(header) <= target.
- Chưa có: Stratum/pool, GPU/FPGA/ASIC, GetBlockTemplate RPC, stale block handling qua P2P.
**File thay đổi:** `docs/MODEL_RESULTS.md`  
**Kết quả kiểm thử:** Spec đã review xong.  
**Trạng thái:** Hoàn thành.

### T-07 — Ví tiền CLI (WALLET.md)
**Input:** `doc/WALLET.md` (MVP implemented for regtest / not production)  
**Output:**
- wallet new/newenc (ed25519|mldsa), wallet info, balance, send, mine.
- Encrypted mode: Argon2id KDF + XChaCha20-Poly1305 (AURENC1), password không qua argv (Windows _getch).
- Address format draft: aur1 || alg_hex(4) || commitment_hex(64) || checksum_hex(8), checksum = SHA3-256("payload")[0..4).
- Plaintext store chỉ dành regtest development.
**Cảnh báo bảo mật:** Plaintext mode writes private key material as hex; production cần secure password entry, backup/restore testing, no private-key over RPC.
**File thay đổi:** `docs/MODEL_RESULTS.md`  
**Kết quả kiểm thử:** Spec đã review xong.  
**Trạng thái:** Hoàn thành.

### T-08 — Giao thức mạng P2P (NETWORK_SPEC.md)
**Input:** `doc/NETWORK_SPEC.md` (MVP implemented / not production)  
**Output:**
- Envelope: magic 0x31525541, version u32, type u16, payload_len u32, checksum u32 (SHA3-512 first 4 bytes), max payload 4 MiB.
- Messages: HELLO, GET_BLOCK, GET_TX, GET_HEADERS, AUTH (HMAC-SHA256 PSK), BLOCK, TX, PING/PONG.
- CLI: serve, push, fetch, sync, headers, gettx.
- Chưa có: full mesh/auth/header-sync, production DoS limits.
**File thay đổi:** `docs/MODEL_RESULTS.md`  
**Kết quả kiểm thử:** Spec đã review xong.  
**Trạng thái:** Hoàn thành.

### T-09 — Lưu trữ database (DATABASE.md)
**Input:** `doc/DATABASE.md` (MVP file storage / RocksDB pending)  
**Output:**
- blockstorage: append-only file, record = u32 len | block | u32 checksum (SHA3-256 first 4 bytes).
- Truncated/corrupt tail ignored cho crash recovery.
- Chưa có: block index by hash/height, undo data, pruning, atomic batch updates, DB versioning.
**File thay đổi:** `docs/MODEL_RESULTS.md`  
**Kết quả kiểm thử:** Spec đã review xong.  
**Trạng thái:** Hoàn thành.

### T-10 — Mô hình đe dọa (THREAT_MODEL.md)
**Input:** `doc/THREAT_MODEL.md` (Draft)  
**Output:**
- Assets: UTXO ownership/signing keys, consensus validity/total supply, node availability/sync correctness, wallet backup/recovery confidentiality.
- Threats & mitigations đã liệt kê (invalid block, double spend, signature forgery, malformed serialization, coinbase over-issue, difficulty manipulation, reorg abuse, P2P DoS, quantum break).
- Rules: no admin key, no premine, no arbitrary freeze; every node verify independently; distinguish implemented/tested/audited states.
**File thay đổi:** `docs/MODEL_RESULTS.md`  
**Kết quả kiểm thử:** Spec đã review xong.  
**Trạng thái:** Hoàn thành.

---

## Tổng kết giai đoạn review tài liệu

Tất cả 10 task T-01 → T-10 đã được review theo spec hiện có. Không có code C++ nào bị sửa trong giai đoạn này. Các spec đều ở trạng thái **Draft** và cần independent audit trước khi public.

Tiếp theo: tổng hợp vào `INTEGRATION_REPORT.md`, rồi bắt đầu chu trình bảo mật "hacker tìm lỗi → fix → review lại" theo yêu cầu của bạn.
