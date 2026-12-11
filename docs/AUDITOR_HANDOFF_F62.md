# AUDITOR_HANDOFF_F62.md — Hồ sơ bàn giao independent security audit (F62)

**Status: PREPARED, NOT AUDITED.** Tài liệu này chuẩn bị bằng chứng và phạm
vi cho một đợt independent security audit. Nó **không** tuyên bố đợt audit
nào đã hoàn thành; chưa có báo cáo audit độc lập nào tồn tại cho dự án.
Base commit: `c1b471c` ("docs: record F61 CI run and refresh Linux RC hash"),
nhánh F62: `f62-external-validation`.

## 1. Bản đồ tài liệu (single source of truth)

Mỗi yêu cầu của handoff được trỏ tới đúng một spec sẵn có trong repo — F62
không sao chép nội dung spec, chỉ lập chỉ mục và bổ sung các mục còn thiếu
(attack surface inventory, security assumptions, mandatory checklist §5).

| Hạng mục auditor cần | Spec | Code chính |
|---|---|---|
| Kiến trúc tổng thể | `doc/ARCHITECTURE.md` | `src/{util,crypto,primitives,script,consensus,coins,kernel,mempool,mining,net,rpc,wallet,node}` |
| Consensus specification | `doc/CONSENSUS.md` | `src/consensus/`, `src/kernel/` |
| Transaction validation | `doc/TRANSACTION_SPEC.md` | `src/consensus/validation.cpp`, `src/primitives/` |
| Block validation | `doc/BLOCK_SPEC.md` | `src/consensus/validation.cpp`, `src/kernel/chainstate.cpp` |
| PoW & difficulty adjustment | `doc/CONSENSUS.md` mục Difficulty (AUR-DIFF-1), `doc/MINING.md` | `src/consensus/chainwork.cpp`, `src/mining/miner.cpp` |
| Emission & supply invariants | `doc/ECONOMICS.md` | `src/consensus/subsidy.cpp` |
| P2P protocol | `doc/NETWORK_SPEC.md` | `src/net/protocol.{h,cpp}`, `src/net/net.cpp`, wiring trong `src/main.cpp` |
| AUTH2 & ML-DSA-65 | `doc/NETWORK_SPEC.md` (AUTH2), envelope `doc/CRYPTOGRAPHY.md`, `doc/POST_QUANTUM.md` | `src/net/`, `src/crypto/ml_dsa.*`, vendored `src/crypto/third_party/dilithium/ref/` |
| Wallet & key management | `doc/WALLET.md` | `src/wallet/` (store + encrypted `AURENC1`) |
| Storage, UTXO, undo, reorganization | `doc/DATABASE.md` | `src/node/blockstorage.*`, `src/kernel/chainstate.cpp`, `src/coins/` |
| MMR, SMT, snapshot, witness | `docs/STATE_ARCHITECTURE_F55.md`, mục F54–F56 của `docs/TEST_REPORT.md` | `src/coins/utxo_accumulator.*`, `src/coins/sparse_merkle.*`, `src/node/snapshot_manifest.*`, witness trong `src/main.cpp` |
| RPC security | `doc/RPC.md` | `src/rpc/server.cpp` |
| Threat model | `doc/THREAT_MODEL.md`, `docs/SECURITY_REVIEW.md` mục 3 | toàn cây `src/` |
| Attack surface inventory | **§3 dưới đây (F62)** |  |
| Security assumptions | **§4 dưới đây (F62)** |  |
| Lỗi phát hiện & sửa F57–F61 | `docs/TEST_REPORT.md` mục F57, F58–F60, F61; `docs/SECURITY_REVIEW.md` | git log `4f07b18`, `c113897`, `c8cb9a2`, `6191b3f`, `6b52ec5`, `066349f`, `f32697a` |
| Test evidence & CI references | `docs/TEST_REPORT.md`, §6 dưới đây | `.github/workflows/ci.yml` |

## 2. Tóm tắt kiến trúc (để auditor định hướng)

Node C++20 đơn nhất (`aurelia`): chainstate trong RAM giữ tip view + undo
per-entry; LevelDB lưu block/hash-index/tx-index/address-index/undo/count
trong **một WriteBatch sync duy nhất** cho append/snapshot/prune (atomic
trước crash — kiểm chứng F57/F58). Consensus: SHA3-512 PoW trên target
512-bit big-endian, retarget nguyên AUR-DIFF-1 mỗi 2016 block, clamp
observed về [span/4, span·4] và target về [min_target, pow_limit], chain
selection theo chainwork (`work = (2^512−1)/target`), tie giữ tip cũ.
Emission bậc hai liên tục `C(h)=⌊S·h·(2N−h+1)/(N(N+1))⌋`, S=5·10¹⁵, N=52.596.000,
100% thưởng cho miner (không treasury). Ký ML-DSA-65 (pq-crystals reference
đã vá seeded-keygen) + SLH-DSA qua OpenSSL EVP; Ed25519-legacy chỉ regtest.
P2P: HELLO v7 (genesis-aware + compact + gossip), AUTH2 handshake ML-DSA
bắt buộc từ v2 với tofu/strict pinning và transcript binding qua genesis
hash hai phía; peer scoring + ban có chọn lọc; trần 10.000 response
`kGetData`/kết nối (F59). RPC observer-only: TLS mặc định bắt buộc, bearer
token constant-time, rate-limit theo lớp endpoint, trần 64 handler đồng thời.

## 3. Attack surface inventory (F62)

| Bề mặt | Entry points | Kiểm soát hiện có | Trạng thái |
|---|---|---|---|
| P2P envelope/framing | `src/net/protocol.cpp` decode, message-size & length-field | trần kích thước, từ chối length nói dối (test F57) | fuzzed (CI libFuzzer 120s + standalone 200k vòng) |
| AUTH2 handshake | `src/main.cpp` serve/sync/push, identity/trust files | ML-DSA-65 signed challenge, tofu/strict, **mutex trust/identity (F61)**, deny-list theo pubkey | VERIFIED cục bộ; bootstrap tofu lần đầu là rủi ro đã biết |
| Block/tx relay & sync | header-first sync, compact blocks, `kInv`/`kGetData` | trần tx_count/inventory, trần 10.000 `kGetData` response (F59), orphan persist | VERIFIED qua integration smoke + soak epilogue |
| PoW/retarget | `next_target_for_height`, `retarget_target` | BigUInt nguyên, clamp hai phía, min_target floor | unit vector độc lập; chưa chạy hashrate thật dài hạn |
| Mempool | `src/mempool/txmempool.cpp` | cap 10.000 tx/256 MiB, chặn duplicate/null input | VERIFIED |
| RPC HTTP | `src/rpc/server.cpp` | TLS default, token constant-time, header deadline 10s, burst buckets → 429, ban 60s, digits-only height | VERIFIED; ghi chú: chưa có reverse-proxy/allowlist cho RPC công khai |
| Wallet store | `src/wallet/store.*` | `AURENC1` Argon2id+XChaCha20-Poly1305, kiểm tra đúng cỡ khóa theo thuật toán khi load (F61), mật khẩu không qua argv | VERIFIED; plaintext `new` chỉ regtest |
| Storage ghi | LevelDB WriteBatch, `write_file_atomic` (.tmp→fsync→.bak→rename→fsync dir) | rollback tip RAM khi persist fail (F58), adopt-or-rebuild MMR/SMT | crash campaign 12/12 PASS (F58) |
| Snapshot/manifest parse | `snapshot_manifest.*`, SMT proof decode | version tường minh (từ chối v2/trộm), checksum, đối chiếu mọi trường với trạng thái sống | adversarial tests F57 PASS |
| CLI input | `src/main.cpp` | chain_id lạ bị từ chối (không fallback mainnet — F49), `--network` tên lạ bị từ chối trước khi chạm storage | VERIFIED |
| Supply chain build | `.deps/` (OpenSSL tĩnh, LevelDB, libsodium vendored), pq-crystals vendored | reproducibility check trong CI (cmp hai build sạch), SHA256SUMS | xem `docs/RELEASE_ENGINEERING_F62.md` |

## 4. Security assumptions (auditor cần kiểm chứng/giả định lại)

1. **SHA3-512 / SHA3-256** kháng tiền ảnh & va chạm ở mức thiết kế; PoW dựa
   trên tính kháng tiền ảnh một phần này.
2. **ML-DSA-65** (FIPS 204) đúng chuẩn; implementation vendored là
   pq-crystals reference + patch `aurelia-seeded-keygen.patch` — auditor
   cần rà patch này và đường seeded-keygen.
3. **libsodium/OpenSSL** cung cấp primitive đúng (Argon2id, XChaCha20-
   Poly1305, TLS, SLH-DSA EVP); môi trường build hiện tại chưa pinned
   bằng khóa nhà cung cấp (supply-chain residual, xem `DEPENDENCY_MANIFEST`
   trong RELEASE_CANDIDATE_F61/F62).
4. **LevelDB** cung cấp atomicity của WriteBatch trên máy đơn; không giả
   định chống lại kẻ tấn công có quyền ghi đĩa tùy ý.
5. **Đồng hồ hệ thống** của node đủ đúng cho rule future-timestamp
   (`now` thật từ F4 fix) và MTP.
6. **Trust bootstrap**: kết nối đầu tiên tới seed ở chế độ `tofu` tin khóa
   được trình diện lần đầu — đây là giả định yếu đã biết, giảm thiểu bằng
   `strict` + pin out-of-band cho seed công khai.
7. Node identity secret hiện lưu **plaintext file** (regtest-grade) — giả
   định file được OS bảo vệ quyền truy cập; production cần key protection
   ở tầng OS (đã ghi nhận trong `AUDIT_PACKAGE.md`).
8. Không có giả định về tính kinh tế: hashrate testnet thấp ⇒ reorg sâu
   là khả thi với miner chi phối; chấp nhận cho testnet, không chấp nhận
   cho mainnet mà không đánh giá lại.

## 5. Danh sách kiểm tra BẮT BUỘC cho auditor (10 mục)

1. **Consensus edge cases & retarget boundary** — `chainwork.cpp` (`retarget_target`,
   `clamp_target`, `biguint_to_target` saturate), `validation.cpp`; kiểm tra
   h % 2016 == 0, anchor time ≥ tip time, span tràn, target 0.
2. **Chainwork & chain selection** — tie-break giữ tip cũ, `work_for_target`
   với target=0/max, entry chainwork cộng dồn qua reorg.
3. **Deep reorganization & `validate_block` fast-path equivalence** —
   overlay phase + no-copy tip fast path (F53, `10f84d4`, `1d86ae3`): đường
   nhanh phải cho verdict giống đường đầy đủ trên mọi input; reorg qua
   snapshot horizon.
4. **AUTH2 transcript binding & tofu bootstrap** — hai genesis hash trong
   transcript (HELLO + AUTH2), version downgrade, pin file ghi đồng thời
   (mutex F61), strict mode từ chối im lặng.
5. **ML-DSA verification & signature cache** — kiểm tra cỡ khóa/chữ ký
   trước khi gọi thư viện, exact-size guard trước khi key cache (`91b82d8`),
   cache poisoning qua txid trùng.
6. **Wallet serialization & key validation** — load từ chối pubkey cắt ngắn
   (F61), `AURENC1` KDF tham số, file v-next/version lạ, password qua stdin.
7. **Trust/identity concurrency** — tofu pin race, identity create race
   (F61 mutex), deny-list theo pubkey, peer book persist.
8. **Snapshot, pruning, MMR/SMT crash consistency** — adopt-or-rebuild,
   `.bak` fallback, spent-completeness sau prune, manifest checksum chỉ
   chống hỏng chứ không chống giả mạo (F55–F58 tests).
9. **P2P parser fuzzing** — mọi decoder trong `protocol.cpp` + compact/
   inventory/blocktx/SMT-proof/manifest (harness `fuzz/`, mở rộng F57);
   chạy libFuzzer lâu hơn 120s đề xuất.
10. **RPC authentication & resource limits** — TLS-default, token compare,
    rate-limit/ban, 64-handler cap, header deadline, digits-only routes;
    cả đường plaintext dev-env không thể kích hoạt nhầm ở production.

## 6. Test evidence & CI references (tại thời điểm F62)

- Unit: **3508 checks PASS** sau F61 (`docs/TEST_REPORT.md` mục F61).
- Linux CI F61: run **48679105196 SUCCESS cả hai job** (release + fuzz-tsan
  gồm ASan/UBSan, libFuzzer 120s, TSan) —
  https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48679105196
- Lịch sử CI xanh: 48577417755 (F49), 48583611607 (F50), 48592120731 (F52),
  48596994527 (F53), 48602385299 (F54), 48608110964 (F55), 48612216806
  (F56), 48620450521/48620550497 (F57), 48676440085 (F58–F60), 48679105196 (F61).
- Soak: 600s (F57, epilogue hội tụ PASS), 900s (F58–F60, 4 storage cùng
  height 459/tip/digest sau epilogue tự động).
- **F65 consensus-upgrade review (2026-12-11):** compatibility of F64-01
  proven for reference-miner history across retarget boundaries (unit
  fixtures + live two-binary cross-version smoke, digests equal both
  directions); **snapshot-anchor divergence found (F65-01)**: a
  snapshot-seeded node whose retarget anchor is below the snapshot falls
  back to the parent target and permanently disagrees with a full node at
  the boundary — owner decision pending (retain headers / fail closed /
  resync rule). Full analysis: `docs/CONSENSUS_UPGRADE_REVIEW_F65.md`.
  F64-01 is a consensus tightening, not a plain bug fix; recommended
  merge before any testnet genesis freeze. Auditor priority: re-derive
  the §4 equivalence/divergence boundary independently.
- Reproducibility: Windows rebuild độc lập tại F62 cho SHA256 trùng khớp
  `9ca1df9d…` (xem `docs/RELEASE_CANDIDATE_F62.md`).
- **F63 pre-merge review (2026-12-11):** rà soát đối kháng toàn bộ diff
  F62 (`c1b471c..03fb2d7`) tập trung vào scripts; các lỗi sau đã sửa trong
  nhánh và có regression chạy trong CI job `linux-release`: genesis tool
  thiếu kiểm tra range/kiểu (port >65535, tràn uint32/64, JSON không phải
  object, approvals không phải object), freeze ghi đè manifest cũ và
  thiếu launch-gate seed/checkpoint; backup/restore ghi đè sibling file
  đã tồn tại, thiếu chặn symlink/containment sau resolve; faucet không mở
  được ví mã hóa như tài liệu tuyên bố (đã thêm `--password-stdin` khớp
  layout CLI thật); ký GPG chấp nhận key ID ngắn (nay bắt buộc full
  fingerprint); `verify_release` không cảnh báo file executable ngoài
  SHA256SUMS; systemd template dùng cú pháp biến shell `${VAR:-default}`
  mà systemd không hỗ trợ (nay là literal theo node); và
  `ops/seed-node.env.example` chưa từng được commit vì bị `.gitignore`
  pattern `*seed*` nuốt mất từ F61 — file chỉ tồn tại ở máy local, mọi
  fresh clone/CI đều thiếu và bootstrap fail (đã thêm negation tường
  minh + commit template, regression bắt buộc này chạy trong CI). Chi tiết quyết
  định chờ chủ sở hữu: `docs/OWNER_DECISIONS_F63.md`.

## 7. Khu vực ưu tiên (ngoài checklist bắt buộc)

- Patch seeded-keygen ML-DSA và toàn bộ `third_party/dilithium/ref`.
- `validate_block` fast-path vs full-path equivalence fuzz có chủ đích.
- Canonical height index sau prune (append-order fallback, fork sâu).
- Identity key at-rest protection cho production.
- RPC công khai: tách read/write + reverse proxy (chưa triển khai).

## 8. Điều kiện bàn giao (checklist cũ, giữ nguyên hiệu lực)

- [ ] Đóng băng commit; ghi `git rev-parse HEAD` + trạng thái working tree.
- [ ] Tag snapshot nguồn chính xác (kèm ghi chú provenance `.deps`).
- [ ] Cung cấp package này + `BAN_KE_HOACH.md` + `doc/` + `docs/`.
- [ ] Cung cấp hướng dẫn build từng nền tảng (README + CI workflow).
- [ ] Thỏa thuận phạm vi, định nghĩa mức độ nghiêm trọng, quy trình công bố
      bằng văn bản trước khi auditor bắt đầu.
