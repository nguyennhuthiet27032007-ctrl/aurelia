# TASK_QUEUE.md — Hàng đợi nhiệm vụ dự án Aurelia

**Nguyên tắc:** Mỗi task có ID, model phụ trách, model kiểm tra, input, output, file thay đổi, kết quả kiểm thử, trạng thái, chi phí/lượt gọi (trống vì chưa có API key).

| Task ID | Model phụ trách | Model kiểm tra | Input | Output | File thay đổi | Kết quả kiểm thử | Trạng thái | Chi phí/lượt gọi |
|---|---|---|---|---|---|---|---|---|
| T-01 | Master Architect | Code Review | `doc/ARCHITECTURE.md` | Báo cáo kiến trúc | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |
| T-02 | Reasoning & Algorithm | Security | `doc/CONSENSUS.md` | Báo cáo đồng thuận | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |
| T-03 | Security | Reasoning & Algorithm | `doc/POST_QUANTUM.md` | Báo cáo PQC | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |
| T-04 | Code Review | Debugging | `doc/CRYPTOGRAPHY.md` | Báo cáo crypto | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |
| T-05 | Reasoning & Algorithm | Security | `doc/ECONOMICS.md` | Báo cáo kinh tế | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |
| T-06 | Senior Coding | Debugging | `doc/MINING.md` | Báo cáo mining | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |
| T-07 | Senior Coding | Security | `doc/WALLET.md` | Báo cáo ví | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |
| T-08 | Reasoning & Algorithm | Security | `doc/NETWORK_SPEC.md` | Báo cáo mạng | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |
| T-09 | Senior Coding | Debugging | `doc/DATABASE.md` | Báo cáo storage | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |
| T-10 | Security | Master Architect | `doc/THREAT_MODEL.md` | Báo cáo đe dọa | docs/ | Chưa chạy | Chờ | Chưa có dữ liệu |

**Quy trình xử lý mỗi task:**
1. Master Architect phân tích nhiệm vụ.
2. Chọn model phù hợp nhất (theo MODEL_ASSIGNMENTS.md).
3. Gửi context cần thiết (chỉ file liên quan, không toàn bộ source).
4. Model thực hiện, trả về kết quả + danh sách file thay đổi.
5. Code Reviewer / Security kiểm tra độc lập.
6. Master Architect tổng hợp và quyết định tích hợp.

## Cập nhật trạng thái (phiên tự chủ)

- T-01 → T-10 (review spec): **Hoàn thành** — kết quả chi tiết trong
  `MODEL_RESULTS.md` và `INTEGRATION_REPORT.md`. Bảng phía trên giữ nguyên
  trạng thái lịch sử lúc lập kế hoạch.
- T-11 Triển khai đợt security fix F1–F19: **Hoàn thành** (`SECURITY_REVIEW.md`).
- T-12 Chuyển storage sang LevelDB: **Hoàn thành** (F18).
- T-13 DB format versioning (`meta/version`): **Hoàn thành** (F20).
- T-14 RPC rate limiting + giới hạn 64 handler: **Hoàn thành** (F21).
- T-15 Undo data + UTXO persistence trên LevelDB: **Hoàn thành** — undo record
  ghi nguyên tử cùng block (F22) và kernel đã chuyển sang undo-based
  disconnect: `Entry` chỉ giữ danh sách coins đã chi tiêu, `ChainState` chỉ
  giữ UTXO view của tip; parent view của side-branch được dựng bằng cách
  disconnect về common ancestor rồi re-apply, khôi phục nguyên trạng khi
  block không thắng chainwork (F26, toàn bộ test reorg hiện có PASS).
- T-16 Pruning + snapshot: **Hoàn thành ở mức tối thiểu an toàn** — UTXO
  snapshot (tip header + chainwork + toàn bộ UTXO) vào LevelDB, chỉ prune
  được xuống dưới snapshot height (guard chặt), restart seed từ snapshot rồi
  replay phần còn lại; snapshot tự động mỗi 1000 block khi persist (F23).
  Chưa có: pruning tự động theo chính sách/vòng đời, snapshot nén.
- T-17 P2P header-sync/IBD + peer discovery + auth mạnh hơn PSK plaintext:
  **Đã xong header-first sync + AUTH binding** — `sync_from_peer` tải và
  validate headers theo batch ≤2000 trước khi tải block bodies; AUTH challenge
  cột thêm tip hash của cả hai đầu (chống replay chéo trạng thái chain); seed
  peers qua env `AURELIA_SEED_PEERS` (F23). Peer book lưu đĩa
  (`<storage>.peers`) + re-sync định kỳ 15s đã xong (F27, smoke 3 node hội tụ
  height=5). AUTH2 ML-DSA-65 signed handshake (tofu/strict) và gossip
  query/response lan truyền peer book đã xong (F30/F31, smoke mesh 3 node:
  C học được A qua B). Chưa xong: gossip discovery tự động không cần query
  chủ động, quản lý mesh đầy đủ, loại bỏ đường PSK legacy.
- T-18 RPC TLS + rate-limit nâng cao: **Hoàn thành** — TLS mặc định (từ chối
  plaintext nếu không có cert và không opt-in tường minh), self-signed cho
  regtest/dev, CA thật chỉ đổi env khi production; rate-limit riêng theo
  endpoint + tạm ban IP vi phạm (F24/F25, có unit test + smoke test).
- T-19 Private testnet (BAN_KE_HOACH Phần 14): **Smoke cục bộ đã chạy** (3 node:
  A phát hành qua push, B serve với seed=A tự hội tụ qua re-sync định kỳ, C sync
  đạt height=5 — F27). Testnet dài hạn nhiều operator thật vẫn chưa tổ chức.
- T-20 Independent audit: **Bị chặn** — cần bên thứ ba độc lập, không thể tự làm.
- T-21 Transaction index cho `find_transaction`: **Hoàn thành** — index
  txid→append-index trong LevelDB ghi nguyên tử cùng block; RPC tra cứu O(1),
  fallback quét toàn bộ chỉ cho DB cũ; kèm sửa height lệch khi đã prune (F28).
- T-22 Graceful shutdown cho `cmd_serve`: **Hoàn thành** — chờ peer threads
  drain (giới hạn 65 giây) thay vì thoát giữa chừng (F29).
- T-23 Coverage-guided fuzzing: **PARTIAL (platform-blocked)** — xem T-23 ở trên.
- T-25 Loại bỏ PSK legacy: **Hoàn thành** — AUTH2 là đường handshake duy nhất,
  mặc định tofu với identity tự sinh (F32).
- T-26 Per-IP inbound cap (8 kết nối/IP) cho `cmd_serve`: **Hoàn thành** (F33).
- T-27 Automatic pruning theo snapshot: **Hoàn thành mức tối thiểu** — prune
  xuống height-1000 mỗi mốc snapshot 1000 block (F33).
- T-28 Full explorer trên index: **Hoàn thành mức tối thiểu** — trang index có
  recent blocks + lookup, trang block/tx riêng qua tx/block index (F33).
- T-29 Consensus vectors + benchmark: **Hoàn thành phần đầu** — vector
  difficulty suy ra độc lập từ công thức spec (unit test), benchmark
  retarget/hash đo được; quyết định ASERT vs AUR-DIFF-1: giữ AUR-DIFF-1 cho
  testnet (đã triển khai + test), xem lại sau khi có dữ liệu hashrate thật.
- T-30 Adversarial/crash smokes: **Hoàn thành phần đầu** — kill -9 restart
  khôi phục height=5, garbage+flood probe server vẫn sống và sync đúng,
  explorer 200/200/200 (F33).
- T-31 Thu hẹp phạm vi (coin độc lập kiểu Bitcoin): **Hoàn thành** — khảo sát
  toàn bộ `src/` không có implementation ngoài phạm vi (chỉ false-positive
  theo tên biến/index); đã loại khỏi roadmap/tài liệu: GUI/mobile/hardware
  wallet, mining pool protocol, light client, payment channels, atomic swaps,
  multisig (kể cả PQ), smart contract, cùng mọi bề mặt DeFi/sàn giao dịch.
  Giữ nguyên toàn bộ core đã liệt kê trong chỉ thị phạm vi.
- T-32 Reproducible builds: **Hoàn thành trên máy này** — prefix-map +
  `SOURCE_DATE_EPOCH`, hai build sạch ở hai thư mục khác nhau cho SHA256
  trùng khớp tuyệt đối của `aurelia.exe`; ký release vẫn cần GPG key (EXTERNAL).
- T-36 P2P TLS + downgrade binding: **Hoàn thành mức opt-in** — HELLO versions
  nằm trong AUTH2 challenge (sửa version gây vỡ xác minh); transport TLS tùy
  chọn cho P2P (server cert qua env, client pin/CA), AUTH2 vẫn chạy bên trong
  TLS; mặc định không có cert thì vẫn plaintext + AUTH2 (F35).
- T-37 Snapshot v2 (LZSS compression + checksum + migration từ v1):
  **Hoàn thành** — bench 20.000 UTXO: 6.294B lưu trữ so với 22.249B thô
  (ratio 0.283, dữ liệu tổng hợp), load ~1.48ms (F36).
- T-38 P2P TLS bootstrap + downgrade binding + eclipse/poisoning hardening:
  **Hoàn thành mức opt-in** — HELLO versions trong AUTH2 challenge, TLS
  client với pin tĩnh/CA/pin-TOFU file, server autoprovision self-signed
  cho regtest/dev, gossip chỉ persist sau sync thành công, cap 2 dial đồng
  thời/IP (F35/F37).
- T-40 Canonical-chain index nguyên tử + test fork: **Hoàn thành** — canonical
  updates ghi cùng batch với block (kể cả toàn bộ branch khi reorg đổi tip),
  load height ưu tiên index rồi fallback append-order; unit test kiểm chứng
  height đúng sau fork và body đã prune không đọc được (F38).
- T-41 Snapshot v2 + migration: **Hoàn thành** — LZSS tự chứa + checksum,
  snapshot v1 cũ vẫn load; bench dữ liệu thực tế hơn ratio 0.318 (F36/F38).
- T-42 Integration smoke tự động (`test/integration_smoke.sh` + CI step):
  **Hoàn thành** — 3 node, fork race 2 pusher, partition/heal B, malicious
  probe; script PASS và đã gắn vào CI workflow (chạy thật trên GitHub vẫn
  là EXTERNAL).
- T-43 Canonical index nguyên tử cùng batch + test fork/prune: **Hoàn thành**
  — canonical updates (toàn bộ branch khi reorg đổi tip) ghi cùng WriteBatch
  với block, loại bỏ cửa sổ stale-index sau crash; unit test kiểm chứng
  height đúng sau fork và body đã prune không đọc được (F38).
- T-44 Snapshot corruption variants + legacy v1 migration test: **Hoàn thành**
  — tamper từng byte (checksum), truncate, sai version, compressed-body rác
  đều bị từ chối đúng đường; snapshot v1 cũ vẫn load được (F38).
- T-47 Snapshot hardening (decompression cap + duplicate/sanity checks):
  **Hoàn thành** — output giải nén bị chặn ở 256MiB, từ chối snapshot có
  outpoint trùng và snapshot height vượt số block đã lưu (F40).
- T-48 Explorer address lookup: **Hoàn thành mức tối thiểu** — JSON
  `GET /address/<aur1...>` (balance + số UTXO qua tx/script index phía chain
  view) và trang HTML `/explorer/address/<addr>` liệt kê UTXO (F40).
- T-45 Adversarial consensus edge tests: **Hoàn thành** — BigUInt underflow/
  div-by-zero phải ném exception, PoW biên hash==target, future timestamp,
  target tí hon, double-spend trong cùng block (tx đơn lẻ vẫn valid sau đó)
  (F39).
- T-46 P2P dial lifecycle: **Hoàn thành** — dial dừng sau 20 lần fail liên
  tiếp (entry vẫn trong book), học lại qua gossip/restart sẽ respawn dial;
  gossip-learned entries chỉ persist sau sync thành công (chống poisoning) (F39).
- T-39 Snapshot v2 (LZSS + checksum + migration v1) + canonical-chain index:
  **Hoàn thành** — bench dữ liệu thực tế hơn: ratio 0.318, load ~1.53ms;
  canonical index ghi nguyên tử cùng block, load theo height ưu tiên index
  rồi fallback append-order (F36/F37).
- T-49 P2P lifecycle hoàn thiện: **Hoàn thành mức tối thiểu** — dial dừng sau
  20 fail liên tiếp và hết hạn khỏi book (kể cả file), cap 2 outbound/host và
  8 outbound/first-octet chống eclipse cục bộ (F41).
- T-50 Address index + history: **Hoàn thành** — index theo locking script
  ghi nguyên tử cùng block; RPC `/address/<addr>` trả kèm `txs[]`, explorer
  liệt kê lịch sử giao dịch theo địa chỉ (F41).
- T-51 Lệnh `stats` (monitoring cơ bản): **Hoàn thành** — height/tip/issued/
  UTXO/chainwork + ước lượng hashrate từ cửa sổ ≤2016 block gần nhất (F41).
- T-52 Parallel mining + mempool expiration + orphan pool: **Hoàn thành** —
  nonce search song song theo chunk 64 trong đúng khoảng max_tries; mempool
  tự purge entry quá 1 giờ; NodeContext giữ orphan pool FIFO tối đa 64 block
  và tự retry khi parent xuất hiện (F42).
- T-53 Attack simulation framework (5 node): **Chạy PASS** — mesh hội tụ,
  partition/heal, malicious flood và invalid AUTH2 đều đạt trong một kịch bản
  tự động (`test/attack_simulation.py`, báo cáo JSON) (F42).
- T-33 CI Linux (build/test/fuzz/TSan/reproducible): **DONE (F49)** — run xanh `48577417755` (chi tiết mục F49 trong TEST_REPORT). Trước đó: **BLOCKED-EXTERNAL (F48)** —
  workflow đã sửa cho lần chạy đầu (job-level `SOURCE_DATE_EPOCH`, tìm `libcrypto.a`
  thay hardcode `lib64`) tại commit local `5341b29`; push bị GitHub từ chối vì token
  thiếu scope `workflow` (log `.tmp/f48_push_workflow.log`). Mở khóa: `gh auth refresh
  -h github.com -s workflow` rồi push. Cho tới lúc đó libFuzzer/TSan thật chưa chạy.
- T-69 SIGPIPE trên Linux (F48): **DONE** — `MSG_NOSIGNAL` cho `send_all` thuần +
  `SIG_IGN` cho `SIGPIPE` trong `main()` (bao phủ `SSL_write`); commit `06183e0` đã push.
- T-34 Integration testnet cục bộ mở rộng: **Hoàn thành phần smoke** — 3 serve
  node (A←B←C qua seed+gossip), 2 pusher song song tạo fork race tại A, kill/
  restart B (partition/heal): cả ba điểm quan sát đạt cùng tip hash height=3.
- T-23 Coverage-guided fuzzing (libFuzzer/AFL++): **PARTIAL (platform-blocked)** —
  clang trên target `x86_64-w64-windows-gnu` báo
  `unsupported option '-fsanitize=fuzzer'` và WSL chưa được cài
  (`REGDB_E_CLASSNOTFOUND`). Thay thế đã chạy: mutation fuzzing có corpus
  (`fuzz/fuzz_mutation_driver.cpp`) dưới ASan/UBSan, 300.000 vòng không crash.
- T-54 Gossip hai chiều v3 + chống eclipse/poisoning: **Hoàn thành mức tối thiểu** —
  serve gửi snapshot ngay sau handshake chỉ cho sync client v3 (client cũ không
  bao giờ nhận message unsolicited), recv của sync client học/trả lời gossip
  xen kẽ; gossip-learned chỉ persist sau sync thành công; cap 2 outbound/host
  và 8 outbound/first-octet (F42).
- T-55 Attack simulation mở rộng 10 node: **Chạy PASS** — topology tham số hóa
  theo số node, mesh hội tụ + partition/heal + flood + invalid-auth đều đạt,
  báo cáo JSON kèm disk bytes từng node (F42).
- T-56 Discovery loop độc lập với sync: **Hoàn thành mức tối thiểu** — thread
  riêng mỗi 20s query tối đa 3 peer ngẫu nhiên từ book, học endpoint mới
  (chỉ persist sau sync thành công), hết hạn entry gossip-only sau 1 giờ
  không được học lại; dial backoff mũ 15→240s (F43).
- T-57 Attack simulation 25 node (star): **Chạy PASS** — 25 serve node thật,
  mesh hội tụ + partition/heal + malicious flood + invalid-auth đều đạt,
  báo cáo JSON kèm disk bytes từng node (F43).
  Coverage-guided thật cần máy Linux/CI Linux.
- T-58 Connection manager (state machine + quality): **Hoàn thành mức tối
  thiểu** — peer book giữ `PeerState` (Candidate/Connecting/Active/Failed/
  Expired) và quality score 0..1 (tăng khi sync thành công, giảm khi fail),
  cổng chất lượng <0.2 chặn respawn dial, hết hạn hoàn toàn sau 20 fail liên
  tiếp (xóa khỏi book + file peers). Ban IP tạm thời cho handshake failure
  lặp lại và cạn peer-score.
- T-59 Regression ban IP khóa nhầm client hợp lệ (F44): **Đã sửa + kiểm
  chứng** — chỉ đếm handshake failure khi peer đã gửi byte (`rx_bytes()>0`)
  để flood idle không đầu độc IP dùng chung; attack simulation 5 node PASS
  cả 4 kịch bản như trước regression, integration smoke PASS, unit 2006 PASS.
- T-60 Benchmark snapshot trên chain thật: **DONE** — chain regtest đào thật
  1001 và 5000 block (5003 UTXO, có giao dịch ví thật): ratio nén 0.536/0.538,
  store 5.0/22.0 ms, load 5.7/29.2 ms, restore-init 29.8/52.5 ms, DB 0.85/3.0 MB,
  peak WS 10.9/15.5 MB; digest sau restore khớp (`.tmp/bench_real.cpp`).
- T-61 Crash campaign snapshot/prune: **DONE** — fault-injection build
  (-DAURELIA_FAULT_INJECT=ON, không vào release): 8 điểm crash trong chuỗi
  snapshot→prune đều giữ invariant đúng từng điểm (kể cả prune_through=899
  chỉ xuất hiện sau prune commit) và recovery về đúng digest; kill-9 tương
  đương PASS. Power-loss durability: **NOT TESTED** (chỉ kill/abort + WAL).
- T-62 Disk-exhaustion safety: **DONE (mô phỏng)** — snapshot guard từ chối
  trước khi ghi khi thiếu chỗ trống (env override cho test); fail-write mô
  phỏng tại append/snapshot/prune đều không hỏng chainstate, prune không
  bao giờ chạy trên snapshot fail; lỗi rõ ràng, restart sạch. Không làm
  đầy đĩa thật; test trên đĩa thật gần cạn vẫn **PARTIAL**.
- T-63 Explorer hashrate: **DONE** — RPC `/stats` (JSON, số nguyên chính xác
  H/s dạng số JSON + hex) và dòng explorer tính từ storage theo chiều cao;
  node đã prune mẫu được 1001 block thay vì 1; ghi rõ estimated-from-targets,
  n/a khi thiếu lịch sử. CLI `stats` dùng cùng phép đi bộ.
- T-64 Full UTXO consistency: **DONE** — lệnh `utxodigest` (SHA3-256 trên
  toàn bộ outpoint/value/script/height/coinbase đã canonicalize); 6 storage
  của integration funded khớp tuyệt đối; khớp cả giữa debug/release build.
- T-65 IP ban policy review: **DONE** — ma trận chính sách trong
  `doc/NETWORK_SPEC.md`: pre-AUTH2 chỉ đếm failure khi peer đã gửi byte,
  post-AUTH2 thêm identity deny-list (`<trust>.deny`) theo pubkey ML-DSA-65;
  escalation theo thời gian bị bác bỏ có ghi lý do (collateral NAT).
- T-66 Soak 3 thợ đào liên tục: **Chạy 1500s (phát hiện F46) rồi đợt 3h mục
  tiêu 10800s dừng ở ~6380s theo chỉ đạo chốt của chủ dự án** — 63 transfer,
  22 kill-9/restart, 0 exception; node C brick bởi F47 (binary cũ) làm bằng
  chứng live; epilogue bằng binary đã sửa hội tụ cả 4 storage cùng digest.
  Chạy lại trọn 3 giờ: `python .tmp/soak3miners.py 10800`.
  Soak v3 (3600s) bằng binary đã sửa F46+F47: **PASS** — `all_digests_equal=True`,
  C không còn brick, 34 transfer, 13 restart.
- T-67 Fork-aware header sync: **DONE** — binary-search tổ tiên chung trong
  `sync_from_peer`, lỗi rõ ràng khi fork point dưới snapshot horizon;
  regression = epilogue hội tụ + attack sim + integration PASS.
- T-68 Orphan-persist brick (F47): **DONE** — persist cả block nhận qua
  orphan-retry (trước đây chỉ persist block gọi trực tiếp → DB có con thiếu
  cha → restart chết vĩnh viễn, phát hiện live ở soak node C); sync dung
  thứ duplicate; init error chỉ rõ append index + recovery. Regression
  `test_orphan_persist`. DB đã hỏng bởi bản cũ: đồng bộ lại vào storage tươi.
- T-24 ThreadSanitizer: **BLOCKED (platform)** — clang MinGW báo
  `unsupported option '-fsanitize=thread'` cho target Windows; WSL chưa cài.
  Cần môi trường Linux (CI) để chạy; race review tĩnh hiện dựa vào mutex đã
  kiểm chứng qua unit test + smoke đa luồng.

- T-70 Đánh giá rủi ro + chuẩn bị Public Testnet (F49): **DONE (tài liệu)** —
  `docs/TESTNET_READINESS.md`: ma trận VERIFIED / IMPLEMENTED-UNVERIFIED /
  MISSING / EXTERNAL cho consensus, P2P/Sybil/DoS, AUTH2, storage, wallet,
  RPC/explorer, seed/bootstrap, monitoring; danh sách việc kỹ thuật tách
  testnet (chain_id riêng cho `select_params()` vốn đang rơi về mainnet,
  network magic riêng, tiền tố địa chỉ riêng, genesis testnet đóng băng,
  lựa chọn mạng qua CLI/env) — tất cả ở mức đề xuất chờ owner phê duyệt,
  chưa kích hoạt, chưa tạo genesis chính thức.
- T-71 Hạ tầng Public Testnet: **EXTERNAL** — seed nodes 24/7 bởi nhiều
  operator độc lập, faucet, explorer/monitoring công khai, ký release GPG;
  cần quyết định nguồn lực của owner.

- T-72 `select_params()` rơi về mainnet với chain_id lạ (F49): **DONE** — trả
  `nullptr` cho chain_id không hợp lệ, CLI `info`/`demo` từ chối exit 1;
  +5 unit checks, tổng **2050 PASS**; genesis và tham số 1/2 không đổi.
  Magic riêng theo mạng, tiền tố địa chỉ riêng, IPv6 và lựa chọn mạng khi
  vận hành: **MISSING theo thiết kế ở `docs/TESTNET_READINESS.md` mục 4**,
  chờ owner phê duyệt giá trị rồi mới triển khai.

- T-73 Bốn lỗi Linux lộ qua CI lần đầu (F49): **DONE** — LP64 xung đột
  `randombytes`, import-lib Windows lọt link Linux, SHA3 libsodium 1.0.22 vs distro
  1.0.18 (chuyển OpenSSL EVP), và `BlockStorage::open` không tạo thư mục cha
  (unit test fail dưới ctest). Mỗi lỗi một commit riêng, không bỏ job/test nào.
- T-23b Fuzzing dài hạn: coverage-guided đã chạy thật 120s/2,85M runs không crash
  (CI); chiến dịch dài hơn (giờ/ngày) vẫn là việc nên làm trước mainnet — **PARTIAL**.

- T-74 Network separation F50: **DONE** — Linux CI xanh run `48583611607`; —
  magic/prefix/genesis/chain riêng theo mạng, `--network` chọn mạng, storage
  stamp chống mở nhầm, hello genesis + AUTH2 binding, dual-stack IPv6,
  RPC/explorer theo mạng. 2093 checks PASS local.
- T-75 Chốt tham số Public Testnet: **EXTERNAL (owner)** — magic, prefix,
  genesis timestamp/target, ports và thời điểm tạo genesis chính thức trong
  `docs/PUBLIC_TESTNET_PARAMETERS.md` đều là PROPOSED chưa phê duyệt; chưa
  có DNS seed/seed infrastructure/rpc faucet vận hành.

- T-76 Dọn dẹp F52: **DONE** — xoá gói `miner/` prototype (binary cũ không
  build từ source, CLI chết), `emission-schedule.csv`, `favicon.png`;
  giữ lại có bằng chứng các header vendored + fuzz mutation driver.
- T-77 Signature cache + parallel pre-verify (F52): **DONE** — cache xác
  định có giới hạn trong `signature_verify`; song song hoá tiền-xác-thực
  chữ ký trong `validate_block` giữ nguyên ngữ nghĩa tuần tự; test
  equivalence PASS, 2422 checks; Linux CI xanh run `48592120731`. Benchmark ở TEST_REPORT mục F52.
- T-78 UTXO MMR accumulator: **PROTOTYPE** — module độc lập + property test
  PASS (membership/spent/rollback/rebuild); chưa vào consensus/snapshot.
  Việc production hoá (persist peaks/leaves, snapshot v3) chờ đặc tả riêng.
- T-79 Compact block relay + fuzzing dài hạn: **PENDING** — ứng viên tiếp
  theo có giá trị nhất sau F52 (xem CORE_RESEARCH_F52 Phần V).

- T-80 Compact block relay (F53): **DONE** — Linux CI xanh run `48596994527`; — v6+, short-id 8B, thiếu tx xin
  theo index, fallback full 1 lần, header-hash + validation đầy đủ trước
  accept; sync sống PASS, unit protocol PASS.
- T-81 Merkle một lượt + overlay phase A (F53): **DONE** — checked root
  tương đương cặp hàm cũ (equivalence test), merkle ~2x, không còn chép
  UTXO set trong phase A.
- T-82 Cache hardening (F53): **DONE** — chốt chặn cỡ input trước khi cache,
  đo co giãn đa luồng (~4.4x aggregate 8 luồng) nên giữ một khoá; bộ nhớ bounded ~1-2MB.
- T-83 MMR persistence (F53): **DONE (prototype production-shaped)** —
  format v1 có checksum + replay-verify peaks, lưu atomic tmp/bak,
  NodeContext duy trì/rebuild đúng ngữ nghĩa, RPC /mmrroot; vẫn ngoài
  consensus path theo thiết kế.

- T-84 Inventory transaction relay (F54): **DONE** — Linux CI xanh run `48602385299`; — kInv/kGetData, pull
  sau block sync (<=256/sync, deadline 20s), server-side announce handling
  có giới hạn, counters qua /relaystats; live 2-node pull PASS.
- T-85 Mempool reorg restore (F54): **DONE** — tx của branch bị ngắt nạp
  lại nếu còn hợp lệ; test cả hai trường hợp xung đột/không xung đột.
- T-86 MMR spent rebuild + completeness (F54): **DONE** — rebuild từ
  canonical chain qua storage bodies tới genesis; spent_complete persist
  và công bố qua RPC; differential test khớp tập chi tiêu chuẩn.
- T-87 Validate overlay + tip fast-path (F54): **DONE** — không chép UTXO
  set ở đường nối tip (31ms -> 0,16ms/block tại 100k UTXO); reorg giữ đường cũ.

- T-88 Sparse Merkle Tree prototype (F55): **DONE (ngoài consensus)** — Linux CI xanh run `48608110964`; —
  membership + non-membership, witness update/stale rejection, journal
  rollback, persistence; differential test với CoinsView PASS.
- T-89 Snapshot manifest (F55): **DONE** — file .snapshot atomic kèm
  snapshot_tip, verify đối chiếu mọi trường với live state; tamper test PASS.
- T-90 MMR bulk-load (F55): **DONE** — O(n) build thay replay lẻ;
  load 110k leaf 1126ms -> 729ms (Debug).
- T-91 SMT quy mô lớn: **PARTIAL** — insert lẻ ~602us/op tại 30k (Debug);
  cần batch-build từ khóa đã sắp xếp hoặc disk-backed nodes trước khi
  dùng ở mức triệu UTXO. Stateless witness sync tự động chưa có.

- T-92 Witness sync (F56): **DONE** — Linux CI xanh run `48612216806`; — kWitnessReq/kWitness + CLI witness,
  verify proof với root trong response; live test present/absent PASS.
- T-93 Combine/cache tối ưu (F56): **DONE** — thread-local EVP context dùng
  chung cho MMR/SMT combiners; SMT insert ~602us/op tại 30k (Debug) vẫn đắt
  hơn MMR ~100x (đánh đổi non-membership, xem STATE_ARCHITECTURE_F55).

- T-94 Audit P0/P1 F57: **DONE** — retarget/BigUInt/emission/MTP/storage
  atomicity đã đọc và kiểm chứng, không phát hiện lỗi nghiêm trọng mới.
- T-95 Adversarial decode tests (F57): **DONE** — framing length lies,
  inventory truncated/lie, compact tx_count tamper, SMT inconsistent proof,
  manifest unsupported version đều bị từ chối đúng lớp.
- T-96 Soak regression 600s (F57): **PASS qua epilogue** — 1350 vòng,
  hội tụ 4 storage cùng height 356/digest sau khi seed-sync từ node dài nhất
  (script thô báo digests_equal=False tại thời điểm cắt fork, đúng artefakt đã biết).

- T-97 Persist-failure rollback (F58): **DONE** — Linux CI xanh run `48676440085`; — accept_block_persist
  rollback tip + forget entry khi ghi đĩa thất bại; unit test phủ rollback/forget.
- T-98 Ghi file bền vững dùng chung (F58): **DONE** — write_file_atomic
  (fd + fsync/_commit + rotate bak + dir fsync POSIX) cho MMR/SMT/manifest;
  sửa lỗi thiếu mode của _open và tmp read-only sót lại.
- T-99 Crash campaign regression (F58): **PASS** — fault-injection qua các
  điểm snapshot/prune/append + disk-fail + kill-9, mọi invariant đúng.
- T-100 Soak epilogue + getdata serve cap (F59): **DONE** — script đánh giá
  hội tụ sau epilogue; giới hạn 10000 response kGetData/connection.
- T-101 Operator guide + linux release script (F60): **DONE (tài liệu)** —
  docs/TESTNET_OPERATOR_GUIDE.md, scripts/make_release_linux.sh (bash -n OK);
  mở Public Testnet vẫn chờ phê duyệt tham số (T-75).

- T-102 Rà soát bảo mật tiền-audit (F61): **DONE (tự rà soát, không phải
  independent audit)** — sửa wallet pubkey-size validation + mutex cho
  trust/identity file đa luồng; các đường còn lại giữ nguyên.
- T-103 Release Candidate (F61): **DONE (unsigned)** — Windows `9ca1df9d…`,
  Linux `727c9bea…` (CI artifact), docs/RELEASE_CANDIDATE_F61.md +
  ops/seed-node.env.example + ops/monitoring.md. Ký GPG chờ khóa của owner.
