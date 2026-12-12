# PROGRESS.md — Tiến độ thực tế dự án Aurelia

**Model thực thi:** model miễn phí duy nhất mà môi trường này cung cấp
(`openrouter/free`), đóng mọi vai trò (kiến trúc → coding → review → test)
tuần tự trong cùng một phiên. Xem ghi chú thực thi trong `MODEL_ASSIGNMENTS.md`.

## Đã hoàn thành (có kiểm chứng)

- Review spec T-01→T-10 (`MODEL_RESULTS.md`, `INTEGRATION_REPORT.md`).
- Security review F1–F19 (`SECURITY_REVIEW.md`): script parse exception-safety,
  merkle mutation, tx version/lock_time/coinbase chain_id, future-timestamp,
  mempool caps, RPC deadline/threading/locking, AUTH constant-time, SLH-DSA
  seeded-keygen sửa đúng chuẩn OpenSSL, MTP O(chain) → O(mtp), wallet address
  parse, argv exception handling, GET_HEADERS overflow, P2P thread lifetime,
  listener backlog, RPC token auth, P2P recv deadline, peer scoring +
  headers validation.
- Storage: chuyển append-only file tự chế → **LevelDB** (atomic synchronous
  WriteBatch, WAL recovery, height/hash index), `load_block_by_height` đọc
  trực tiếp, destructor đóng DB đúng cách (F18).
- **DB format versioning**: khóa `meta/version` (=1); mở DB ghi được sẽ reject
  version lạ, tự nâng cấp DB cũ chưa có version (F20).
- **RPC rate limiting + giới hạn handler**: token bucket theo peer IP
  (burst 120, refill 20/s, overflow → HTTP 429), tối đa 64 handler đồng thời
  (quá → HTTP 503) (F21).
- **Undo persistence**: undo record được ghi nguyên tử cùng block vào LevelDB,
  tính từ parent UTXO view trong `ChainState::accept_block` (F22). Kernel vẫn
  giữ CoinsView-per-entry trong RAM — chuyển sang disconnect bằng undo là việc
  còn lại của T-15.
- **Snapshot + pruning tối thiểu**: UTXO snapshot vào LevelDB, prune bị chặn
  ở snapshot height, restart seed từ snapshot; snapshot tự động mỗi 1000 block
  khi persist (F23). Kèm sửa lỗi UB dangling-Reader trong deserialize
  (buffer tạm chết trước khi đọc) ở cả snapshot lẫn undo path.
- **Header-first sync**: `sync_from_peer` validate headers theo batch (target,
  PoW, timestamp, linkage, nối tip cục bộ) trước khi tải bodies; AUTH challenge
  cột thêm tip hash hai đầu; bootstrap seed peers qua `AURELIA_SEED_PEERS` (F23).
- **T18 — RPC TLS + rate-limit theo endpoint**: TLS server qua OpenSSL
  (min TLS 1.2) với cấu hình cert qua env (self-signed cho regtest/dev, CA
  thật khi production); mặc định từ chối plaintext trừ khi opt-in tường minh
  `AURELIA_RPC_ALLOW_PLAIN=1`; token bucket riêng theo lớp endpoint
  (heavy/light/other) và tạm ban IP 60s sau ≥50 vi phạm/5 phút (F24/F25).
  Unit test `test_rpc_plain_refused` + smoke TLS/auth/burst/ban đều đạt.
- **Kernel undo switch (T-15 hoàn tất)**: `ChainState` bỏ `CoinsView`-per-entry;
  mỗi `Entry` chỉ giữ undo list (coins đã chi tiêu từ parent view), chainstate
  chỉ giữ UTXO của tip. `accept_block` dựng parent view bằng disconnect về
  common ancestor + re-apply branch, tự khôi phục tip cũ khi block thua
  chainwork hoặc invalid (F26). Toàn bộ test reorg hiện có PASS.
- **ASan/UBSan verification**: build preset `windows-clang-sanitize` và chạy
  toàn bộ unit test sạch (1676/1676, không báo cáo sanitizer; leak check tắt
  do hạn chế MinGW trên Windows). Chi tiết trong `TEST_REPORT.md`.
- **Thu hẹp phạm vi + reproducible build**: khảo sát toàn bộ `src/` — không có
  module/dependency ngoài phạm vi nào cần xóa (chỉ false-positive theo tên);
  đã cắt khỏi `BAN_KE_HOACH.md`/`doc/MINING.md` các hạng mục GUI/mobile/
  hardware wallet, mining pool, light client, payment channels, atomic swaps,
  multisig, smart contract và mọi bề mặt DeFi/sàn. Hai clean build release ở
  hai thư mục khác nhau cho SHA256 trùng khớp tuyệt đối của `aurelia.exe`
  (prefix-map + `SOURCE_DATE_EPOCH`); benchmark release: retarget ~48.5µs/op,
  header hash ~1.52µs/op.
- **CI + tích hợp đa node**: workflow Linux (release build, unit test,
  libFuzzer 120s, TSan, reproducible check, artifacts) đã chuẩn bị tại
  `.github/workflows/ci.yml` (chưa chạy trên GitHub — EXTERNAL); smoke tích
  hợp 3 node có fork race từ 2 pusher song song và partition/heal bằng
  kill/restart: cả ba điểm quan sát đạt cùng tip hash ở height=3; rà soát
  log không thấy private key/secret bị in ra.
- **Peer book + periodic seed sync (T-17 remainder)**: `cmd_serve` nạp peers từ
  file `<storage>.peers` và env `AURELIA_SEED_PEERS`, mỗi peer có thread
  header-first sync ngay và lặp lại mỗi 15 giây; seed sync thành công được ghi
  vào peers file cho lần restart sau (F27). Smoke 3 node đã kiểm chứng hội tụ.
- **PSK removal + chống flood theo IP (F32/F33)**: AUTH2 là đường handshake
  duy nhất (mặc định tofu, identity tự sinh nếu chưa có); inbound cap 8
  kết nối/IP; auto-prune giữ 1000 block gần nhất sau mỗi snapshot; explorer
  có trang block/tx + recent blocks trên index; consensus vectors độc lập
  trong unit test + benchmark retarget/hash; smoke kill-9/malicious/explorer
  đều đạt; release script sinh binary + SHA256SUMS (chưa ký khi không có
  GPG key); runbook vận hành ở `doc/OPERATIONS.md`.
- **Tx index + graceful shutdown**: `find_transaction` dùng index
  txid→append-index trong LevelDB (ghi nguyên tử cùng block, fallback quét
  cho DB cũ) thay vì quét toàn bộ chuỗi mỗi request (F28); `cmd_serve` chờ
  peer threads drain tối đa 65 giây khi shutdown thay vì thoát giữa chừng
  (F29). Fuzz deserialize smoke 200.000 vòng chạy lại: PASS.
- **P2P TLS + downgrade binding + snapshot v2**: AUTH2 challenge cột cả hai
  HELLO version (chống hạ cấp giao thức); P2P có TLS opt-in
  (`AURELIA_P2P_TLS_CERT/KEY` phía serve, pin SHA-256 hoặc CA phía client)
  chạyAUTH2 bên trong TLS; snapshot chuyển sang format v2 (magic + version +
  LZSS tự chứa + SHA3-256 checksum, v1 cũ vẫn load được) — bench 20k UTXO:
  ratio 0.283, load ~1.48ms (F35/F36). Smoke mesh TLS 3 node đạt height=5,
  pin sai bị từ chối, plain probe vào cổng TLS bị drop.
- **Canonical index nguyên tử + integration suite**: canonical updates được
  ghi cùng batch với block (toàn bộ branch khi reorg đổi tip) nên index không
  bao giờ trỏ sang branch cũ sau crash; `test/integration_smoke.sh` tự động
  hóa smoke 3 node (fork race + partition/heal + malicious probe) và đã gắn
  vào CI — chạy trong nước cho kết quả PASS với cùng tip ở cả ba node (F38).
- **P2P TLS bootstrap + canonical index + snapshot v2**: serve tự cấp
  self-signed cert khi bật autoprovision (regtest/dev), client học pin
  fingerprint lần đầu qua pin file rồi kiểm chứng từ lần sau, AUTH2 cột cả
  hai version chống downgrade, gossip chỉ persist sau sync thành công và
  cap 2 outbound/IP (F37); snapshot v2 LZSS+checksum (ratio thực tế hơn
  0.318 trong bench), canonical-chain index ghi nguyên tử cùng block (F36/F37).
  Unit test 1717 PASS hai lần liên tiếp sau khi thêm retry mở trust file.
- **AUTH2 + gossip mesh (T-17 remainder)**: handshake xác thực bằng chữ ký
  ML-DSA-65 (post-quantum) trên challenge cột chain/nonces/tips/identity keys,
  mode tofu/strict qua env, PSK legacy giữ làm đường migration; gossip
  `kGetAddr`/`kAddr` query/response học peers mới vào peer book và tự dial
  (F30/F31). Smoke mesh 3 node: C học được A qua B, sync đạt height=5;
  strict mode từ chối node chưa pin; đường legacy không đổi hành vi.
- **Fuzzing dưới sanitizer (thay thế coverage-guided trên Windows)**: thêm
  `fuzz/fuzz_mutation_driver.cpp` (corpus-dir driven, mutations xác định
  bằng seed), chạy 300.000 vòng trên 6 seed hợp lệ dưới ASan/UBSan —
  không crash. libFuzzer và TSan đều không được toolchain
  `x86_64-w64-windows-gnu` hỗ trợ (probe trực tiếp) và WSL chưa cài đặt;
  coverage-guided fuzzing + TSan ghi nhận BLOCKED-platform, cần CI Linux.
- **Canonical nguyên tử + integration funded**: canonical-chain updates ghi
  cùng WriteBatch với block (toàn bộ branch khi reorg đổi tip) nên index
  không bao giờ trỏ sang branch cũ sau crash (F38); `test/integration_smoke.sh`
  nay chạy cả luồng ví funded thật: alice sync branch của A, mine 102 block,
  gửi 1000 cho bob, A hard-restart seed từ serve tạm trên chain của alice để
  đồng bộ tới 106, rồi push 107–109 đua với fork pusher — cả ba node và
  balance của bob đều nhất quán ở height=109.
- **Snapshot hardening + explorer address**: decompression có trần 256MiB
  chống nở bùng nổ, load snapshot từ chối UTXO trùng outpoint và height
  vượt dữ liệu đã lưu; RPC có `GET /address/<aur1...>` (JSON balance/UTXO
  count) và trang `/explorer/address/<addr>` liệt kê từng UTXO (F40).
- **Dial lifecycle + address index + stats**: dial dừng và hết hạn peer sau
  20 fail liên tiếp (ghi lại file peers), học lại qua gossip sẽ respawn;
  outbound bị chặn tối đa 2/host và 8/first-octet; address index theo locking
  script trong cùng batch với block, explorer/RPC trả lịch sử giao dịch theo
  địa chỉ; lệnh `stats` xuất height/tip/supply/UTXO/chainwork và ước lượng
  hashrate (F41).
- **Consensus edge tests + dial lifecycle**: thêm `test_consensus_edges`
  (overflow guards, PoW biên, future timestamp, supply cực trị, median
  even-window, double-spend cùng block — kèm một lần sửa lỗi chọn coin
  chưa mature trong chính test); dial loop dừng sau 20 fail liên tiếp và
  gossip học lại peer thì respawn dial (F39).
- **Parallel mining + mempool expiry + orphan pool + attack simulation**:
  nonce search song song theo chunk 64 trong đúng ngân sách max_tries;
  mempool tự purge entry quá 1 giờ khi có add mới; orphan pool FIFO tối đa
  64 block tự retry khi parent được chấp nhận; framework
  `test/attack_simulation.py` chạy mesh 5 node + partition/heal + flood +
  invalid-auth đều PASS (F42).
- **Discovery loop + attack simulation 25 node**: thread discovery độc lập
  với sync (mỗi 20s query tối đa 3 peer ngẫu nhiên, hết hạn entry gossip-only
  sau 1 giờ, backoff mũ cho dial); framework tham số hóa theo số node/topology
  và đã chạy PASS ở quy mô 25 node star (mesh + partition/heal + flood +
  invalid-auth) (F43). Snapshot có chế độ verify khi khởi động
  (`AURELIA_VERIFY_SNAPSHOT=1`: replay từ genesis và đối chiếu UTXO).
- **Gossip v3 hai chiều + attack simulation 10 node**: sync client quảng bá
  v3 và nhận gossip unsolicited từ serve một cách an toàn (client cũ không
  bao giờ nhận message ngoài luồng request/response); gossip chỉ persist sau
  sync thành công, cap outbound theo host và first-octet; framework mở rộng
  lên topology 10 node, cả bốn kịch bản PASS (F42).

- **Connection manager + sửa ban IP (F44)**: peer book có state machine
  (Candidate→Connecting→Active/Failed/Expired) và quality score, dial bị
  chặn với peer chất lượng <0.2, hết hạn sau 20 fail liên tiếp. Regression
  thật bị bắt bởi attack simulation: ban theo handshake-failure đếm cả kết
  nối idle 0-byte khiến localhost hợp lệ bị khóa 300s — sửa bằng cách chỉ
  đếm failure khi peer đã gửi dữ liệu (`rx_bytes()>0`); attack simulation
  5 node và integration smoke funded PASS trở lại.

- **F45 storage hardening + benchmark thật + explorer hashrate**: benchmark
  snapshot trên chain thật 5000 block/5003 UTXO (ratio 0.5375, store 22ms,
  restore khớp digest); crash campaign tại 8 điểm của chuỗi snapshot→prune
  + 3 kịch bản disk-fail mô phỏng + kill-9, tất cả recovery và khớp digest
  toàn bộ UTXO; snapshot có disk-space guard trước khi ghi; lệnh
  `utxodigest` đối chiếu toàn bộ UTXO (6 storage của integration khớp tuyệt
  đối); RPC `/stats` + explorer hiển thị hashrate ước lượng đi bộ qua
  storage (node đã prune vẫn mẫu được ~1000 block); deny-list theo identity
  cho peer đã xác thực vi phạm (ngoài ban IP). Unit 3508 checks PASS.
- **Soak 3 thợ đào (1500s rồi đợt 3h dừng ~6380s) + F46/F47**: soak phơi ra
  hai lỗi thật đã sửa tận gốc — fork-aware sync (F46, tổ tiên chung khi tip
  diverged) và orphan-persist brick (F47, persist cả block nhận qua
  orphan-retry; trước đây restart chết vĩnh viễn). Đợt dài: 63 transfer,
  22 kill-9/restart B; epilogue bằng binary đã sửa hội tụ cả 4 storage về
  cùng height 571 + digest toàn bộ UTXO `8373320d…`. Reproducible build hai
  tree độc lập bitwise identical với `SOURCE_DATE_EPOCH` cố định (đã ghi vào
  `scripts/make_release.sh`); TLS 1.3/1.2 đàm phán thật, 1.1 bị từ chối.

## Bằng chứng kiểm thử gần nhất

- `cmake --build` (debug + release): exit 0.
- Unit test từ thư mục gốc repo: **checks=3508 failures=0, ALL TESTS PASS**.
- **F68 (2026-12-11):** beyond-Bitcoin iteration — measured benchmarks (SHA3-512 893k H/s/core; ML-DSA-65 sign 310us/verify 99us cache-safe), block-interval/difficulty/economics simulations, coin comparison vs BTC/LTC/DOGE/XMR/ZEC/ETH; **decisions taken**: 480s interval, N=6,575,000 (~100y), ASERT activated pre-genesis (genesis hashes unchanged), header retention resolving F65-01 for storages written by this build, miner mempool-sync+inclusion (live-verified), adaptive mempool fee-under-load policy, randomized differential testing (200 cases). Suite 10281 checks PASS (separate build dir; campaign binary untouched). Report: `docs/F68_BEYOND_BITCOIN_REPORT.md` (addendum = decisions).
- **F65 (2026-12-11):** consensus-compatibility & upgrade-safety review of F64-01: historical miner-produced blocks verified valid across retarget boundaries (fixtures + genesis replay), reorg-across-boundary and restart-mid-reorg tests, **F65-01 found**: snapshot-seeded node with unindexed retarget anchor diverges permanently from full node at the boundary (owner decision pending: retain headers / fail closed / resync rule — options in report); live two-binary cross-version smoke PASS both directions (digests equal); classified as consensus tightening, merge-before-genesis-freeze recommended, no activation height chosen. Unit 3693 PASS local; Linux CI run 48698587221 SUCCESS both jobs. Report: `docs/CONSENSUS_UPGRADE_REVIEW_F65.md`.
- **F64 (2026-12-11):** internal adversarial review + remediation on branch `f64-security-remediation` (stacked PR #2 → f62 branch; consensus fixes deliberately NOT in PR #1): F64-01 High — difficulty retarget now consensus-enforced in accept_block (was miner policy only), tests reworked + `test_expected_target_enforcement`; F64-02 wallet load secret-size/algs/self-check; F64-03 owner-only secret-file perms; F64-04 HELLO nonce CSPRNG; findings register `docs/SECURITY_AUDIT_F64.md`, auditor package `audit/` (21 docs) + `docs/AUDITOR_README_F64.md`, vulnerability process `docs/VULNERABILITY_MANAGEMENT_F64.md`, SECURITY.md rewritten accurate. Unit 3548 PASS local; Linux CI run 48693169800 SUCCESS both jobs (ASan/UBSan, libFuzzer 120s, TSan). Không audit độc lập, không merge, không đóng băng genesis.
- **F63 (2026-12-11):** pre-merge review toàn bộ diff F62 (`c1b471c..03fb2d7`): sửa 8 nhóm lỗi scripts (genesis range/type + freeze launch-gate/no-overwrite, backup/restore sibling-overwrite & symlink/containment, faucet mở ví mã hóa qua `--password-stdin`, GPG bắt buộc full fingerprint, verify cảnh báo file ngoài SHA256SUMS, systemd template bỏ cú pháp shell không được hỗ trợ) kèm regression chạy thật trong CI; thêm `docs/OWNER_DECISIONS_F63.md` (7 quyết định PENDING). Không đổi consensus/binary, không đóng băng genesis, không tự merge. Linux CI run 48689504019 SUCCESS cả hai job; PR #1 mở vào main chờ chủ sở hữu duyệt.
- **F62 (2026-12-11):** external-validation & testnet-launch preparation trên base `c1b471c`: auditor handoff có chỉ mục + attack-surface/assumptions + checklist bắt buộc 10 mục (AUDITOR_HANDOFF_F62); release engineering (sign/verify GPG scripts — vẫn unsigned, không tự tạo khóa; make_release hash cả libsodium.dll); genesis tool validate/freeze-gate chạy thật trong CI (freeze từ chối PROPOSED); testnet prep + ops scripts (bootstrap/backup/restore/monitor/faucet dry-run, systemd/logrotate mẫu); RC verification đo lại: Windows rebuild độc lập khớp `9ca1df9d…`, Linux artifact khớp `6bd9d9b0…` (sửa lỗi chép tay kích thước F61). Chưa mở Public Testnet, chưa đóng băng genesis. Linux CI F62 run 48683042161 SUCCESS.
- **F61 (2026-12-11):** rà soát bảo mật chuẩn bị audit (sửa: wallet load kiểm tra đúng cỡ khóa công khai theo thuật toán; mutex cho trust-file append và identity creation đa luồng) và đóng gói Release Candidate unsigned: Windows SHA256 `9ca1df9d…`, Linux (CI artifact) `727c9bea…`, kèm dependency manifest, ops template và hướng dẫn monitoring. Chưa ký GPG, chưa phê duyệt tham số testnet.
- **F58–F60 (2026-12-11):** sửa lỗ hổng RAM/đĩa lệch khi ghi block thất bại (rollback + forget trong accept_block_persist); ghi file bền vững dùng chung (fsync/_commit + retry khi tmp read-only sót lại — bắt được lỗi thiếu mode của _open trên Windows); crash-campaign fault-injection PASS toàn bộ; soak script đánh giá bằng epilogue hội tụ (bản vào repo ở scripts/soak3miners.py); thêm TESTNET_OPERATOR_GUIDE và make_release_linux.sh. Vẫn chưa mở Public Testnet (tham số chờ phê duyệt).
- **F57 (2026-12-11):** audit sâu P0/P1 (retarget/BigUInt/emission/MTP sạch lỗi; mọi đường ghi LevelDB là một WriteBatch sync duy nhất), thêm kiểm thử đối kháng ở tầng decode (length-field dối, inventory truncated, compact tx_count, SMT present-rỗng, manifest version), soak regression 600s + epilogue hội tụ tuyệt đối (356 khối, digest `f6a52b9c…` cả 4 storage).
- **F56 (2026-12-11):** witness sync protocol (kWitnessReq/kWitness + CLI `witness`, kiểm chứng sống cả present/absent), tối ưu combine MMR/SMT bằng EVP context tái sử dụng + unordered_map (append 7,5→4,8µs/op, load 1126ms→729ms, SMT insert ~602µs/op tại 30k), audit toàn repo không phát hiện lỗi nghiêm trọng mới (siết thêm `/height/` RPC digits-only). Vẫn ngoài consensus.
- **F55 (2026-12-10):** authenticated state hai lớp ngoài consensus: Sparse Merkle Tree (membership + non-membership cùng một root, proof nén bitmap ~1,1KB, journal rollback, persistence checksum) được NodeContext duy trì; snapshot manifest gắn block_hash + smt/mmr roots có verify đối chiếu trạng thái sống; MMR chuyển sang bulk-load O(n) (load 110k leaf 1126ms→729ms). SMT insert ~602µs/op tại 30k (Debug) đắt hơn MMR ~100× — đánh đổi đã đo và ghi trong `docs/STATE_ARCHITECTURE_F55.md`.
- **F54 (2026-12-10):** transaction relay bằng inventory pull trên sync connection (mempool hội tụ qua các vòng dial; compact reconstruction ấm 100% tiết kiệm 99,8% băng thông block 64tx, lạnh +0,2%); mempool tự phục hồi tx sau reorg; MMR spent-state hoàn chỉnh (rebuild từ canonical chain khi mất file, cờ spent_complete trung thực, RPC `/mmrroot`); validate_block chuyển hẳn sang overlay + fast-path không chép UTXO set cho block nối tip (100k UTXO: 31ms→0,16ms/block). MMR vẫn ngoài consensus.
- **F53 (2026-12-10):** compact block relay v6+ trong sync (short-id + xin tx thiếu theo index + fallback full 1 lần, vẫn validation đầy đủ); merkle một lượt trong validate_block (~2×); phase A dùng overlay thay vì chép UTXO set; cache chữ ký được chốt chặn theo cỡ input kỳ vọng (đo co giãn: không cần sharding); MMR accumulator có persistence v1 (checksum, atomic tmp/bak, NodeContext duy trì ngoài consensus, RPC `/mmrroot`). Compact 64tx: 344KB→835B khi mempool ấm. Chi tiết: TEST_REPORT mục F53.
- **F52 (2026-12-10):** dọn dẹp gói miner prototype cũ + artifact không tham chiếu; signature-verify cache xác định (~5× lượt lặp) và song song hoá tiền-xác-thực chữ ký trong validate_block (~2.9× đo liên tiếp gần nhất, ngữ nghĩa tuần tự giữ nguyên); prototype UTXO MMR accumulator (membership/spent/rollback/rebuild, ngoài consensus path). Nghiên cứu đối chiếu đầy đủ ở `docs/CORE_RESEARCH_F52.md`; không thay đổi genesis/consensus.
- **F50 (2026-12-10):** network separation hoàn chỉnh trong code: tham số mạng tập trung theo `ConsensusParams` (testnet chain_id=3 với magic/prefix/genesis PROPOSED chờ owner duyệt), `--network`/env chọn mạng (mặc định regtest, không fallback mainnet), storage đóng dấu chain_id chống mở nhầm DB, hello mang genesis hash + AUTH2 binding, wallet/RPC/explorer theo prefix từng mạng, listener dual-stack IPv6. Mainnet genesis không đổi (`416a1853…` pin trong test). Chi tiết: `docs/NETWORK_SEPARATION.md`.
- **F49 (2026-12-10):** Linux CI xanh lần đầu trên GitHub-hosted runner (run `48577417755`): Release build+unit+integration+reproducible (`86f1215e…` trùng khít), ASan/UBSan unit PASS, libFuzzer 120s/2,85M runs không crash, TSan unit PASS. Bốn lỗi Linux đã sửa ở gốc trên đường tới xanh (xem TEST_REPORT mục F49). Đánh giá rủi ro + chuẩn bị Public Testnet ở `docs/TESTNET_READINESS.md` (chưa kích hoạt mạng nào).
- **F48 (2026-12-10):** soak v3 3600s PASS hội tụ tuyệt đối không cần epilogue (845 vòng, 34 transfer, 13 kill/restart B, A=B=C=observer height=474, digest `5984f98b…`); sửa SIGPIPE trên Linux (`06183e0`, đã push `main`). Workflow CI Linux (`5341b29`) chờ push: token thiếu scope `workflow`, GitHub từ chối nguyên văn ghi trong `TEST_REPORT.md` mục F48; libFuzzer/TSan thật vẫn chờ CI chạy lần đầu.
- Attack simulation 5 node: PASS cả 4 kịch bản (sau sửa F44); integration
  smoke funded 3 node: PASS.
- RPC smoke: token auth đủ 4 trường hợp (200/401/401/200); rate limit burst
  600 request song song → 395×200 + 205×429 trong 14 giây.
- Chi tiết: `TEST_REPORT.md`.

- **F84 (2026-12-12):** ring signatures MLSAG secp256k1 (ẩn người gửi, key-image registry trong ChainState + snapshot v4, reorg/rollback-safe) + CT fees tường minh qua balance equation; suite 14.931 checks; live ring spend qua CLI OK. Report: `docs/F84_RING_AND_FEES_REPORT.md`.
- **F83 (2026-12-12):** confidential amounts cho anonymous payments — Pedersen commitments + range proofs (script v3), balance equation thay plaintext sums; chặn phantom-fee ở validate_block/miner/mempool, coinbase cấm CT output. Suite 14.617. Report: `docs/F83_CONFIDENTIAL_ANON_REPORT.md`.
- **F82 (2026-12-12):** giao dịch ẩn danh do người gửi chọn (one-time outputs script v2, sealed tới curve25519 key suy ra từ Ed25519 seed; `wallet anon-address`); suite 14.286. Report: `docs/F82_ANON_TRANSACTIONS_REPORT.md`.
- **F81 (2026-12-11/12):** pool share accounting v2, sync chunk retry, persistent validation pool; toàn bộ stack f62→f81 fast-forward vào `main`. Suite 13.995. Report: `docs/F81_COMPLETE_REMAINING_REPORT.md`.
- **v1.0.0-rc1 (2026-12-12):** chuẩn bị public — bump version 1.0.0-rc1, README/release notes viết lại theo trạng thái thật, runbook mở Public Testnet sẵn sàng (tham số vẫn PROPOSED chờ owner ký duyệt đóng băng genesis), unsigned release artifacts + SHA256SUMS. Chưa mainnet, chưa công bố testnet, chưa audit độc lập.

## Hàng đợi tiếp theo

Xem `TASK_QUEUE.md` mục "Cập nhật" (T-13 trở đi): undo data + UTXO
persistence, pruning, P2P header-sync/peer discovery, RPC TLS, testnet,
independent audit (bên thứ ba).
