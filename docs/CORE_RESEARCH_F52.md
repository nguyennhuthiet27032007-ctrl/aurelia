# CORE_RESEARCH_F52.md — Nghiên cứu thuật toán lõi, dọn dẹp và cải tiến đã triển khai

Status: **F52 research + implementation record.** Mọi tuyên bố dưới đây phân
biệt: (a) kết quả đã đo trên code này, (b) tính chất đã biết trong văn hiến,
(c) đề xuất chưa triển khai. Không có thuật toán mới nào được đưa vào
consensus production path khi chưa có chứng minh + kiểm thử; mainnet
genesis và consensus rules không bị thay đổi ở đợt này.

## Phần I — Đối chiếu các hướng nghiên cứu

### 1. Proof of Work / difficulty adjustment
- Bitcoin: SHA-256d, retarget 2016 khối theo tổng thời gian chu kỳ, kẹp
  [1/4, 4×]; MTP-11 chống timestamp manipulation. Điểm yếu đã biết: retarget
  tuyến tính phản ứng chậm với sốc hashrate; giới hạn 4× tạo cửa sổ lệch dài.
- Litecoin: scrypt (memory-hard nhẹ) — ASIC ra đời sau (2014) chứng minh
  "memory-hard nhẹ" không ngăn được chuyên môn hoá phần cứng.
- Monero: RandomX (CPU-oriented, dataset 2GB) — bằng chứng thực tế rằng
  tối ưu cho CPU đại trà có thể giữ đào phi tập trung, đổi lại kích thước
  dataset và độ phức tạp triển khai cao.
- ASERT (đề xuất cho BCH): hàm mũ theo thời gian tuyệt đối, phản ứng tức
  thì theo từng khối, không có chu kỳ 2016. Aurelia hiện dùng AUR-DIFF-1
  kiểu chu kỳ với vector kiểm thử độc lập.
- Đánh giá cho Aurelia: giữ nguyên difficulty/PoW (đổi thuật toán là thay
  đổi consensus — chỉ làm khi có quyết định riêng). Hướng cải tiến an toàn
  đã làm ở F52 nằm ở *xác thực* (mục 5 bên dưới), không nằm ở thuật toán băm.

### 2. Post-quantum cryptography / crypto agility
- ML-DSA (FIPS 204) là chữ ký chính của Aurelia; SLH-DSA (FIPS 205) làm
  phương án đa dạng thuật toán. Điểm yếu chung của họ Dilithium: kích thước
  khóa/chữ ký lớn (ML-DSA-65: pk 1952B, sig 3309B) — chi phí băng thông và
  lưu trữ gấp ~100 lần Ed25519.
- Crypto-agility trong Aurelia: `SignatureAlgorithm` có ID tường minh trong
  tx input, địa chỉ, locking script; `signature_algorithm_supported` là
  điểm kiểm soát duy nhất; legacy Ed25519 bị tắt bởi params trên
  mainnet/testnet. Đây là nền đúng cho việc thêm thuật toán mới (vd hybrid
  ML-DSA+SLH-DSA dạng chữ ký kép khi cần đa dạng hoá giả định) mà không
  sửa định dạng ví.
- Batch verification cho ML-DSA không có dạng cộng tính như Schnorr batch;
  song song hoá theo luồng (F52) là cách tăng thông lượng an toàn, giữ
  nguyên từng phép verify độc lập.

### 3. UTXO accumulator / stateless validation
- Merkle Mountain Range (Todd, 2019): append O(log n), membership proof
  O(log n), rollback tự nhiên theo chiều cao. Utreexo (project của
  Tornado/BU) áp dụng MMR cho UTXO set với cây bụi (forest) và inclusion
  proof mang theo giao dịch.
- Accumulator động RSA (Boneh–Bünz–Fisch 2019): proof hằng số nhưng cần
  trusted setup/cập nhật witness tốn kém — không phù hợp khi không có
  trapdoor đáng tin.
- Đánh giá: MMR của Aurelia (prototype F52, `src/coins/utxo_accumulator`)
  chứng minh được membership/spent-state/rollback ở mức accumulator độc
  lập; việc đưa root MMR vào snapshot commitment là thay đổi định dạng
  snapshot (có thể làm tương thích ngược bằng trường tuỳ chọn) nhưng vẫn
  cần đặc tả + testnet soak dài — xếp loại "prototype đã kiểm chứng cục bộ,
  chưa vào production path".

### 4. Fork choice: Nakamoto vs GHOSTDAG
- GHOSTDAG (Sompolinsky–Zohar 2018, Kaspa): blockDAG, thứ tự topo + trọng số
  k-cluster; cho phép tạo block song song, giảm orphan. Đổi fork choice là
  đổi toàn bộ mô hình dữ liệu (block DAG, chưa-order, pruning theo khối mồ côi).
- Với UTXO chain tuyến tính hiện tại, GHOSTDAG là breaking change toàn diện:
  xếp loại **không khả thi trong phạm vi này**, chỉ ghi nhận đối chiếu.

### 5. Block propagation / orphan rate
- Compact blocks (BIP152): node gửi short-id thay vì tx đầy đủ, node nhận
  tái tạo từ mempool. Aurelia hiện relay block đầy đủ qua header-first sync.
  Compact relay là cải tiến tương thích ngược tốt (thỏa thuận đàm phán),
  nhưng cần mempool đồng bộ tốt để hiệu quả; xếp loại "đã chứng minh, nên làm ở đợt P2P riêng".
- Selfish mining (Eyal–Sirer 2014): ngưỡng sinh lợi < 50% hashrate trong mô
  hình lý thuyết; giảm orphan bằng relay nhanh (compact blocks) gián tiếp
  thu hẹp lợi thế này. Không có biện pháp nào trong phạm vi F52 thay đổi
  được ngưỡng này mà không đổi consensus.

### 6. Parallel validation
- Xác thực chữ ký là phép toán thuần theo (tx, coin đã chi tiêu): có thể
  song song hoá theo chỉ số cố định mà không đổi kết quả. Đây là cải tiến
  đã triển khai ở F52 (mục "Đã triển khai"), giữ nguyên thứ tự áp dụng và
  thứ tự báo lỗi như đường tuần tự.

## Phần II — Kiểm toán dọn dẹp (F52)

Đã kiểm tra build graph (CMake glob + target), include graph, CI, scripts
và runtime dispatch trước mọi xoá. Kết quả:

**Đã xoá (kèm bằng chứng):**
- `miner/` (2 binary `.exe` 2,2MB, `libsodium.dll`, 3 file `.bat`,
  `RUNNING.md`, `mining-guide.md`): đây là gói prototype cũ với CLI
  `minehere`/`BIP39 wallet`/`p2p_node.exe <port> "" B 0` — không tồn tại
  trong source/CMake/CI hiện tại (grep toàn repo: 0 tham chiếu từ code),
  binary không build được lại từ source. Giữ lại chỉ gây hiểu lầm và rủi ro
  chạy nhầm binary cũ. Ghi chú: nếu owner còn dùng gói này cho mục đích
  ngoài repo, bản sao nằm trong lịch sử git trước commit xoá này.
- `emission-schedule.csv`: không được tham chiếu ở đâu; số liệu không khớp
  mô hình cung hiện tại (tổng phát hành 50M AUR trong params) — artifact
  gây nhầm lẫn.
- `favicon.png`: tàn dư web đã gỡ ở các đợt trước, 0 tham chiếu.
- 100 file `*.log` ở gốc thư mục làm việc (untracked, đã bị `.gitignore`
  che): xoá tại chỗ, không vào lịch sử git.

**Đã kiểm tra và GIỮ lại (không xoá vì có đường dùng gián tiếp):**
- Toàn bộ `src/crypto/third_party/dilithium/ref/*` và header
  `src/libsodium/include/sodium/*`: được nạp qua glob CMake và umbrella
  header `sodium.h` — đếm tham chiếu theo basename cho kết quả sai.
- `fuzz/fuzz_mutation_driver.cpp`: không nằm trong CMake/CI nhưng là công
  cụ fuzz thủ công có ghi trong TEST_REPORT (6 seed, 300k vòng đã chạy);
  giữ làm tài liệu công cụ.
- `logo.png`: tài sản thương hiệu của repo.
- Các file doc ít được nhắc tới (`doc/GENESIS.md`…) được giữ; đã bổ sung
  tham chiếu hai chiều thay vì xoá tài liệu.

**Phát hiện kiến trúc (chưa sửa trong đợt này, ghi nhận):**
- `peer_auth_mode()` chỉ còn trả 1/2 (mode "off"/PSK đã gỡ ở F32) — các
  nhánh kiểm tra mode 0 trong code cũ đã được dọn dần; hiện không còn
  đường chết nguy hiểm.
- `kNetMagic` (mainnet) còn làm giá trị mặc định cho API framing không
  mang params — có chủ đích tương thích cho test cũ; đường vận hành thật
  luôn đặt magic theo mạng qua `perform_hello`.

## Phần III — Đã triển khai trong F52 (không đổi consensus)

1. **Signature-verify cache xác định** (`src/crypto/signature.cpp`):
   memoize kết quả của phép kiểm thuần túy theo
   SHA3(alg‖pubkey‖message‖signature), giới hạn 8192 mục (đầy thì xả toàn
   bộ), thread-safe. Cùng một input được xác thực hai lần ở hai tầng
   (mempool → block, reorg) nay trả từ cache; kết quả không bao giờ khác
   phép kiểm gốc. Benchmark: xem Phần IV.
2. **Song song hoá tiền-xác-thực chữ ký trong `validate_block`**
   (`src/consensus/validation.cpp`): phase A resolve coin tuần tự trên
   scratch view (đúng diễn tiến UTXO như bản cũ), phase B verify song song
   theo tx/input với kết quả lưu theo chỉ số, phase C áp dụng tuần tự
   nguyên xi (gồm cả thứ tự và nội dung lỗi). Chỉ kích hoạt khi ≥8 spend
   tx và số luồng >1; env `AURELIA_VALIDATE_THREADS=0` tắt hẳn.
   Kiểm chứng: test equivalence (block hợp lệ 16 spends + block bị sửa
   chữ ký ở tx giữa bị từ chối đúng lỗi) PASS; TSan/ASan qua CI.
3. **UTXO accumulator prototype** (`src/coins/utxo_accumulator.*`):
   MMR cho UTXO + MMR cho spent, membership/spent proofs có verification
   thuần, rollback theo checkpoint chiều cao, rebuild từ CoinsView.
   Property test: xác định theo thứ tự append, proof đúng/sai từng trường
   hợp, rollback khôi phục root cũ, rebuild == incremental theo thứ tự map.
   **Chưa nối vào consensus/snapshot** — xem phân loại ở Phần V.

## Phần IV — Benchmark (cùng máy, cùng workload)

Số liệu đo bằng `.tmp/bench_f52.cpp` (binary tạm, không vào repo):
xem bảng trong `docs/TEST_REPORT.md` mục F52 sau khi chạy.

## Phần V — Phân loại ý tưởng

**Đã chứng minh và đã triển khai:** song song hoá tiền-xác-thực chữ ký;
signature-verify cache; (từ các đợt trước) header-first sync, fork-aware
sync, orphan-persist, snapshot/prune, dual-stack listener.

**Có nghiên cứu, cần thêm đặc tả/kiểm chứng trước production:**
- Đưa MMR root vào UTXO snapshot commitment (định dạng snapshot v3 tuỳ chọn).
- Compact block relay (BIP152-style) cho giảm băng thông/orphan.
- Batch/dedup mempool bằng cùng cache chữ ký ở tầng mempool (đã có lợi từ cache dùng chung).

**Ý tưởng mới ở mức prototype:** UTXO/spent MMR accumulator (module độc lập,
đã có property test; chưa có persistence/crash-recovery của chính nó).

**Không khả thi hoặc rủi ro quá lớn trong phạm vi này:** thay fork choice
sang GHOSTDAG/blockDAG; thay thuật toán PoW (ASIC-evidence chưa có);
accumulator RSA có trusted setup; mọi thay đổi genesis/difficulty — tất cả
đều là breaking change cần quyết định riêng, không áp dụng ở F52.

## Phần VI — Rủi ro còn tồn tại

- ML-DSA-65 kích thước lớn: băng thông block và dung lượng UTXO set tăng
  tuyến tính theo số giao dịch ML-DSA; compact relay là bước giảm tiếp theo có giá trị nhất.
- Parallel pre-verify chỉ tăng tốc khâu chữ ký; các khâu tuần tự khác
  (apply, merkle, PoW header) vẫn là đường gáy khi số tx rất lớn.
- Accumulator prototype chưa persist: crash giữa chừng phải rebuild từ
  CoinsView (mất spent history) — đã ghi rõ trong header module, không
  dùng cho quyết định consensus.
- Fuzzing coverage-guided hiện 120s/lần chạy CI; chiến dịch dài vẫn cần thiết trước mainnet.
