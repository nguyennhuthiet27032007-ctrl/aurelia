# F68_BENCHMARKS.md — Fair-condition benchmarks (measured on this host)

Conditions: Windows host of the F66 campaign (CPU as-is, single-thread
unless stated), Aurelia Release build `build/f68-test` + `aurelia_bench`
(F68), OpenSSL 4.1.0 CLI, Python `cryptography` (counts Python overhead —
labelled separately). **No network-wide comparisons to Bitcoin's live
network are made**; comparisons are algorithm/implementation-level only,
under identical host conditions where stated.

## 1. Hashing (miner inner loop)

| Primitive | Measured | Notes |
|---|---|---|
| SHA3-512 (Aurelia header hash, EVP, 216 B input) | **893.147 H/s** (1,12 µs/hash, single core) | `aurelia_bench`; expected time for mainnet genesis difficulty (2³² hashes) ≈ 80 phút/core |
| SHA-256 (Bitcoin) | NOT MEASURED on this host with a Bitcoin miner | No SHA-256 PoW miner implemented here; literature ASIC figures are a different hardware class and are **not** used as a comparison |

Efficiency: ≈13.700 H/s mỗi watt ở giả định 65 W/core (scenario input, không phải đo điện thật). ASIC SHA-256 hiện đại đạt thứ tự ~10⁶ H/J — khác thuật toán/khác thời đại phần cứng, chỉ nêu để thấy khoảng cách hạ tầng, không dùng để tuyên bố thắng/thua.

## 2. Chữ ký — chi phí & dung lượng (cùng máy)

| Thuật toán | Ký | Verify | Kích thước chữ ký | Khóa công khai |
|---|---|---|---|---|
| Ed25519 (libsodium, qua Aurelia) | 25,6 µs | 74,3 µs | 64 B | 32 B |
| ECDSA P-256 (OpenSSL speed, C) | ~17,5 µs (57.256/s) | ~54 µs (18.433/s) | ~64 B compact / 72 B DER | 33–65 B |
| ECDSA secp256k1 (Python cryptography, gồm overhead Python) | 274 µs | 239 µs | 72 B (DER mẫu) | 33 B compressed |
| **ML-DSA-65 (Aurelia, mặc định mạng thật)** | **310 µs** | **99 µs** | **3.309 B** | **1.952 B** |
| SLH-DSA-128s (OpenSSL EVP qua Aurelia) | 223.072 µs | 268 µs | 7.856 B | 32 B |

Đọc đúng: ML-DSA-65 verify (≈99µs) chỉ chậm hơn ECDSA C-level ~1,8× — chấp nhận được cho validation; **điểm yếu thật là dung lượng**: một input ML-DSA mang theo ~3,4 KB (chữ ký + khóa công khai trong witness) so với ~0,1 KB ECDSA, tức là sức chứa giao dịch trên mỗi block (giới hạn 4 MiB) thấp hơn khoảng 30–40× ở cùng mẫu giao dịch. Đây là cái giá đã biết của hậu lượng tử ngắn hạn; SLH-DSA ký chậm hơn ~700× so với ML-DSA nên không thể là mặc định thực tế cho giao dịch thường (dù hợp làm phương án dự phòng khẩn cấp).

## 3. Đồng bộ & lan truyền (LAN loopback, chain thử nghiệm)

| Chỉ số | Đo thật | Điều kiện |
|---|---|---|
| Mine 20 block (regtest, local) | 0,53 s | `aurelia mine` trên storage cục bộ |
| Sync 20 block từ node sống | 0,62 s | loopback, sau khi warm |
| Block ở height ~600 với ML-DSA txs | sync-copy hoàn tất trong các chu kỳ convergence (giây) | campaign quan sát |
| Tuyên truyền WAN | NOT TESTED | không có hạ tầng WAN trong đợt này; không suy diễn |

## 4. Tăng trưởng lưu trữ (đo từ campaign thật)

- Thư mục node sau ~700 block (coinbase-only, regtest): ~3,4 MB/node (LevelDB + accumulators + peer book) ⇒ ~5 KB/block ở mẫu thử nghiệm này. Block chứa giao dịch thật sẽ lớn hơn theo trọng lượng block (tối đa 4 MiB/block) — tốc độ tăng trưởng dài hạn là hàm của mức sử dụng block, không có một con số duy nhất.
- UTXO set trong chiến dịch tăng tuyến tính theo số block (coinbase chưa tiêu) — đúng bản chất UTXO không prune ở tầng node đầy đủ; MMR/SMT tồn tại để chứng minh trạng thái mà không cần tải lại toàn bộ lịch sử (khi snapshot được tin cậy — xem F65-01).

## 5. Độ trễ xác nhận (mô hình, không phải đo mạng thật)

Xác nhận kỳ vọng cho k block = k × interval (bảng ở báo cáo chính §4). Trên mạng thật còn cộng thời gian lan truyền (đo LAN ở trên cho thấy không đáng kể so với interval; WAN chưa đo).

## Giới hạn của các số trên

Single-host, single-thread (trừ miner đa luồng cục bộ), build Release chưa tối ưu vi kiến trúc, chưa có GPU miner (GPU NOT TESTED — chưa tồn tại implementation), chưa có ASIC. Các so sánh "vượt Bitcoin" trong báo cáo F68 chính chỉ dùng các số cùng điều kiện này và ghi rõ hạng mục nào là định tính (đã triển khai) so với định lượng (đã đo).

## Iteration notes (post-initial measurements)

- **ASERT halflife sweep** (`scripts/f68_simulations.py` →
  `artifacts/adversarial/f68/simulations.json`): recovery after −50%
  hashrate shock = 175 blocks @48, **290 @96 (chosen)**, 524 @192, 995 @384.
  96 blocks (≈12,8 giờ ở 480s) giữ lại vì halflife ngắn hơn nhạy hơn với
  nhiễu timestamp ngắn hạn trong khi lợi ích hồi phục thêm ~1 ngày không
  đáng kể so với rủi ro dao động.
- **Mempool fee estimation** (`/feeestimate`, RPC): ước lượng từ phân phối
  phí suất thực trong mempool tại thời điểm truy vấn; mempool rỗng → 0.
  Đã kiểm chứng sống trên bản copy (endpoint + 400 khi tham số sai).
- Các cải tiến vòng 3–4 (orphan pool, RBF-lite, fee-under-load, /metrics,
  miner mempool-sync) không làm thay đổi các số đo cốt lõi ở trên (hash/
  chữ ký không đổi); suite sau vòng 4: 10.725 checks, 0 failures.
- **Iteration 5 measurements** (`aurelia_bench`, same host): block-accept
  throughput on regtest = **20.287 empty blocks/s**, **5.478 blocks/s** với
  1 giao dịch ML-DSA/block (single-thread, đường validation+apply thật qua
  ChainState). Đây là cận trên của throughput xác thực cục bộ, không phải
  thông lượng mạng (mạng còn bị giới hạn bởi interval 480s và dung lượng chữ ký).
- **Peer diversity:** outbound dial nay giới hạn theo tiền tố /24 (IPv4) và
  4 hextet đầu (IPv6) ở mức 4 kết nối đồng thời (trước đây theo octet đầu
  tiên) — kiểm chứng sống bằng minersync hai node trên binary mới.
- **Iteration 6 measurements** (`aurelia_bench`, regtest, while the 24h
  campaign runs on the same host — treat as lower bounds under load):
  empty-block accept 17.952/s; 1-tx ML-DSA blocks 4.818/s; one 100-tx
  ML-DSA block accepted at **20.488 tx/s** (parallel signature
  pre-verification in the acceptance path). Miner mempool inclusion
  (package mining, multi-pass selection) verified live end-to-end.

## F69 addendum (branch f69-pq-capacity, same host/build)

Detailed report: `docs/F69_PQ_CAPACITY_REPORT.md`. Headline deltas,
measured with `aurelia_bench` on this host (possibly shared with the
F66 campaign — lower bounds):

- PoW inner loop: canonical `BlockHeader::hash()` 585k H/s/core →
  `PowSearcher` **3,30M H/s/core (5,6×)** via prefix-absorbed EVP
  context copy; bit-identical verdicts unit-tested.
- 20-input same-key consolidation (aggregate signature): serialized
  106.260 B → **6.225 B**, weight 108.837 → **8.802 WU**, sign
  8,58 ms → **0,76 ms**, validate 4,91 ms → **0,14 ms**.
- Block capacity (typical 1-input ML-DSA spend): 781 tx/block at the
  old 4 MiB raw-byte cap → **2.960 tx/block** at 16 MiWU
  witness-discounted weight.
- Suite after F69: 11.524 checks, 0 failures; live multi-node
  integration smoke PASS.

## F70 addendum (branch f70-revealed-keys)

- Revealed-key spend (bench, fresh regtest chain end-to-end):
  ser 5.370 B → **3.416 B**, weight 5.667 → **3.713 WU**;
  capacity @16 MiWU 2.960 → **4.518 tx/block**.
- PowSearcher re-measured 4,04M H/s/core this run (host variance;
  F69 measured 3,30M). Suite: 11.973 checks, 0 failures.

## F71 addendum (branch f71-gpu-miner, RTX 2050 this host)

- GPU OpenCL PoW: **265,1 MH/s** (50M-attempt full scan, all-zero
  target) vs PowSearcher 3,37M H/s/core this run. Kernel is
  1-permutation/attempt via host-absorbed prefix state; not yet
  register-optimized. Suite: 11.979 checks, 0 failures.

## F72 addendum (branch f72-fee-market)

- Fee-market scenario (unit, this build): CPFP package feerate
  ~150/unit vs standalone 100/unit vs parent-alone ~0.25/unit →
  selection [parent, child, standalone]; packages never split.
- Base fee: seeds 10.000/KB on first >50%-weight block, ±12.5%/block,
  estimator floored while active. Suite: 12.001 checks, 0 failures.

## F73 addendum (branch f73-iblt-sync)

- IBLT vs inventory at N=10.000 (simulated sets, decode measured):
  sketch 43.016 B decodes diffs 0/10/100 exactly; 1.000/5.000 fall
  back. Full inventory = 320.000 B; wire-capped (2.000) = 64.000 B.
  Build+subtract+decode ~10 ms per 10k set. Suite: 12.014 checks.

## F74 addendum (branch f74-sync-pipeline)

- Sync 300 empty regtest blocks through a 25ms/chunk-each-way proxy:
  pipeline=1 18,70 s, =8 (default) 6,12 s, =32 2,43 s; identical tip.
  Loopback (no added latency) neutral by construction.

## F75 addendum (branch f75-gpu-v2, RTX 2050)

- Kernel variants (50M scans): array 265,1M; reg 264,8–287,2M
  (grid sweep flat); reg32 split-lane 293,7M H/s. INT64-bound.
- Suite: 12.014 checks, 0 failures.

## F76 addendum (branch f76-sync-round2)

- Sync (proxy 25ms/chunk/dir, 190 blocks/60 tx-blocks): sequential
  14,98 s; pipeline8 serial-subround 7,50 s; pipeline8 pipelined
  subrounds **4,79 s** (rerun 5,16 s). Same tip all runs.
- IBLT with retry: diff 0–1% one-shot 43.016 B; 10% recovers on retry
  (387.088 B total); 50% falls back. Suite: 12.025 checks.

## F77 addendum (branch f77-parallel-sync)

- Sync (proxy, 190-block tx chain): parallel=0 5,26 s; parallel=4
  (default) **2,32 s**; parallel=8 2,71 s. Same tip all runs.
  Suite: 12.025 checks, 0 failures.

## F78 addendum (branch f78-cross-peer)

- Sync (proxy on primary only, 190-block tx chain): all-slow workers
  2,34 s; extras to fast secondary 1,71 s. Suite: 12.025 checks.

## F79 addendum (branch f79-complete-all)

- Adaptive sync (proxy 50ms RTT): measured rtt~55ms -> pipeline=24
  workers=6; 190-block sync 2,05 s. Pool relay live: 742 blocks
  accepted in 20 s (regtest, GPU poolmine). Suite: 12.037 checks.

## F80 addendum (branch f80-parallel-block-execution)

- Parallel block execution, 12-tx Ed25519 block, 200 reps:
  1 worker 0,133 ms/block; 4 workers 0,425 ms; 8 workers 0,618 ms
  (per-level thread spawn dominates small blocks -> production
  default threshold 64 spends, env AURELIA_PARALLEL_MIN_TXS).
- Suite: 12.332 checks. CI run 48951405083 green incl. linux-fuzz-tsan.

## F81 addendum (branch f81-complete-remaining)

- Pool live (testnet params, GPU, 25 s): 1123 blocks accepted,
  12 shares counted (1/2 s limit), 0 rejected. Suite: 13.995 checks.
- Sync under sabotage proxy (extra workers severed at 20.134 bytes):
  600-block regtest sync completed via chunk retry, tip identical.
