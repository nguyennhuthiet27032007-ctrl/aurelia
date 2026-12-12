# COIN_COMPARISON.md — Aurelia vs major coins (F68 iteration 2)

Fair-comparison rules (§10 of F68): algorithm-level numbers are measured on
this host where stated; network-level properties of other chains are
public protocol facts, not measurements; no claim is made from comparing a
lab node to a live network. Aurelia column states **code reality at
`f68-beyond-bitcoin`**, including what is prototype/proposed vs active.

## Comparison table

| Dimension | Bitcoin | Litecoin | Dogecoin | Monero | Zcash | Ethereum (post-Merge) | **Aurelia** |
|---|---|---|---|---|---|---|---|
| Consensus | PoW SHA-256 | PoW Scrypt | PoW Scrypt (merged-mined) | PoW RandomX (CPU-oriented) | PoW Equihash | PoS (validators) | PoW SHA3-512, CPU-friendly today |
| Block time | 600 s | 150 s | 60 s | 120 s | 75 s | 12 s slots | 600 s now; **480 s proposed** (§F68 report) |
| Difficulty adjustment | 2016-block retarget | 2016-block (DigiShield lineage) | 240 blocks→1/day era adjustments | per-block LWMA-class | ASERT96 (since Blossom) | n/a (PoS issuance/attestation schedule) | AUR-DIFF-1 2016-block now; ASERT-style prototype simulated, **not activated** |
| Signature scheme | ECDSA secp256k1 | ECDSA | ECDSA | Ed25519 (ring sigs for privacy) | ECDSA/RedPallas (shielded) | ECDSA secp256k1 | **ML-DSA-65 (FIPS 204) primary**, SLH-DSA backup, Ed25519 legacy regtest-only |
| Signature size | ~64–72 B | ~64–72 B | ~64–72 B | ~64 B + ring members | ~64 B + proof overhead shielded | ~65 B | **3.309 B** (measured cost of PQ) |
| Verify cost (same-host C-level) | ~54 µs (P-256 OpenSSL proxy) | same family | same family | Ed25519-class ~74 µs measured here | — | ECDSA-class | ML-DSA-65 **99 µs** (~1,8× ECDSA) |
| Max supply | 21.000.000 BTC | 84.000.000 LTC | vô hạn (inflation cố định) | ~18,4M đuôi phát hành 0,6 XMR/block | 21.000.000 ZEC | không cap cứng (issuance động) | **50.000.000 AUR cố định**, phát hành bậc hai (xem cảnh báo N bên dưới) |
| Emission shape | halving 4 năm | halving 4 năm | hằng số | giảm dần + tail | halving | động theo stake | **bậc hai liền mạch**, không vách halving |
| Privacy giao thức | không | không (MWEB tuỳ chọn) | không | mặc định (ring/CT stealth) | tuỳ chọn shielded | không | không (đường công khai; không có privacy layer) |
| Smart contracts | hạn chế (Script) | hạn chế | không | không | không | đầy đủ (EVM) | không (Layer-1 thanh toán thuần) |
| Finality | xác suất (6 conf) | xác suất | xác suất | xác suất | xác suất | xác suất kinh tế (~2 epoch ≈13 phút) | xác suất (chainwork) |
| Trạng thái mạng | live 2009–, hashrate khổng lồ | live 2011– | live 2013–, merged mining | live 2014– | live 2016– | live, PoS từ 2022 | **pre-release; chưa có mạng công khai** |

## Where Aurelia is demonstrably ahead (mechanism-level, not marketing)

1. **Post-quantum signatures in production paths today** (giao dịch + danh
   tính mạng), trong khi Bitcoin/đồng lớn chưa có PQ signing đang hoạt động.
   Đánh đổi định lượng: verify chỉ chậm ~1,8× ECDSA, nhưng dung lượng chữ ký
   lớn ~46× → sức chứa giao dịch/block thấp hơn đáng kể ở cùng giới hạn trọng lượng.
2. **Difficulty là consensus rule được thực thi theo nhánh** (F64-01) với
   kiểm chứng tương thích lịch sử (F65) — ngang bằng Bitcoin về nguyên tắc
   (Bitcoin cũng thực thi nBits), hơn ở chỗ anchored per-branch đã được kiểm chứng bằng differential test.
3. **Danh tính peer có xác thực (AUTH2)** trên transcript bind genesis —
   Bitcoin P2P không có lớp này.
4. **Accumulator trạng thái (MMR+SMT) + witness** tích hợp trong node —
   Bitcoin không có trong giao thức lõi.
5. **Phát hành liền mạch không vách halving** — mô phỏng cho thấy ngân sách an ninh suy giảm êm (xem F68 report §6); đây là lựa chọn kinh tế có chủ đích, không phải bằng chứng vượt trội tuyệt đối.

## Where Aurelia is behind (ghi thẳng)

- **Ngân sách an ninh bằng đô la:** ở $1/AUR ≈ $100k/năm phát hành giai đoạn đầu; chi phí tấn công điện tại cân bằng ~$11/giờ (mô hình, F68 §6). Bitcoin lớn hơn nhiều bậc độ lớn.
- **Hạ tầng đào:** SHA3-512 chưa có ASIC/GPU miner (CPU đo được 0,89 MH/s/core); hiệu quả J/hash thua xa SHA-256 ASIC trưởng thành (khác thuật toán nên chỉ so sánh ở tầng thị trường phần cứng có thể tồn tại).
- **Thông lượng giao dịch:** chữ ký PQ lớn → ít giao dịch/block hơn ở cùng trọng lượng.
- **Privacy/smart-contract/thanh khoản:** không có; hệ sinh thái chưa tồn tại.
- **Tuổi đời kiểm chứng:** 0 lần kiểm toán độc lập; chưa có mainnet.

## Cảnh báo tiền tệ từ vòng lặp này (phát hiện ở F68, cần owner chốt)

Với N=52.596.000 block hiện tại: ở 600 giây/block, phát hành kéo dài **~1000 năm**; ở 480 giây vẫn ~800 năm. Con số 52.596.000 trùng đúng số phút trong 100 năm — khả năng cao đơn vị bị lệch 10×. Các lựa chọn đặt trước genesis (quyết định owner, F68 không tự chọn): giữ nguyên (đuôi 800–1000 năm), giảm N ≈5,26M (≈100 năm ở 600s) hoặc ≈6,58M (≈100 năm ở 480s). Toàn bộ phân tích ở `docs/F68_BEYOND_BITCOIN_REPORT.md` §4/§8.

## Vòng lặp cải thiện đã chạy trong đợt này (iteration log)

| Vòng | Thay đổi | Bằng chứng |
|---|---|---|
| 1 | F64-01 difficulty enforcement; F66-A001 fix; F67 manifest gate | unit + live campaign (xem các báo cáo F64–F67) |
| 2 (F68) | ASERT prototype (chưa kích hoạt) + mempool fee-stats endpoint + randomized differential (200 cases) + benchmarks cùng điều kiện | `test_asert_prototype`, `test_mempool_fee_stats`, `test_differential_randomized`; bench `aurelia_bench` |

Tiêu chí vòng tiếp theo (không tự ý kích hoạt): chốt N/interval/ASERT-or-AUR-DIFF-1 tại genesis bởi owner; header-retention cho F65-01; independent audit. Vòng lặp dừng tại đây cho tới khi có quyết định trên — mọi cải tiến còn lại đều là lựa chọn chính sách, không phải việc kỹ thuật tự quyết.

## F69 update (supersedes the capacity rows above where they conflict)

Full report: `docs/F69_PQ_CAPACITY_REPORT.md` (branch
`f69-pq-capacity`, pre-genesis, suite 11.524 checks green, live smoke
PASS).

- **Tx/block capacity:** witness-discounted weight (4*stripped+witness,
  16 MiWU ceiling) → ~2.960 typical 1-input spends/block (was ~780).
  Bitcoin-class tx/block count, at up to 4× worst-case serialized
  bytes; still ~6 tx/s ceiling vs Ethereum/Solana far ahead.
- **Same-key multi-input spends:** one ML-DSA signature authorizes
  the whole input set (measured 20-input consolidation: 17× smaller,
  35× faster to validate). No BTC/ETH/SOL base rule offers this.
- **Miner software efficiency:** 585k → 3,30M H/s/core (5,6×) by
  prefix-absorbed context-copy hashing; ASIC gap (different algorithm)
  unchanged and not claimed.
- Still behind, unchanged from F68: dollar security budget at small
  valuations, no privacy/smart contracts/liquidity, no independent
  audit, no public network. Owner-gated items (genesis freeze, testnet
  parameters, GPG key) untouched.

## F70 update (revealed-key omission, branch f70-revealed-keys)

Full report: `docs/F70_REVEALED_KEYS_REPORT.md`. Suite 11.973 checks
green; live smoke PASS.

- **Repeat spends carry signature-only witness** once a key was
  revealed by an earlier spend on the branch (index carried in tip
  state and snapshot v3): typical spend 5.370 B/5.667 WU →
  **3.416 B/3.713 WU**; block capacity ~2.960 → **~4.518 tx/block**
  (~9,4 tx/s ceiling). Bitcoin has no equivalent omission (pubkey on
  every P2PKH spend); Ethereum/Solana account models never carried
  per-input pubkeys — Aurelia's remaining PQ tax is the 3.309 B
  signature itself.
- Determinism: omission valid iff revealed earlier on the same branch
  (fork test: invalid before the reveal block on that branch, valid
  after); snapshot-seeded nodes carry the index in snapshot v3.
- Still behind, unchanged: dollar security budget at small cap, no
  privacy/smart-contracts/liquidity, no independent audit, no public
  network; owner-gated genesis/testnet/GPG decisions untouched.

## F71 update (GPU mining, branch f71-gpu-miner)

Full report: `docs/F71_GPU_MINER_REPORT.md`. Suite 11.979 checks green
(GPU checks run on this host, skipped in GPU-less CI); live smoke PASS.

- **Mining hardware:** OpenCL GPU miner (runtime-loaded, no SDK)
  measured on this host's RTX 2050: **265 MH/s** vs CPU PowSearcher
  3,37 MH/s/core (~54 MH/s whole-machine class). Found nonces are
  re-verified canonically; AURELIA_GPU=0 disables.
- Bitcoin GPUs were obsoleted by SHA-256 ASICs (~2013); Ethereum GPU
  mining ended at the Merge. SHA3-512 has no commercial ASIC today, so
  CPU/GPU is the accessible tier at Aurelia's launch — a temporary
  window (as with every PoW chain), explicitly not claimed as
  permanent ASIC resistance.
- Still behind, unchanged: dollar security budget, throughput vs
  ETH/SOL, no privacy/smart-contracts/liquidity, no independent
  audit, no public network.

## F72 update (fee markets + node cost, branch f72-fee-market)

Full report: `docs/F72_FEE_MARKET_REPORT.md`. Suite 12.001 checks
green; live smoke PASS.

- **Fee market:** dynamic base fee (±12.5%/block toward 50% weight,
  mempool policy, nothing burned — burn is an owner decision) +
  ancestor-feerate package assembly with CPFP, matching the
  Bitcoin-Core/EIP-1559 mechanisms Aurelia previously lacked
  (static load threshold + map-order selection).
- **Node cost honesty:** 16 MiWU ⇒ ~1,05 TB/yr theoretical maximum
  chain growth at full blocks vs Bitcoin ~210 GB/yr at its cap;
  pruning + snapshot sync are the mitigations. Capacity was bought
  with worst-case node cost — explicit genesis tradeoff.
- **Sync:** headers-first + snapshot import present; parallel block
  download window absent (sequential single-flight fetch) — recorded
  as the next networking gap.

## F73 update (IBLT mempool reconciliation, branch f73-iblt-sync)

Full report: `docs/F73_IBLT_SYNC_REPORT.md`. Suite 12.014 checks
green; live smoke PASS.

- **Mempool sync bandwidth:** Erlay-style one-way IBLT sketch pull
  (Bitcoin Core's Erlay remains research/unmerged; deployed Core,
  Ethereum announce, and Aurelia pre-F73 all ship full-hash
  inventories). Measured at 10k-tx mempools: 43 KB sketch recovers
  differences up to ~1% exactly (7,4× less than full 320 KB
  inventory, full coverage vs the old 2.000-tx cap); larger
  divergences fall back to inventory in the same round.
- Sync remains headers-first sequential block fetch (parallel
  download window still the open networking item, F72 §3).
- Still behind, unchanged: throughput vs ETH/SOL, dollar security
  budget, privacy/smart-contracts, independent audit, public network.

## F74 update (pipelined block download, branch f74-sync-pipeline)

Full report: `docs/F74_SYNC_PIPELINE_REPORT.md`. Suite 12.014 checks
green; live smoke PASS.

- **Sync:** block download pipelined over one connection (window 8
  default, tunable via AURELIA_SYNC_PIPELINE): measured at 50 ms RTT
  proxy latency, 300-block sync 18,70 s → **6,12 s** (window 32:
  2,43 s). Matches Bitcoin Core's parallelism property (Core also
  spreads across peers — remaining gap).
- With F73's IBLT pull, both bandwidth terms of a sync round
  (blocks + mempool reconciliation) are now sub-linear in the naive
  measure: O(blocks/window) round trips, O(difference) sketch bytes.

## F75 update (GPU kernel variants + Linux port, branch f75-gpu-v2)

Full report: `docs/F75_GPU_V2_REPORT.md`. Suite 12.014 checks green;
live smoke PASS; Linux build verified by CI compile.

- Three OpenCL Keccak kernels ship with per-driver selection +
  canonical self-check: array (F71) 265 MH/s, 64-bit register
  265–289 MH/s, 32-bit split-lane **294 MH/s** on this RTX 2050 —
  all in one band: the limiter is consumer INT64 throughput, not
  kernel structure. Grid-size sweep flat (251–289 MH/s).
- Linux now loads OpenCL via dlopen (same kernels/self-checks/CPU
  fallback); Windows path unchanged.

## F76 update (sync round 2, branch f76-sync-round2)

Full report: `docs/F76_SYNC_ROUND2_REPORT.md`. Suite 12.025 checks
green; live smoke PASS.

- **Compact subrounds pipelined:** bulk sync no longer pays one
  getblocktxns RTT per tx-bearing block. Measured (50 ms RTT proxy,
  190-block chain with 60 tx blocks): 14,98 s sequential → 7,50 s
  (F74 pipeline) → **4,79 s** (F76).
- **IBLT escalation:** one budget-guarded 8x retry converts the
  10%-difference case from fallback to exact recovery (387 KB total
  vs 320 KB full inventory — full coverage vs the 2.000 cap);
  responder declines sketches that would cost more than inventory.
- Remaining sync gap: cross-peer parallel download.

## F77 update (parallel block download, branch f77-parallel-sync)

Full report: `docs/F77_PARALLEL_SYNC_REPORT.md`. Suite 12.025 checks
green; live smoke PASS (parallel path exercised).

- **Sync download:** up to 4 connections fetch height ranges in
  parallel (same peer, blocks hash-pinned to the primary's validated
  headers); acceptance stays in height order, buffering bounded.
  Measured (50 ms RTT proxy, 190-block tx chain): 14,98 s sequential
  → 5,26 s single-conn pipeline → **2,32 s parallel×4** (×8 no gain).
  Bitcoin Core parity on parallelism; cross-peer spreading remaining.

## F78 update (cross-peer parallel download, branch f78-cross-peer)

Full report: `docs/F78_CROSS_PEER_REPORT.md`. Suite 12.025 checks
green; live smoke PASS (book-endpoint workers exercised).

- **Sync download spreads across peers:** extra workers connect to
  book/env endpoints (not just the primary), retire at their own tip,
  and every block stays hash-pinned to the primary's validated
  headers (fallback path now hash-checked too). Measured with a
  slowed primary + fast secondary: 2,34 s → **1,71 s** (190-block
  tx chain, identical tip). Bitcoin Core parity on this axis.

## F79 update (complete-the-queue round, branch f79-complete-all)

Full report: `docs/F79_COMPLETE_ALL_REPORT.md`. Suite 12.037 checks
green; live smoke PASS; pool relay live-tested.

- **Adaptive sync sizing:** pipeline window + worker count derived
  from measured RTT (50 ms-class link -> window 20-24, workers 5-6;
  loopback -> sequential). Env overrides retained.
- **Peer scoring:** book endpoints ordered by existing quality
  scores; per-chunk success +0.05 / failure −0.25 updates.
- **IBLT bidirectional:** back-sketch in the same round converges
  both mempool directions per round trip (was alternating rounds).
- **Pool relay v1:** `poolserve`/`poolmine` job distribution +
  solution submit over a separate framing magic; GPU/CPU search;
  742 accepted blocks in 20 s live on regtest. No share accounting
  yet; base-fee burn remains an owner decision (not taken).

## F80 update (parallel block execution, branch f80-parallel-block-execution)

Full report: `docs/F80_PARALLEL_BLOCK_EXECUTION_REPORT.md`. Suite
12.332 checks green locally and on CI run 48951405083 (both jobs,
incl. TSan).

- **Deterministic parallel block execution:** transactions are
  grouped into UTXO-dependency levels and validated level-by-level
  in parallel against an immutable view, committed in canonical
  block order. Any anomaly (double-spend, duplicate txid, backward
  edge, cycle, same-level pubkey omission, worker failure) falls
  back to the sequential reference path with identical verdict and
  error string.
- **Threshold, honestly measured:** on a 12-tx Ed25519 block the
  parallel path is *slower* (0.133 ms sequential vs 0.425 ms at 4
  workers — thread-spawn per level dominates), so the production
  default engages only at ≥64 spends (env-tunable). Bitcoin Core
  has no parallel block execution at all; Aurelia now has a
  deterministic, equivalence-tested version gated to where it pays.

## F81 update (complete-the-queue + landing, branch f81-complete-remaining)

Full report: `docs/F81_COMPLETE_REMAINING_REPORT.md`. Suite 13.995
checks green; stack fast-forwarded to `main` after branch CI.

- **Pool share accounting v2:** share target = block target << 16
  bits; `kPoolShare` submit/ack-2 counting per miner connection;
  poolmine rate-limited 1 share/2 s on CPU and GPU. Live (testnet,
  25 s): 1123 blocks, 12 shares, 0 rejected.
- **Sync chunk retry:** failed chunks requeue onto surviving
  connections (3 attempts) instead of aborting the round; sabotage
  live test (workers severed mid-fetch) still synced 600/600.
- **Persistent validation pool:** F52 + F80 share one thread pool;
  no per-block/per-level spawns.
- Remaining open items are owner decisions only (fee burn, genesis
  freeze, testnet params, GPG, audit).

## F82 update (sender-chosen anonymous payments, main)

Full report: `docs/F82_ANON_TRANSACTIONS_REPORT.md`. Suite 14.286 checks.

- **Anonymous mode per payment, sender's choice:** paying an
  anonymous address creates a one-time-key output (script v2) sealed
  to the recipient; unlinkable to their long-term key. Public
  payments unchanged. Amounts remain public; sender linkability
  unchanged (stated plainly in the report — no ring signatures or
  confidential amounts attempted).

## F83 update (confidential amounts in anonymous mode, main)

Full report: `docs/F83_CONFIDENTIAL_ANON_REPORT.md`. Suite 14.617 checks.

- **Anonymous now hides the amount too:** Pedersen commitments +
  per-output range proofs (script v3); balance equation replaces
  plaintext sums, fee 0 in CT mode. Sender/recipient keys and values
  hidden; input-output graph edges remain (ring signatures not
  attempted — stated plainly).
- Phantom-fee guards in block validation, miner fee accounting and
  mempool; coinbase cannot create confidential outputs.

## F84 update (ring signatures + CT fees, main)

Full report: `docs/F84_RING_AND_FEES_REPORT.md`. Suite 14.931 checks.

- **Sender anonymity:** MLSAG ring spends (11-member sets from
  ring-capable CT coins) with key-image double-spend registry in
  ChainState + snapshot v4. Anonymous payments now hide sender,
  recipient and amount; graph edges are hidden for ring spends.
- **CT fees:** explicit fee in the CT balance equation, honored by
  validation, miner and mempool (wallet via `AURELIA_SEND_FEE`).

## F85 update (self-healing core + v1.0.0-rc1 prep, main)

Full report: `docs/F85_SELF_REPAIR_REPORT.md`. Suite 15.210 checks.

- `aurelia doctor` diagnoses snapshot/index integrity against a full
  replay and can rewrite the snapshot from replayed state.
- Mempool janitor thread revalidates/evicts stale txs every 30 s;
  validation pool self-probes once and falls back to sequential
  execution if unhealthy.
- Version bumped to 1.0.0-rc1; testnet launch runbook prepared
  (parameters still PROPOSED pending owner freeze approval).

## F86 update (self-defense + safe self-upgrade, main)

Full report: `docs/F86_SELF_DEFENSE_REPORT.md`. Suite 15.226 checks.

- Startup self-repair: manifest mismatch discards the snapshot and
  replays history (fail-closed only when bodies are pruned);
  doctor repairs are reload-verified before being trusted.
- Invalid-block spam now strikes toward IP bans; peer/dial/miner
  threads sit behind exception firewalls.
- `scripts/self_upgrade.sh`: checksum (+optional GPG) verified,
  downgrade-refusing, backup/swap/smoke-test/rollback binary
  upgrades; storage never touched. `aurelia version` added.
