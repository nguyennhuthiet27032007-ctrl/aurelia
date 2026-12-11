# F72_FEE_MARKET_REPORT.md — fee-market comparison and implementation

Branch `f72-fee-market`, base `566c854` (F71). This round first widens
the comparison to three dimensions the earlier reports only touched —
**fee-market mechanics, node cost per year, sync architecture** — then
implements the weakest identified mechanism.

## 1. Fee-market comparison (protocol facts for other chains)

| | Bitcoin | Ethereum | Solana | Monero | **Aurelia pre-F72** | **Aurelia F72** |
|---|---|---|---|---|---|---|
| Base fee | none | EIP-1559, adjusts ≤12.5%/block toward 50% gas target, **burned** | none global (per-signature base) | dynamic from block median sizes | none | **dynamic ±12.5%/block toward 50% weight target (mempool policy)** |
| Priority/tip | whole fee is the bid | tip above base | priority fee per compute unit | whole fee is the bid | whole fee to miner | whole fee to miner (nothing burned) |
| Inclusion rule | auction by feerate | maxFee ≥ base or invalid | auction, account-local markets | penalty zone above median | static min fee only when mempool >90% bytes | **admission floor = base fee; estimator floored at base** |
| Block assembly | ancestor-feerate packages (Core BlockAssembler), CPFP | builders order by tip | scheduler by account locks + priority | miner's choice | map-order multi-pass, packages incidental | **ancestor-feerate packages, atomic, CPFP-capable** |

Why not burn the base fee like Ethereum? Burning changes monetary
policy (supply leaves circulation) — an owner decision, not a
mempool-policy tweak. F72 takes the EIP-1559 *signal* (a congestion
price that rises/falls with block fullness) without the burn: it is
pure admission/pricing policy, consensus and coinbase rules unchanged,
and can be revisited at genesis freeze.

## 2. Node cost per year at protocol-maximum blocks (theoretical maxima)

Serialized bytes per block are bounded by weight on both chains
(serialized ≤ weight), so:

| Chain | Max serialized/block | Blocks/yr | Theoretical max growth/yr |
|---|---|---|---|
| Bitcoin | ~4 MB (4M WU) | 52.560 | ~210 GB/yr |
| **Aurelia** | ~16 MiB (16 MiWU) | 65.700 (480 s) | **~1,05 TB/yr** |
| Ethereum / Solana | gas/account-state bounded, not byte-bounded — not comparable on this axis; both rely on snapshot/pruned serving models | | |

Read honestly: Aurelia bought F69/F70 capacity (4.518 repeat
spends/block) with worst-case bandwidth/storage. Real growth follows
utilization, blocks are bodies-prunable below snapshots with headers
retained (F68), and compact relay (F53) cuts *propagation* bytes, not
stored bytes. A full-maximum Aurelia node is a datacenter-class
machine; a typical-utilization node is not. This is the explicit
price of the 16 MiWU ceiling and belongs in the genesis-parameter
discussion (a lower ceiling trades capacity for cheaper nodes).

## 3. Sync architecture comparison

- **Bitcoin**: headers-first, then parallel block download windows
  across peers, compact blocks.
- **Aurelia (code reality)**: headers-first batch with full header
  chain validation, then **sequential single-flight** block fetch per
  height (compact-block attempt, full-block fallback), plus snapshot
  import for fast start (ETH-snap-like) and periodic mempool inventory
  pull during sync rounds.
- Gap recorded: no parallel download window. Closing it means
  concurrent fetch state machines in the serve loop — deferred as the
  next networking item rather than rushed into this round.

## 4. What F72 implemented

1. **Ancestor-feerate block assembly** (`TxMempool::select_for_block`
   rewritten, Bitcoin-Core-style): repeatedly mines the highest
   fee-per-weight package (tx + unselected mempool ancestors), whole
   packages atomically, parent-before-child. Scoring walks ≤128
   nearest ancestors per tx (append uses the full closure), bounding
   adversarial deep-chain cost. A low-fee parent with a high-fee child
   (CPFP) is now pulled in as one package — previously selection was
   txid map order with multi-pass luck.
2. **Dynamic base fee** (`TxMempool::on_block_connected`, policy only):
   +12.5%/block max when tip blocks exceed 50% weight, −12.5% below,
   seeded at the old under-load minimum (10.000/KB) on first
   sustained fullness. Updated from `NodeContext` whenever the tip
   advances; admission rejects sub-base txs ("fee below current base
   fee"); `/feeestimate`-style estimator never reports below base;
   `/mempool` stats carry `base_fee_per_kb`.
3. **Miner budget filter** (`select_mining_txs`): a skipped tx poisons
   its outputs so descendants are skipped too — package order can no
   longer be split by the weight budget into an invalid template.

## 5. Evidence (this build)

- Suite **12.001 checks / 0 failures**; new `test_f72_fee_market`:
  CPFP scenario — package feerate ≈150/unit vs standalone 100/unit vs
  parent-alone ≈0.25/unit: selection order is exactly
  [parent, child, standalone]; with room for 1 tx the 2-tx package is
  skipped whole (never split) and the standalone is taken.
- Base-fee unit behavior: seed 10.000/KB on first full block, rises on
  consecutive full blocks, sub-base tx rejected even under the load
  threshold, decays ×0.875/block on empty blocks to 0 in ~200 blocks,
  estimator floored at base while active.
- Live `integration_smoke.sh` PASS on the new binary.

## 6. Limits / next candidates

- Parallel block download window for sync (§3) — next networking item.
- Erlay/IBLT mempool reconciliation (bandwidth per sync round is
  O(mempool) inventory today).
- Base-fee burn / fee-burning economics: owner decision at genesis.
- Register-optimized GPU kernel; Linux OpenCL loading port.
- Unchanged: audit, genesis freeze, testnet parameters, GPG, merges.
