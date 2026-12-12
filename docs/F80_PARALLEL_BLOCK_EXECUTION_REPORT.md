# F80_PARALLEL_BLOCK_EXECUTION_REPORT.md — deterministic parallel block execution

Branch `f80-parallel-block-execution`, base `9807828` (F79).
Implementation commit `72a034b`; CI run **48951405083** green
(both `linux-fuzz-tsan` and `linux-release`, incl. unit tests,
3-node integration smoke and the reproducible-build check).

## 1. What changed

Block validation was the last fully sequential hot path: the F52
path parallelizes only signature pre-verification, then applies
transactions one by one. F80 executes whole transactions in
parallel where the block's structure provably allows it:

- **`src/consensus/block_dependency_graph.{h,cpp}`** (new): builds
  the in-block UTXO dependency graph (producer → consumer edges)
  and groups non-coinbase transactions into Kahn execution levels.
  Transactions inside one level have no ancestor relationship and
  may be validated concurrently against (parent UTXO + outputs of
  all earlier levels). Levels/node order derive only from block
  contents — never thread scheduling or hash-map iteration — so
  execution is deterministic by construction. Anomaly flags
  (double-spend, duplicate txid, backward edge, cycle) mark the
  graph unclean.
- **`src/consensus/validation.cpp`**: `validate_block` gains a
  parallel path gated on: ≥2 validation workers, a revealed-key
  index supplied by the caller, ≥64 spends (default threshold, see
  §3), and a clean graph. A preflight pass resolves every input
  coin on a scratch overlay and checks that each F70 pubkey
  omission resolves from the parent index or strictly earlier
  levels. Execution then validates level-by-level against an
  immutable view; the single revealed-key set is mutated only
  between levels (after join), and results are committed to the
  UTXO overlay in canonical block order. Worker exceptions are
  caught and recorded as ordinary failures.
- **Fallback is the safety net**: any anomaly — unclean graph,
  unresolvable omission, a failed level, a throwing worker —
  discards all speculative state and re-runs the exact F52 +
  sequential reference path, which reproduces the canonical
  verdict *and error string*. Nothing speculative touches the
  caller's views before the deterministic commit.
- Revealed-key handling was refactored to base+local sets
  (`resolve_input_pubkey2`): workers read an immutable base index
  plus a per-transaction local set instead of copying the whole
  branch index per transaction. `set_validation_workers_override`
  (test/ops only) forces the worker count in-process.

## 2. Equivalence evidence

`test_f80_parallel_block_execution` asserts observational identity
with the sequential path (verdict, post-state UTXO set, revealed-key
index, error string) at 1/2/4/8 workers for:

- 8 independent spends + a 4-deep in-block dependency chain whose
  last transaction omits its pubkey (cross-level omission);
- a tampered signature in a chained transaction (level failure →
  sequential fallback reproduces the identical error);
- a *same-level* pubkey omission (preflight rejects → fallback
  still accepts exactly as sequentially);
- a backward-edge block (consumer before producer → rejected
  identically under both paths).

Suite: **12.332 checks / 0 failures** locally and on CI (both jobs,
including the TSan job — the parallel path is exercised there too).

### Bug found by the suite during development

The first full-suite run died with `std::bad_alloc` inside
`test_f69_pq_capacity`. Tracing showed the Kahn loop never cleared
its `ready` set: processed levels were re-added forever, growing
`execution_levels` until allocation failed. One-line fix
(`ready.clear()` per level) in `block_dependency_graph.cpp`. This
is exactly the class of failure the F69 block (20 spends through
`accept_block`) was needed to expose — coinbase-only test blocks
never enter the parallel path.

## 3. Measured cost: small blocks lose, hence the threshold

Temporary in-test timing on a 12-transaction Ed25519 block
(200 repetitions, this host):

| workers | ms / block |
|---|---|
| 1 (sequential) | 0.133 |
| 4 | 0.425 |
| 8 | 0.618 |

Per-level thread-pool creation dominates for small/fast
transactions. The production default threshold is therefore
**64 spends** (`AURELIA_PARALLEL_MIN_TXS` overrides, 1..100000);
the F80 test lowers it via env to exercise the path on small
blocks. Large blocks and ML-DSA spends (the expensive case, where
F52 pre-verification already parallelizes) are the intended
beneficiaries; a persistent validation thread pool is the obvious
follow-up if measurements on big blocks warrant it.

## 4. What remains genuinely open

- Owner decisions (unchanged): base-fee burn, genesis freeze,
  testnet parameters, GPG release key, audit firm, merges (the
  whole f62→f80 stack is unmerged pending owner approval).
- Pool share accounting v2 for the relay (spec drafted in
  `.tmp/codex_task_f80.md` of the working copy).
- Per-peer worker failure *retry* inside a sync round (F79 §6).
- Persistent validation thread pool (removes the per-level spawn
  overhead measured above).
