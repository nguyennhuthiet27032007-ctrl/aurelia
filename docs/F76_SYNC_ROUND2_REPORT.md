# F76_SYNC_ROUND2_REPORT.md — pipelined compact subrounds + IBLT escalation

Branch `f76-sync-round2`, base `0736485` (F75). Two remaining
RTT/bandwidth serializations from the F72–F74 networking audits:

1. **Compact-block subrounds were still serial**: F74 pipelined the
   initial fetches, but each block with missing txs then paid its own
   `kGetBlockTx` round trip in sequence. On a cold mempool (bulk sync)
   *every* tx-bearing block pays it — the pipeline win mostly evaporated.
2. **IBLT sketches were one-shot**: undersized for the actual
   difference → wasted sketch + inventory fallback, even when a 4–8×
   sketch would have recovered everything.

## 1. Pipelined subrounds (sync_from_peer phase 3 split)

Phase 3 now runs in three stages per window: **3a** decode/reconstruct
all slots locally (no wire I/O), collecting each slot's missing set;
**3b** issue every `kGetBlockTx` request back-to-back, then read the
replies in order and assemble; **3c** full-fetch fallback (rare path,
unchanged semantics) and persist-accept strictly in height order.
Wire order stays unambiguous because subround replies are only read
after the window's initial replies were drained in F74's phase 2.
Counters (`count_compact_attempt/success/fallback/missing`) keep their
meaning; the mempool snapshot for reconstruction is taken once per
window (a superset is harmless: short-id matching is verified by the
final header-hash check).

Measured (latency proxy 25 ms/chunk/direction, chain of 190 blocks —
130 empty + 60 with one spend each — fresh target, same tip
`23d7b81a…` in all runs):

| Mode | Wall time |
|---|---|
| Sequential (window 1) | 14,98 s (unchanged control) |
| Pipeline 8, serial subrounds (F74) | 7,50 s |
| **Pipeline 8, pipelined subrounds (F76)** | **5,16 s → 4,79 s** |

i.e. the subround serialization was worth ~2,3–2,7 s of the remaining
time at 50 ms RTT; total sync is now 3,1× the sequential baseline on
this tx-bearing chain (7,7× was measured on empty blocks in F74).

## 2. IBLT escalation (one retry, budget-guarded)

`kSketchReq` now carries `(local_count, min_cells_hint)` (16 B; the
8 B legacy form still parses). On decode failure the requester retries
once with `iblt_next_cells` = 8× cells, only while the retry sketch
stays under ~2× a comparable full inventory (64 B/txid guard in
`iblt_next_cells`); the responder floors its sizing at the hint
(`iblt_pow2_ceil`) and — new guard — answers with plain inventory
whenever its sketch would cost more than a full inventory
(`cells×42 ≥ 32×count`, e.g. extreme size asymmetry).

Sizing facts measured while tuning (bench, 10k sets): peeling needs
~4 cells per *symmetrically-differing* element at 3 hashes — a 10%
one-way difference is 2.000 differing elements and needs ~8.192 cells;
4.096 cells peels almost everything but stalls on residue (verified
independently with a Python re-implementation of the same hash/peel).

Bench with the shipped policy (attempts = wire attempts, bytes = sum):

| Difference | Result | Bytes | vs full inventory 320.000 B |
|---|---|---|---|
| 0–1% | decode, 1 attempt | 43.016 B | 7,4× less |
| 10% | decode, 2 attempts (1024→8192) | 387.088 B | ~1,2× (but full coverage vs 2.000 cap) |
| 50% | fails both → inventory fallback | 387.088 B wasted once | pathological case, bounded |

## 3. Evidence

- Suite **12.025 checks / 0 failures**; new F73-test additions:
  escalation policy bounds, pow2-ceil, and an end-to-end codec retry
  scenario (10% diff: heuristic sizing fails, 8× retry recovers the
  exact 1.000-id difference).
- Live `integration_smoke.sh` PASS (exercises pipelined sync paths and
  the sketch handshake's inventory-reply branch; sketch success paths
  are covered by unit tests + bench as in F73).
- Latency-proxy sync timings above (artifacts `.tmp/f76exp/`).

## 4. Limits / next candidates

- Cross-peer parallel download (ranges from several peers at once) —
  the last sync item; needs orphan-safe accept orchestration.
- Bidirectional sketch roles (both directions per round).
- Adaptive pipeline window by measured RTT.
- Unchanged owner-gated items: audit, genesis freeze, testnet
  parameters, GPG, merges.
