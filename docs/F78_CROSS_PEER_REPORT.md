# F78_CROSS_PEER_REPORT.md — cross-peer parallel download

Branch `f78-cross-peer`, base `873ad9b` (F77). F77 parallelized fetch
across connections to the *same* peer. F78 spreads workers across
*peers*: extra connections go to the address-book snapshot and/or
`AURELIA_SYNC_EXTRA_PEERS` endpoints instead of always doubling back
to the primary. This is the remaining Bitcoin-Core-parity item from
F72 §3.

## 1. Safety argument (why untrusted workers cannot hurt the sync)

- The header chain is fetched and fully validated from the primary
  peer first (existing `validate_header_chain`); it is the trust anchor.
- Every block, from any worker, is pinned to those headers:
  compact/full slot paths already hash-check against
  `headers[height]`, and F78 adds the same check to the full-fetch
  fallback reply (previously only chain acceptance caught a fork
  block there — and acceptance alone would happily reorg to a
  hash-valid fork block whose parent links).
- Worst case from a bad/slow foreign worker is an aborted sync round
  (retried later), never a wrong acceptance. A worker also retires
  when it reaches its own peer's tip height; chunk assignment is
  dynamic, so taller workers absorb the remainder. The primary
  connection (whose headers define the batch) never retires early,
  guaranteeing progress.

## 2. Endpoint resolution

Extra-worker endpoints, in order:

1. `AURELIA_SYNC_EXTRA_PEERS` (comma-separated host:port, also an
   operator kill/override knob),
2. address-book snapshot (`book->known`, capped at 8, deduped,
   primary endpoint excluded),
3. the primary endpoint itself (F77 same-peer behavior, unchanged
   when no book/envextra exists — e.g. plain `cmd_sync`).

Worker i takes endpoint `(i-1) mod |extra_endpoints|`; a connect
failure tries the next slot's endpoint, a handshake/chain mismatch
stops adding workers (degrade gracefully, minimum the primary).

## 3. Measured (proxy 25 ms/chunk on the primary path only)

Same 190-block tx-bearing chain and identical tip `23d7b81a…`:

| Setup | Wall time |
|---|---|
| All 4 workers via slow primary (F77, control rerun) | 2,34 s |
| Worker 0 via slow primary + workers 1–3 to fast secondary (direct) | **1,71 s** |

1,37× in this setup, where the floor is already dominated by fixed
overheads (handshakes, headers, inventory pull, persist writes) after
F74–F77. The mechanism matters most with a degraded primary and fast
alternatives — exactly the heterogeneous-Internet case. Workers on
the fast peer finish most chunks; the slow primary's in-order chunks
no longer gate the whole download.

## 4. Evidence

- Suite **12.025 checks / 0 failures**.
- Live `integration_smoke.sh` PASS — serve-mode seed sync with a
  populated address book exercises book-endpoint workers (>64-height
  batches) across the 3-node fork/partition scenario.
- Proxy measurements above (harness `.tmp/f76exp/measure78.sh`).

## 5. Limits / next candidates

- Foreign-worker failure aborts the round (peer scoring/eviction for
  workers is future work; the book's existing quality scores could
  order endpoint preference).
- Adaptive pipeline/worker counts by measured RTT/throughput.
- IBLT bidirectional roles.
- Unchanged owner-gated items: audit, genesis freeze, testnet
  parameters, GPG, merges.
