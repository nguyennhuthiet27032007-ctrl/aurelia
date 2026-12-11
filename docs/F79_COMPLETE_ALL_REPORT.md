# F79_COMPLETE_ALL_REPORT.md — clearing the remaining queue

Branch `f79-complete-all`, base `6904b03` (F78). This round implements
every feasible item left in the F72–F78 reports' next-steps lists:

| Item (source) | Status |
|---|---|
| Adaptive pipeline window / worker count by RTT (F74 §5, F77 §5) | ✅ this round |
| Peer scoring for foreign workers (F78 §5) | ✅ this round |
| IBLT bidirectional roles (F73 §5, F76 §4) | ✅ this round |
| Mining-pool relay protocol (F71 §5: Stratum-style distribution) | ✅ this round (v1: job/submit, no share accounting) |
| Base-fee burn (F72 §1) | ⛔ owner monetary-policy decision — deliberately not taken unilaterally |
| Datacenter-GPU kernel ranking (F75 §5) | ⛔ no such hardware here; per-driver selection covers it |
| Cross-peer spreading (F77 §5) | ✅ done in F78 |

## 1. Adaptive sync sizing (sync_tuning.h)

`sync_from_peer` times the first headers round trip and sizes the
fetch from it (env overrides `AURELIA_SYNC_PIPELINE` /
`AURELIA_SYNC_PARALLEL` still win):

- pipeline window = clamp(round(rtt/10ms)×4, 2, 32) — 50 ms RTT → 20
- workers = clamp(round(rtt/10ms), 1, 8) for >64-height batches —
  50 ms → 5, loopback → 1 (sequential is correct there; ×8 measured
  *slower* than ×4 on loopback in F77)

Live check (proxy 25 ms/chunk/direction): log line
`sync: rtt~55ms pipeline=24 workers=6`, 190-block sync 2,05 s
(vs 2,32 s at fixed 4 workers measured in F77).

## 2. Peer scoring for sync workers

Extra-worker endpoints from the address book are ordered by the
existing book quality score (default 0.5). Each completed chunk
scores its endpoint +0.05 (cap 1.0); a failed chunk −0.25 (floor 0) —
the same scale/update pattern seed sync already used. Env endpoints
participate too (keyed by endpoint_key). Bad book peers therefore
sink in preference order across rounds instead of being retried
blindly every sync.

## 3. IBLT bidirectional reconciliation

After a successful sketch pull (and only when the requester's own
mempool is ≥1.024 txs), the requester returns the favor in the same
round: it sketches its own set at the responder's cell count and
sends `kSketchBack` **before** its `kGetData`. The responder subtracts
its set, peels, and back-fetches what it lacks through the ordinary
`kGetData` flow; answers arrive as plain `kTx` in the peer loop.
Because of the send order, the back-request reaches the requester
first on the wire, and both fetch loops (push + sync, batched)
now serve interleaved `kGetData` while reading tx answers
(`serve_interleaved_getdata`). One round trip now converges mempools
in both directions instead of alternating rounds.

Codec-level evidence (unit): both directions recover exactly their
difference sets at equal cell counts (new F73-test scenario).

## 4. Mining-pool relay v1 (poolserve / poolmine)

New commands under a dedicated framing magic (`kPoolMagic`, types
`kPoolJob/kPoolSubmit/kPoolAck`; peer traffic can never collide):

- `poolserve <port> <storage> <wallet>`: node + pool wallet; builds
  templates with the normal `select_mining_txs` + `create_block`,
  broadcasts jobs on connect and on every accepted block; verifies
  PoW and accepts through `accept_block_persist` (stale-height
  submits are rejected with ack=0).
- `poolmine <host> <port>`: receives jobs, searches with the GPU
  (`gpu_search_range` chunks) when available else CPU `PowSearcher`,
  submits winning nonces, prints accepted/rejected per block.

Live evidence (regtest, this host): poolmine (GPU) submitted blocks
continuously — **742 accepted blocks in a 20 s window**, pool wallet
balance grew accordingly (`poolserve: accepted block height=121…`).

v1 limits, stated plainly: no share accounting/payouts (only full
solutions), unauthenticated channel (trusted network only — PoW +
full block validation are the security boundary), miners finish the
current job before switching templates.

## 5. Evidence summary

- Suite **12.037 checks / 0 failures** (new: adaptive sizing bounds,
  bidirectional codec recovery both directions).
- Live `integration_smoke.sh` PASS (adaptive path on loopback selects
  sequential workers; book endpoints + scoring exercised on serve sync).
- Pool live run above; adaptive-sync proxy run above.

## 6. What remains genuinely open

- Owner decisions: base-fee burn, genesis freeze, testnet parameters,
  GPG release key, audit firm, branch merges (the whole f62→f79 stack
  is unmerged pending owner approval).
- Share accounting/difficulty shares for the pool relay (pool v2).
- Per-peer worker failure *retry* inside a round (currently abort):
  scoring now records the failure for next round's ordering.
