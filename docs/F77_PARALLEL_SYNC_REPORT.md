# F77_PARALLEL_SYNC_REPORT.md — cross-connection parallel block download

Branch `f77-parallel-sync`, base `0ab7d15` (F76). Closes the last sync
gap recorded since F72 §3: F74/F76 pipelined requests on one
connection, but a single connection still serializes on the peer's
sequential replies and one socket's throughput. Bitcoin Core spreads
download across peers/connections; Aurelia now fetches height ranges
in parallel over multiple connections to the same peer (the trust
anchor stays the header chain already validated from the primary
connection — every fetched block is hash-checked against it before
acceptance, so worker source cannot inject a fork).

## 1. Mechanism

`sync_from_peer` refactor:

- The pipelined fetch logic (F74 windows + F76 subrounds) is extracted
  verbatim into `fetch_block_range(conn, node, remote, book, headers,
  batch_start, h0, h1, out_blocks, err)` — no chain acceptance inside.
- For header batches >64 heights (v6+ peers), up to 4 workers
  (AURELIA_SYNC_PARALLEL, clamp [1,8], default 4) fetch disjoint
  16-height chunks concurrently: worker 0 on the primary connection,
  others on extra AUTH2-handshaked connections to the same peer
  (handshake failure simply reduces the worker count; minimum 1).
- Completed chunks land in a bounded buffer (≤3 chunks buffered);
  the sync thread accepts strictly in height order as chunks complete.
  Any worker error aborts the sync (same semantics as sequential).
- `AURELIA_SYNC_PARALLEL=0` (or batches ≤64 heights, or pre-v6 peers)
  uses the exact previous single-connection path through the same
  `fetch_block_range` helper.

## 2. Measured (latency proxy 25 ms/chunk/direction, tx-bearing chain)

Chain: 190 blocks (130 empty + 60 with one spend each), fresh sync
target, identical tip `23d7b81a…` in every run:

| Mode | Wall time |
|---|---|
| Sequential window 1 (F74 control) | 14,98 s |
| Single-connection pipeline 8 (F76) | 5,26 s (rerun of 4,79 s) |
| **Parallel ×4 connections (F77 default)** | **2,32 s** |
| Parallel ×8 connections | 2,71 s |

Parallel-4 is 2,3× the single-connection pipeline and 6,5× sequential.
×8 does not help at this scale (handshake + proxy/thread overhead
dominates) — hence the conservative default of 4. Remaining time is
handshakes (×4 AUTH2), fork probes, headers, inventory pull, and
per-block persist writes, not fetch RTTs.

## 3. Comparison update

- **Bitcoin Core**: parallel download across peers (up to 16 blocks
  in flight, headers-first). Aurelia F77 matches the parallelism
  property with same-peer connections; spreading ranges across
  *different* peers is safe here too (blocks are pinned to the
  primary's validated headers by hash) but needs book-based endpoint
  plumbing in `cmd_sync` — recorded as the next step, not claimed.
- **Ethereum**: snap-sync + gossip; different model.
- With F73/F76/F77, every term of a sync round is now addressed:
  headers validated first, blocks fetched in parallel ranges,
  compact subrounds pipelined, mempool reconciled by sketch.

## 4. Evidence

- Suite **12.025 checks / 0 failures**.
- Live `integration_smoke.sh` PASS — its 3-node sync (109-block
  chains) exercises the parallel path (>64-height batches).
- Latency-proxy timings above (`.tmp/f76exp/` harness reused;
  artifacts in `.tmp/f76exp/par*.log`).

## 5. Limits / next candidates

- Cross-peer range spreading via the address book (hash-pinned, so
  trust-free) for `cmd_sync`/serve seed sync.
- Adaptive worker count by measured per-connection throughput.
- Bidirectional IBLT roles; adaptive pipeline window by RTT.
- Unchanged owner-gated items: audit, genesis freeze, testnet
  parameters, GPG, merges.
