# F73_IBLT_SYNC_REPORT.md — Erlay-style IBLT mempool reconciliation

Branch `f73-iblt-sync`, base `3bc059d` (F72). Goal: beat the deployed
state of the art on one measured axis — mempool synchronization
bandwidth — the way Erlay (Bitcoin Core research, not yet in
production) proposes, rather than by tweaking constants.

## 1. Before F73

Every sync round, the requester asked for the peer's full inventory:
32 B × txid, responder-capped at 2.000 txids (64 KB on the wire,
covering only the first 2.000 by txid order). Cost per round is
O(mempool) regardless of how little changed since the last round, and
coverage silently truncates at the cap. Bitcoin Core's deployed relay
is the same inv/getdata shape (with its own caps and Erlay still
experimental); Ethereum announces tx hashes similarly; Solana pushes
gossip via CRUSH-style fanout with its own redundancy model.

## 2. Mechanism (one-way pull sketch, inventory fallback)

- New messages: `kSketchReq` (requester mempool tx count, u64le) and
  `kSketch` (IBLT sketch payload). Pure codec in `src/net/iblt.{h,cpp}`:
  cells of (i16 count, 32 B key XOR, 8 B truncated-hash XOR) = 42 B/wire
  cell, 3 cells per txid via splitmix64 of the txid words.
- Responder (<1.024 txs: inventory replies instead — cheaper there):
  builds a sketch over its **whole** mempool, sized by
  `iblt_cells_for` (asymmetry + resp/32 + 128, ~2 cells/expected
  differing element, pow2 clamp [512, 262144]).
- Requester builds the same-size sketch of its own set, subtracts, and
  peels: recovered positives are exactly the responder-only txids.
  Hash verification per peeled cell plus residue check make false
  positives a fallback case, never a correctness case; fetched txs
  still go through full `accept_transaction` validation.
- Decode failure (difference larger than provisioned — peeling stalls)
  → the requester falls back to the existing empty-`kInv` inventory
  exchange in the same round. Worst case cost: one wasted sketch.
- Wired into both pull sites: `cmd_push` mempool pull and the
  header-first `sync_from_peer` inventory pull (sketch-first, existing
  batched fetch loop unchanged). Sync rounds are bidirectional over
  time (each side pulls in its own rounds), so convergence is mutual
  without a two-way sketch protocol.

## 3. Measured (bench simulation, this build/host, deterministic sets)

Responder/requester sets of 10.000 txids; sketch sized by the shipped
heuristic (1.024 cells = 43.016 B in all rows below):

| Difference | Sketch | Decode | Inventory (full) | Inventory (wire cap 2.000) |
|---|---|---|---|---|
| 0 (0%) | 43.016 B | ✓ recovered 0 | 320.000 B | 64.000 B |
| 10 (0.1%) | 43.016 B | ✓ recovered 10 | 320.000 B | 64.000 B |
| 100 (1%) | 43.016 B | ✓ recovered 100 | 320.000 B | 64.000 B |
| 1.000 (10%) | 43.016 B | ✗ → fallback | 320.000 B | 64.000 B |
| 5.000 (50%) | 43.016 B | ✗ → fallback | 320.000 B | 64.000 B |

Read honestly: at the small differences typical of repeated sync
rounds the sketch moves **7,4× fewer bytes than full inventory** and
~1,5× fewer than today's capped wire reply — while covering all
10.000 txids instead of the first 2.000. At ≥10% divergence the sketch
correctly declines and inventory takes over (cost: one 43 KB sketch).
Sketch+decode of 10k sets takes ~10 ms. The crossover is the design:
Erlay-style sketches win exactly where sync rounds live (small diffs),
and never lose correctness where they don't.

## 4. Evidence

- Suite **12.014 checks / 0 failures**; new `test_f73_iblt`: exact
  recovery of a 10-element difference inside 1.000-id sets, identical
  sets decode empty, undersized sketch fails cleanly, wire round-trip,
  truncation rejected, tampered sketch fails decode (→ fallback).
- Live `integration_smoke.sh` PASS (tiny smoke mempools exercise the
  responder's inventory-reply branch of the new handshake; the sketch
  branch itself is covered by unit tests + bench, since smoke
  mempools are far below the 1.024 threshold — stated plainly).

## 5. Limits / next candidates

- Two-round sketch escalation (retry 4× cells before inventory) for
  mid-size divergences — skipped; fallback already converges rounds.
- Parallel block download window (F72 §3 gap) — the remaining sync item.
- Bidirectional (Erlay-full) reconciliation with sketch-role alternation
  to cut both directions per round.
- GPU kernel register optimization; Linux OpenCL port; audit/genesis
  owner-gated items unchanged.
