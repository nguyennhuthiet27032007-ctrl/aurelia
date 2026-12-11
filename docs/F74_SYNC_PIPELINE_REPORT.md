# F74_SYNC_PIPELINE_REPORT.md — pipelined block download for sync

Branch `f74-sync-pipeline`, base `d618c71` (F73). Closes the sync gap
recorded in F72 §3: headers-first existed, but block download was
strictly sequential single-flight — one request, one response, per
block — so sync time on any real link was dominated by
`blocks × RTT` before a single byte of bulk transfer mattered.
Bitcoin Core has downloaded in parallel windows for years; Aurelia
now pipelines over the same single connection.

## 1. Mechanism

In `sync_from_peer`'s header-batch download loop (main.cpp):

1. **Issue**: send the initial fetch requests for a window of W heights
   back-to-back (`kGetCompactBlock` for v6+ peers, else `kGetBlock`).
   The peer answers sequentially per connection, in request order.
2. **Drain**: read exactly W replies in order (gossip skipped as
   before), buffering them as slots. If any slot payload exceeds
   8 MiB the window collapses to 1 for the rest of the batch
   (bounds transient buffering when a peer insists on full blocks).
3. **Process**: strictly in height order — compact reconstruction
   from the slot, `kGetBlockTx` subrounds for missing txs, full-block
   fallback, `accept_block_persist` full validation. Subrounds happen
   only after the window's initial replies are drained, so wire order
   is never ambiguous with pipelined replies.

Semantics preserved exactly: hash-vs-header checks, compact counters,
duplicate-block tolerance, error strings for missing/rejected blocks.
`AURELIA_SYNC_PIPELINE` tunes the window (default 8, clamp [1,64]);
`=1` reproduces the old sequential behavior through the same path.

## 2. Measured (this host, latency proxy 25 ms/chunk/direction)

Setup: serving node with a 300-block regtest chain (empty blocks);
Python TCP proxy adding 25 ms per chunk each way (≈50 ms RTT per
request/response on loopback); fresh sync target through the proxy.
Both modes land on the identical tip `977ba812…`.

| Pipeline window | Wall time, sync 300 blocks | vs sequential |
|---|---|---|
| 1 (old behavior) | 18,70 s | 1× |
| 8 (shipped default) | **6,12 s** | **3,1×** |
| 32 | 2,43 s | 7,7× |

Sequential floor check: 300 × 50 ms = 15 s of pure RTT, consistent
with the 18,7 s observed (handshake, fork probes, headers, inventory
pull, persist overhead on top). On loopback without artificial delay
the change is neutral (RTT ≈ 0); the win is specifically the WAN
regime every real node syncs in. Default stays 8 rather than 32:
worst-case buffered replies scale with window × block size
(8 × 17 MiB ≈ 136 MiB transient only if a peer answers every compact
request with a maximal full block), and 8 already captures most of
the RTT win at 50 ms-class links.

## 3. Comparison update

- **Bitcoin**: headers-first + parallel download windows (multiple
  peers/connections) + compact blocks. Aurelia F74 now matches the
  *pipelining* property on one connection; Core additionally
  parallelizes across peers, which remains future work.
- **Ethereum**: snap sync from snapshots (Aurelia has snapshot import)
  plus continuous block gossip — different model, same goal.
- Net effect this round: sync is no longer RTT-serialized per block,
  joining F73's O(difference) mempool pull — the two bandwidth terms
  of a sync round (blocks down, mempool reconciliation) are both
  addressed now.

## 4. Evidence

- Suite **12.014 checks / 0 failures** (unchanged count — no new unit
  surface; behavior preserved).
- Live `integration_smoke.sh` PASS on the new binary (3-node sync,
  fork/partition heal, malicious probe).
- Latency-proxy experiment above, both modes same tip; artifacts in
  `.tmp/f74proxy/` (proxy + run scripts, logs).

## 5. Limits / next candidates

- Cross-peer parallel download (fetch ranges from several peers at
  once) — the remaining Core-parity item; needs orphan-safe accept
  orchestration.
- Adaptive window sizing by measured RTT/bandwidth.
- GPU kernel register optimization; Linux OpenCL port; IBLT
  escalation/bidirectional reconciliation.
- Unchanged owner-gated items: audit, genesis freeze, testnet
  parameters, GPG, merges.
