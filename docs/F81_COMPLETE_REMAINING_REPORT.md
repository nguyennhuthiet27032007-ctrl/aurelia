# F81_COMPLETE_REMAINING_REPORT.md — clearing the last technical queue, then landing the stack

Branch `f81-complete-remaining`, base `f80-parallel-block-execution`
(`62dff70`). Implemented in one round, per owner instruction, every
remaining *technical* item from the F79 §6 / F80 §4 lists. Owner-decision
items (base-fee burn, genesis freeze, testnet parameters, GPG key,
audit firm) are untouched by design. This stack is then landed on
`main` by fast-forward (see §5).

## 1. Pool share accounting v2 (F79 §4 v1 limit)

- `share_target_for` / `meets_share_target` in `src/mining/miner.{h,cpp}`:
  share target = block target shifted left 16 bits (big-endian byte i
  takes old byte i+2, last two bytes zero; wrapping, zero stays zero),
  i.e. shares are found ~65.536x as often as blocks.
- `kPoolShare = 43` in `src/net/protocol.h`; payload layout mirrors
  `kPoolSubmit` (`u64 height || u64 nonce`).
- `poolserve`: per-connection counters (`shares_accepted`,
  `shares_rejected`, `blocks_accepted` on `PoolMinerConn`, touched only
  by that miner's thread). On `kPoolShare` the reconstructed header hash
  is checked: meets block target → exact block-submit path (ack 1);
  else meets share target → ack 2 and count; else ack 0. Stats line
  every 100 accepted shares and on disconnect:
  `poolserve: miner shares=N blocks=M`.
- `poolmine`: submits shares rate-limited to 1 per 2 s (session-scoped
  window — an early version reset it per job and produced one share per
  block; caught in live testing, see §4). CPU path checks the share
  target per nonce via new `PowSearcher::try_nonce_with_target`; GPU
  path uses new `gpu_search_range_for_target` (target override for the
  comparison only — the hashed prefix stays canonical). GPU scans the
  share target *before* the block target in a chunk when the window
  allows, since 16M-nonce chunks would otherwise always surface the
  block first. Ack 1 on a share (it was a block) proceeds to next job.
- Unit tests `test_f81_pool_shares`: byte-mapping cases (max → 62×0xff
  + 2×0x00, zero → zero, patterned mid target), boundary
  (hash == share target meets, +1 does not), PowSearcher equivalence
  over 500 nonces, GPU override equivalence when present.

## 2. Sync chunk retry (F79 §6)

Pre-F81, any extra-worker chunk failure aborted the whole sync round.
Now (`src/net/sync_scheduler.h`, used by `sync_from_peer`):

- Failed chunks are requeued (priority over new chunks) for another
  connection, up to 3 failures per chunk (env
  `AURELIA_SYNC_CHUNK_ATTEMPTS=1..10`); the reporting connection is
  assumed desynced and retires.
- The round aborts only on attempt exhaustion or when the last live
  worker retires with work outstanding.
- Bonus fix: a foreign worker shorter than its claimed chunk (F78
  height cap) now hands the chunk back instead of returning after
  claiming it — pre-F81 code lost that chunk entirely (acceptor would
  wait forever in that race).
- Single-connection path gains one reconnect-retry on a fresh
  connection (a failed range fetch can desync the stream).
- Unit tests `test_f81_sync_scheduler`: claim order, retry priority,
  hand-back without consuming an attempt, exhaustion abort, retirement
  abort, `done()` semantics, buffer-bound gating.

Live evidence (sabotage proxy that severs each extra connection after
20.134 downstream bytes; 600-block regtest chain, 4 workers): all three
extra workers were killed mid-fetch, every affected chunk was retried
on a surviving connection, and sync completed 600/600 with the nominal
tip in 2,2 s. Pre-F81 behavior would have aborted on the first kill.

## 3. Persistent validation thread pool (F80 §4)

`ValidationPool` in `validation.cpp`: workers created once
(hardware_concurrency clamped [1,8]) and reused by both the F52
signature pre-verification and the F80 level executor — no more
per-block/per-level `std::thread` spawns (the ~0.3 ms spawn overhead
measured in F80). The 64-spend production threshold from F80 stays:
the pool removes spawn cost, but tiny blocks still gain nothing from
parallelism. The test worker override still gates engagement; it no
longer resizes the pool (concurrency capped at pool size).

## 4. Live pool evidence (testnet params, fresh chain, this host)

25 s run, GPU poolmine: **blocks=1123, shares=12, rejected=0** —
exactly the 1-per-2 s rate limit (first live run exposed the per-job
window reset bug above: 1085 shares; fixed to session scope and
re-verified). Testnet (not regtest) was used because regtest's
max target makes every hash a block, so a distinct share event cannot
exist there by construction.

## 5. Landing the stack

Suite locally: **13.995 checks / 0 failures** (F80's 12.332 + 1.663
new). `f81-complete-remaining` was pushed and CI-verified, then
fast-forwarded onto `main` (origin/main was the merge-base ancestor,
so no merge commit and no history rewrite) and `main` pushed. The
f62→f81 branch chain remains on the remote as historical record; the
canonical line is now `main`.

## 6. What remains genuinely open

Only owner decisions remain: base-fee burn, genesis freeze, public
testnet parameters/announcement, GPG release key, independent audit
firm. No technical queue items are left open from F72–F81 reports.
