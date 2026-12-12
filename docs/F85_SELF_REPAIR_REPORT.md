# F85_SELF_REPAIR_REPORT.md — self-healing core

Branch `main`, after the v1.0.0-rc1 release-prep changes. Suite
**15.210 checks / 0 failures** locally; CI on `main` after push.

## What "self-repair" means here

Runtime self-healing of node state and execution — not rewriting its
own source. The node already had pieces (snapshot prev-fallback,
fork-aware sync, peer scoring/banning, snapshot verification mode);
F85 completes the loop so damage is detected and repaired
automatically wherever that is safe:

1. **`aurelia doctor <storage> [--repair]`** (`src/node/doctor.{h,cpp}`):
   opens the LevelDB storage, loads the snapshot (v4 incl. key
   images), replays every stored block into a scratch `ChainState`,
   and compares tip, UTXO set, revealed-key index and spent
   key-image set. Mismatches, corruption and absence are reported
   per-check; `--repair` rewrites the snapshot from the replayed
   state (the loader's previous-snapshot fallback remains intact).
   Replay failure (e.g. pruned bodies under a corrupt snapshot) is
   reported unrecoverable instead of being papered over.
2. **Mempool janitor:** a `NodeContext` background thread (30 s
   cadence, joined on destruction) purges expired entries and
   revalidates the pool against the live tip — survivors are applied
   to a simulated view in topo-safe multi-pass order so chained
   spends are kept, while confirmed-spent inputs, broken chains and
   spent ring key images are evicted and logged.
   (`TxMempool::revalidate`, unit-tested directly.)
3. **Validation pool self-probe:** the persistent validation pool
   runs a 4-job probe on first parallel use (5 s bound). On failure
   it permanently degrades to sequential validation with a stderr
   warning — the node stays correct, just slower.
4. **Startup path** already self-repaired by construction (corrupt
   snapshot → previous snapshot → full replay); doctor now covers
   the remaining hole (valid-checksum but wrong snapshot) on demand.

Anti-attack posture surveyed in the same pass: serve loop already
has IP bans, per-IP caps, global peer cap (64), non-blocking accept
with retry, recv deadlines and graceful drain; sync threads re-dial
every 15 s with scoring. No changes needed there.

## Evidence

- `test_f85_doctor_and_revalidate`: doctor on a 3-block storage
  (absent snapshot → healthy-by-replay; repair writes snapshot;
  forged empty-UTXO snapshot detected as mismatch → repair restores
  match) and mempool revalidation (chained pair kept, then parent
  confirmed on-chain → parent evicted, child survives standalone).
- Live CLI: `doctor` on a 5-block storage reports
  `snapshot=absent`, `--repair` writes it from replay
  (`snapshot_vs_replay=match`), subsequent runs healthy and the node
  loads the repaired storage normally.
- Full suite 15.210 checks green (includes all F80/F82/F83/F84 tests).

## Limits

- Doctor repair cannot resurrect pruned block bodies; with pruned
  storage it verifies snapshot-vs-retained-replay only where bodies
  exist (replay from genesis requires retained genesis bodies —
  pruned nodes report replay from the retained window via their
  snapshot-seeded path in normal startup; doctor focuses on
  snapshot integrity and full-history storages).
- The janitor walks a copy of the UTXO set per pass (30 s cadence);
  on very large UTXO sets this is a measurable but bounded pause
  under the node mutex — acceptable for the self-healing guarantee.
- Pool probe detects a dead-at-start pool; threads dying mid-run
  later are not remotely killable in C++ — the probe is first-use.
