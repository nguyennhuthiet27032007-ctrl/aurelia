# 08 — Storage & recovery

Canonical: `doc/DATABASE.md`, `docs/STATE_ARCHITECTURE_F55.md`.

- LevelDB schema & atomicity: append/snapshot/prune each ONE sync
  WriteBatch (block+indexes+undo+count / snapshot+prev / delete+prune_through)
  — `src/node/blockstorage.cpp` (`append_block_with_undo` line 415,
  `prune_below` line 687). Crash mid-batch = no partial state (F57/F58
  fault-injection campaigns, 12/12 PASS).
- RAM/disk divergence fix (F58): `accept_block_persist` rolls the in-memory
  tip back via undo records and forgets unpersisted entries on append
  failure — `src/node/context.cpp` line 286+.
- Accumulators: MMR (`src/coins/utxo_accumulator.*`) and SMT
  (`src/coins/sparse_merkle.*`) persisted via `write_file_atomic`
  (.tmp→fsync→.bak rotate→rename→dir fsync, `src/node/atomic_file.cpp`);
  on restart adopted ONLY if leaf set matches replayed UTXO exactly,
  else rebuilt (`context.cpp` lines 139–171). Spent-completeness reported
  honestly after pruning.
- Snapshot manifest: SHA3-256 checksum verified BEFORE version dispatch;
  v1/v2 formats; all fields cross-checked against live state on verify
  (`src/node/snapshot_manifest.cpp`, `blockstorage.cpp` load path ~line 587).
- Snapshot codec has a 256 MiB decompressed cap (zip-bomb guard, line 27).

Auditor focus: crash-consistency of the three persistence files vs LevelDB
batch ordering, prune-below-snapshot restart paths, canonical height index
semantics after deep prune (advisory append-order index — known limitation),
disk-full behavior during snapshot write (no prune on failed snapshot).
