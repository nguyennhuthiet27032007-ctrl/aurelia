# Database and Storage

Status: **LevelDB block storage implemented / undo data & pruning pending**

## Implemented

- `src/node/blockstorage`: LevelDB-backed block store. The storage `path` is a
  LevelDB database directory with keys `"h" || height_index_be64` (serialized
  block), `"x" || block_hash` (hash → height index), and `"meta/count"` (next
  index). `append_block` writes block + hash index + count in one synchronous
  WriteBatch, so an append is atomic and crash-safe (WAL replay on open — a
  torn record is impossible, unlike the previous append-only file format).
  On load, blocks are deserialized and `ChainState` re-validates every block;
  `read_all` stops at the first missing/corrupt record and returns the intact
  prefix.
- `NodeContext::initialize_with_storage` loads and re-validates the database;
  `accept_block_persist` appends after consensus acceptance.
- `load_block_by_height` reads by append index directly (no full scan);
  `load_block_by_hash` uses the LevelDB hash index.
- CLI: `serve`, `push`, and `rpc` accept an optional storage path (now a
  directory, not a file).
- Undo records: each appended block also stores the coins it spent from its
  parent UTXO view (`"u" || index`), in the same atomic batch
  (`append_block_with_undo` / `read_undo_at`). Blocks written before undo
  records existed simply have no undo key (read back as empty).
- UTXO snapshots + pruning: `store_utxo_snapshot` persists tip header +
  chainwork + the full UTXO set under one key; `NodeContext` snapshots
  automatically every 1000 persisted blocks and exposes `snapshot_tip()` /
  `prune_below_height()`. Automatic pruning policy: at each 1000-block
  snapshot the node also prunes bodies below `height-1000` (best-effort;
  failures are ignored because the snapshot alone guarantees restart).
  Snapshot records are format-versioned: v2 = magic + version +
  LZSS-compressed payload (self-contained codec, no external dependency) +
  SHA3-256 checksum over the whole record, verified on load; legacy v1
  snapshots still load (migration path). Canonical-chain index
  (chain height → append index) is written atomically with each tip block
  and used by `load_block_by_height` with append-order fallback.
  Snapshot format v2: magic + version + LZSS-compressed payload
  (self-contained codec, no external compression dependency) +
  SHA3-256 checksum over the whole record, verified on load. Legacy v1
  snapshots (uncompressed, own version field) still load through the same
  path — that is the migration bridge; bump the version (and add a
  migration step in `load_utxo_snapshot`) for future format changes.
  Address index (`"a" || locking_script || append_index_be64`) is written
  in the same atomic batch and backs explorer address history; databases
  predating it fall back to a scan. Auto-prune can be disabled for
  archive/seed nodes with `AURELIA_DISABLE_AUTO_PRUNE=1`. Retention size is
  configurable via `AURELIA_PRUNE_KEEP_BLOCKS` (default 1000, minimum 100);
  snapshot writes keep the previous snapshot as fallback (`s_prev`), used
  automatically when the latest snapshot fails checksum/version checks.
  Before writing, the snapshot store checks free disk space
  (`std::filesystem::space` on the DB directory) and refuses to start when
  free bytes are below `2 * payload + 64 MiB` — the batch also carries the
  previous snapshot copy plus WAL overhead; the floor is overridable with
  `AURELIA_SNAPSHOT_MIN_FREE_BYTES` (used by tests). A refused or failed
  snapshot write leaves the previous snapshot and all block data untouched
  and callers must not prune on snapshot failure (the auto-prune path only
  prunes after a successful snapshot). Pruning deletes bodies/undo below a height but is
  refused above the latest snapshot height; hash-index entries are kept.
  Restart seeds `ChainState` from the snapshot and replays only the suffix
  after it. Old bodies pruned away are gone for good — `read_all` starts at
  the prune horizon (`meta/prune_through`).

## Current compromises

- Chainstate keeps only the tip `CoinsView` plus a per-entry undo list
  (coins spent from the parent view); branch views are rebuilt on demand
  by disconnect/reconnect walks.
- Blocks are addressed by append index; the canonical-chain index
  (`"c" || chain_height`) written atomically with each tip block backs
  fork-aware height lookup, with append order as fallback for legacy DBs.
- Reorgs are correct but memory-heavy; production needs undo-data storage
  (RocksDB was the long-term candidate in the plan; LevelDB backs the store
  for now).

## Still required

- Nothing kernel-side remains for undo disconnect: `ChainState` now keeps
  only the tip UTXO view plus per-entry undo lists (spent coins), and
  reconstructs branch views by disconnect/reconnect walks.
- Atomic batch updates spanning block index + UTXO set + undo data within
  the kernel (storage batches are already atomic per block).
- Migration framework for future format versions (v1 written today; legacy
  DBs without a version key are upgraded in place on writable open).
- Backup/restore, pruning, and snapshot tests; crash tests beyond reopen
  (kill -9 during append in a real deployment).
