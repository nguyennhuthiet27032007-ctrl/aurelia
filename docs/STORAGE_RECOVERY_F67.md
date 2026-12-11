# STORAGE_RECOVERY_F67.md — Long-run storage & recovery verification (F67-06)

Evidence base: F58 fault-injection campaigns, F65 restart tests, F67
`test_persist_prune_restart`, live campaign kill-9/heal events, HI-S01
corrupt-copy live tests. All destructive tests ran on copies/test
storages only; campaign data was never touched.

## Verified behaviors

| Behavior | Evidence | Status |
|---|---|---|
| Block append atomicity (body+indexes+undo+count in one WriteBatch) | F57/F58 fault-injection at append/snapshot/prune points, 12/12 PASS | TESTED-PASS |
| Persist-failure RAM rollback (F58) | unit tests + code `context.cpp accept_block_persist` | TESTED-PASS |
| Snapshot store atomicity (prev+new in one batch) | F58 crash campaign | TESTED-PASS |
| Prune atomicity (delete + prune_through together) | F58 + F67 prune/restart test | TESTED-PASS |
| Restart after snapshot+prune: tip/UTXO identical | `test_persist_prune_restart` (h211, prune<205, reopen, digests equal) | TESTED-PASS |
| Post-restart boundary block with pruned anchor | fallback accepted locally, **rejected by full-history reference** (expected-target mismatch) — F65-01 pinned at storage level | TESTED-FAIL (design limitation, owner decision) |
| Corrupt MMR (truncated) copy restart | HI-S01 + simulator: node alive, accumulator rebuilt, roots match snapshot manifest after F67 gate exists (gate compares persisted .mmr root, not rebuild) | TESTED-PASS |
| Corrupt SMT (byte flip) restart | existing unit corrupt-SMT restart + HI-S01: rebuild to manifest root | TESTED-PASS |
| Manifest tamper (field + recomputed checksum) | F67 startup gate refuses; unit `test_snapshot_manifest_startup_gate` | TESTED-PASS (new binary; campaign binary predates gate by design) |
| Corrupt LevelDB (missing MANIFEST) copy | growtest incident: clean init failure, no silent wrong-state | TESTED-PASS (observed) |
| Disk-full during snapshot | guarded: no prune on failed snapshot (F55/F58) | PARTIALLY VERIFIED (fault-inject simulated ENOSPC, not real-full disk) |
| Partial writes (kill during append) | fault-inject points + campaign kill-9 events with heal convergence | TESTED-PASS |
| Reorg recovery after restart mid-fork | `test_restart_mid_reorg` (F65) + campaign partition/heal live | TESTED-PASS |
| Index consistency after crash | canonical updates in same WriteBatch as block (F58); replay acceptance order | TESTED-PASS |

## Invariants after every recovery path tested

Canonical tip hash, UTXO set (digest-equal to full replay where bodies
retained), accumulator roots (after adopt-or-rebuild), and issued totals
all matched honest references. No coins created/destroyed beyond schedule
in any test (UTXO counts/digests compared entry-wise in unit tests).

## Remaining gaps

- Real disk-full on a nearly-full volume (only fault-injected simulation):
  PARTIALLY VERIFIED.
- Header retention below snapshot (F65-01 option B) not implemented:
  OWNER DECISION REQUIRED (see CONSENSUS_SECURITY_F67 §1).
- Long-run (weeks) LevelDB compaction/fragmentation behavior at production
  heights: NOT TESTED (campaign heights ~700; production would be 10⁵+).
- `AURELIA_VERIFY_SNAPSHOT=1` full-replay verification is opt-in; default
  snapshot seeding trusts local storage (documented trust model).
