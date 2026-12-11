# CONSENSUS_SECURITY_F67.md — Snapshot-anchor options & fast-path equivalence (F67)

Claims below cite code (`file:function`), tests, and commits. Status labels:
VERIFIED (proven by executed test) / TESTED-PASS / PARTIALLY VERIFIED /
NOT TESTED / NEEDS INDEPENDENT AUDIT / OWNER DECISION REQUIRED.

## 1. F67-01 — Snapshot-anchor deep review (priority)

### How snapshot seeding works today (verified in code)
- `NodeContext::initialize_with_storage` (`src/node/context.cpp`): loads
  LevelDB UTXO snapshot (`load_utxo_snapshot`: checksum + version checked in
  `blockstorage.cpp`), seeds ChainState via `initialize_from_snapshot`
  (height, header, chainwork, UTXO trusted from local storage), then
  *replays* every retained block above the snapshot through the full
  `accept_block` (validation + expected-target enforcement).
  `AURELIA_VERIFY_SNAPSHOT=1` additionally replays into a scratch chain
  and compares tip+UTXO (only when nothing was pruned).
- Accumulators: persisted MMR/SMT adopted ONLY if leaf sets match the
  replayed UTXO exactly; otherwise rebuilt (spent history then incomplete —
  documented).
- There is **no network snapshot-download protocol**: snapshots are local
  artifacts of one's own storage (or operator-copied storage via
  backup/restore). "Snapshot from untrusted seed" therefore means an
  operator copying another node's storage directory — trust then equals
  trusting that operator's storage wholesale (LevelDB + snapshot +
  accumulators), *not* a protocol-level shortcut. A forged snapshot with
  valid internal checksum is indistinguishable from honest local storage
  to a node that skips replay — which is precisely why deployments that
  import storage must verify (below).

### What a new node can/cannot verify from a snapshot
| Claim | Verification today |
|---|---|
| Snapshot internal integrity (bit-rot) | VERIFIED — SHA3 checksum + version gates in `load_utxo_snapshot` |
| Snapshot UTXO == replay of retained blocks | VERIFIED when bodies retained + `AURELIA_VERIFY_SNAPSHOT=1` (tip+UTXO compared); NOT TESTED as default path |
| Snapshot UTXO == canonical chain state (imported storage) | TRUST — no proof possible without replay or commitments (options below) |
| Manifest ↔ snapshot consistency | **FIXED in F67** — startup now verifies sidecar manifest fields + MMR root (vs persisted .mmr) + SMT root (bounded) against snapshot-time state (`test_snapshot_manifest_startup_gate`); previously never read at startup |
| Retarget correctness across snapshot horizon | **NOT VERIFIED — divergence proven (F65-01): anchor below snapshot ⇒ fallback to parent target ⇒ snapshot-seeded node and full node disagree at the boundary** |

### Options compared (no choice made — OWNER DECISION REQUIRED)

**A. Trusted checkpoint anchor (status quo + manifest gate).**
Node trusts local snapshot (own storage, or operator-imported after
out-of-band verification e.g. `AURELIA_VERIFY_SNAPSHOT=1` full replay when
bodies retained). Guarantees: integrity vs corruption, none vs a malicious
storage donor beyond replay-verify. Storage/RAM: minimal. Sync: fastest.
Recovery: replay above snapshot always validated. Version compat: perfect
(local format). Consensus risk: **F65-01 divergence remains** — two nodes
with different prune horizons can disagree at retarget boundaries forever.
Cost: zero engineering; operational rule needed (never import storage from
untrusted donors without replay verification; snapshot-seeded nodes must
not mine/validate across unverifiable boundaries — see C/E).

**B. Header-chain retention + accumulator commitment.**
Retain all block *headers* below snapshot (prune bodies only); seeding
indexes headers so MTP/retarget anchors are always computable; UTXO still
from snapshot (trusted as in A for state, but difficulty verification is
exact everywhere). Guarantees: eliminates F65-01 divergence; state trust
unchanged from A. Storage: ~216 B/header/height (negligible). Sync: header
chain also enables fast header-first catch-up. Recovery: unchanged.
Version compat: storage-format change for pruned nodes (new header keyspace;
old binaries ignore unknown keys — verify before activating). Consensus
risk: none (verification-completeness fix only). **Recommended engineering
direction if owner wants snapshot seeding without divergence.**

**C. Snapshot verification via state commitment + witness.**
Snapshot carries SMT root + MMR root + manifest (already produced);
importing node verifies roots against its rebuilt-from-snapshot
accumulators (F67 gate does MMR-via-.mmr + SMT-rebuild) and, for blocks
above snapshot, full validation. Guarantees: detects
snapshot/manifest/accumulator *inconsistency* (what F67 gate adds);
cannot detect a wholly forged but internally-consistent snapshot+manifest+
accumulators set from a malicious donor. Storage/RAM: +1 SMT rebuild at
startup (bounded in F67 gate). Sync: fast. Consensus risk: none.
Complement to B, not a substitute for replay-vs-donor trust.

**D. Full block replay (no trust).**
Ignore snapshot; replay from genesis (existing `AURELIA_VERIFY_SNAPSHOT=1`
path generalized as the only import mode). Guarantees: maximal — state is
proven by validation. Cost: O(height) startup/sync time (seconds at current
heights, minutes-hours at production heights), full storage. Consensus
risk: none. This is the correct mode for importing *untrusted* storage.

**E. Hybrid (recommended target design).**
B (headers retained — difficulty always verifiable) + C (manifest/root
gates at seed time) + D as the documented procedure for untrusted imports
until B ships. Fail-closed variant of A for the interim: when a boundary's
anchor is unindexed, *reject* boundary blocks (and refuse to mine them)
instead of falling back — converts silent divergence into a visible stall
that operators fix by resyncing headers. Availability tradeoff explicit;
**not implemented** (changes acceptance semantics on pruned chains =
consensus-adjacent; owner decision).

### Stale/incomplete snapshot & reorg-around-anchor behaviors (verified)
- Stale snapshot: harmless — replay above it is fully validated.
- Snapshot ahead of retained blocks: node trusts snapshot tip (archive
  mode); bodies below are gone by design (prune requires snapshot).
- Reorg crossing snapshot horizon: `accept_block` finds no common ancestor
  → rejects ("no common ancestor with active tip") — fork blocks rooted
  below snapshot can never reorg a snapshot-seeded node. Safe direction.
- Metadata/index desync: canonical index is rebuilt by replay acceptance
  order; corrupt accumulator files → rebuild (adopt-or-rebuild), corrupt
  manifest → F67 startup refusal.
- Old-version compatibility: snapshot formats v1/v2 both loadable;
  manifest v1 only (v2 manifest rejected even with valid checksum —
  pinned by test).

**Conclusion F67-01:** engineering-complete options analysis; the F67
manifest startup gate is implemented+tested (no consensus change). The
remaining choice (A/B/C/D/E and any fail-closed change) is
**OWNER DECISION REQUIRED** — see `docs/OWNER_DECISIONS_F63.md` lineage;
this review does not select it.

## 2. F67-02 — Fast-path equivalence (differential testing)

`test_fastpath_equivalence` (F67) runs identical crafted blocks through
(1) `ChainState::accept_block` (tip fast path + reorg path) and
(2) manual `validate_block` + materialized post-view over the same parent
state, comparing verdicts AND resulting UTXO sets entry-by-entry:
valid spend, same-block chained spend, in-block double-spend, duplicate
input, immature coinbase, bad signature, wrong chain_id, inflated output,
zero-value output, coinbase overclaim, bad merkle, plus valid/invalid
reorg-path side blocks. **Result: 13/13 cases equivalent (VERIFIED)** within
the unit suite (full suite 3712→3968 checks green after additions; count
varies with scenario loops). Parallel signature pre-verification (F52)
shares `verify_input_signature` with the sequential path and consumes
verdicts in order — equivalence argument in `validation.cpp` comments;
dedicated randomized differential fuzzing of fast-vs-full remains
**PARTIALLY VERIFIED** (structured cases pass; random corpus differential
is auditor-recommended).

Difficulty/timestamp equivalence: expected-target enforcement sits in
`accept_block` before both paths (F64-01) — by construction identical for
fast/reorg; manual path in the test computes expected targets via the
miner-independent `retarget_target` for boundary assertions (F65 tests).
Accumulator update equivalence: MMR/SMT are maintained outside
`validate_block` (NodeContext apply path) — covered by F53–F55 differential
tests (spent rebuild, SMT differential vs CoinsView), not re-run here.

## 3. Cross-version compatibility (carried from F65, unchanged)

F64-01 = strict tightening; sequential upgrade safe iff history is
reference-miner-produced (live two-binary smoke PASS both directions).
F67 manifest gate: new binary refuses startup on tampered manifest;
old binary ignores manifest — a node downgraded after a tampered-manifest
refusal would start (detectable, local-file issue only). No activation
height selected by F67.
