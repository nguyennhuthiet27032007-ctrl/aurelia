# CONSENSUS_UPGRADE_REVIEW_F65.md — F64-01 compatibility & upgrade safety review

Scope: the F64-01 consensus change on branch `f64-security-remediation`
(PR #2 → `f62-external-validation`), reviewed before any owner merge
decision. This is a compatibility review, not a feature change. No
activation height is chosen here; no genesis/parameters changed.

**Headline:** F64-01 is a **consensus tightening (a consensus-rule upgrade),
not a plain bug fix.** The new rule is a strict subset of the old validity
set: every block valid under the new rule was valid under the old, and
blocks mined by the reference miner always satisfied both. Whether existing
history remains valid depends entirely on whether historical blocks were
miner-produced (they satisfy the new rule) or crafted with deviating targets
(they would not). Separately, the **pruning/snapshot anchor fallback creates
a real divergence** (F65-01 below) that the owner must decide on.

## 1. The rule before and after

**Before (≤ `05efb1c`):** a block was accepted iff (among other rules)
`0 < target ≤ pow_limit` and `SHA3-512(header) ≤ target`. The expected
target from retarget AUR-DIFF-1 was computed **only by the miner**
(`next_target_for_height`, previously referenced nowhere in acceptance).
Chainwork credited `work(target)` for whatever target the miner chose.

**After (`3da2175`):** additionally, `header.target` must equal
`ChainState::expected_target_for(parent, height)` (`chainstate.cpp:118`,
enforced at line 234 before both fast and reorg paths): parent target,
except at `h % difficulty_interval_blocks == 0` where it must equal
`retarget_target(anchor.target, anchor.time, parent.time)` along the
block's own branch; if the anchor entry is not indexed (pruned /
snapshot-seeded), expected = parent target (mirrors the miner's fallback).

## 2. Historical compatibility

**Claim (with proof sketch + tests):** every block ever produced by the
reference miner satisfies the new rule, at every height.

- The miner sets `target = next_target_for_height(tip-chain, h)`.
- For a block extending the tip, expected_target_for(parent=tip) walks the
  identical tip chain: non-boundary → parent target (miner: parent target);
  boundary → retarget from the same anchor/parent (miner: same values,
  `retarget_target` is shared code). The two computations are the same
  function over the same inputs for tip extension.
- Therefore miner-produced history — before, at, and after every retarget
  boundary, over multiple intervals — remains valid under the new rule.
  `test_historical_compat_boundaries` (interval=3 fixture, 10 blocks,
  3 boundaries) asserts miner target == retarget formula at each boundary
  and that a from-genesis replay accepts the identical block sequence with
  identical tip/UTXO.
- Blocks with deviating targets (crafted by non-reference software) become
  invalid from the first deviating block onward on that branch. No such
  blocks can exist in a chain produced solely by the reference miner; a
  private/dev chain crafted with custom targets would fork at upgrade.
  Since **no public chain exists** (testnet genesis unfrozen, mainnet not
  launched), there is no deployed history to break — but this is an
  statement about the present repo state, NOT a proof about hypothetical
  external chains (NOT VERIFIED beyond this repository).

## 3. Reorg and retarget boundary

`test_reorg_across_boundary` (interval=2 fixture): main chain to h5; fork
from h2 with fast timestamps retargets 4× harder at the h4 boundary;
chainwork ties at h5′ acceptance point then fork wins; final tip/UTXO are
exactly the fork branch's (4 fork coinbases + 2 shared). Branch-relative
expected targets verified implicitly: fork blocks were built by the miner
against the fork branch and accepted by the main chain; a main-branch
target transplanted onto the fork at the boundary would be rejected
(same mechanism as `test_expected_target_enforcement`).
`test_restart_mid_reorg`: side block persisted, node reopened from the same
storage mid-fork (tip still the main block), fork child crossing the h6
boundary accepted after restart → reorg completes post-restart with
consistent UTXO. Reorg *spanning* multiple intervals is covered
structurally (fork blocks h3′..h6′ cross two boundaries; acceptance is
per-block branch-relative, no interval-count assumption in the code).

## 4. Pruning / anchor fallback — F65-01 (real divergence, owner decision)

`test_snapshot_anchor_fallback` pins the exact behavior:

- **Anchor indexed** (snapshot height == anchor height for the next
  boundary): snapshot-seeded node computes the identical expected target
  as a full node and accepts the full node's boundary block. EQUIVALENT.
- **Anchor below snapshot** (unindexed): expected = parent target. A
  snapshot-mined boundary block (miner fallback, same rule) carries the
  parent target; the full node rejects it (target mismatch), the snapshot
  node rejects the full node's correctly-retargeted block. **The two
  nodes permanently diverge at that boundary** (same height, different
  tips; test asserts both rejections).

This divergence is inherent to retarget-from-anchor + pruning headers
below the snapshot; it predates F64-01 in the miner (the miner already
fell back), but F64-01 makes it consensus-visible because acceptance now
compares targets. Options for the owner (NOT chosen here):

1. **Retain block headers** below the snapshot (cheap: ~header size per
   height) and seed them in `initialize_from_snapshot` — full equivalence.
2. **Fail closed:** when the anchor is unindexed at a boundary, reject
   boundary blocks (and refuse to mine them) — snapshot nodes stall
   visibly at boundaries instead of silently following a divergent chain.
3. **Accept current behavior** for testnet only (snapshot-seeded nodes
   must re-sync from genesis before boundaries; documented operator rule).

Recommendation: option 1 for any post-testnet production design; at
minimum document option 3 in the operator runbook before public testnet.
Until decided, **snapshot-boundary equivalence is NOT VERIFIED** (it is
disproven for the anchor-below-snapshot case).

## 5. Cross-version compatibility (old rules vs new rules)

Live two-binary test `test/cross_version_smoke.sh` (pre-F64 binary built
from `05efb1c` in a git worktree vs F64 binary; real TCP + AUTH2, regtest):
**PASS all four directions** — NEW syncs OLD-mined chain, OLD syncs
NEW-mined chain, NEW-mined extension accepted by OLD serve, OLD-mined
extension accepted by NEW serve; tip + UTXO digest identical in both
directions at h3 and after extension to h5. AUTH2/HELLO interoperate
across versions (F64-04 wire/transcript unchanged — diff is nonce source
only, transcript fields identical).

Rule-level (unit) results: new-valid ⇒ old-valid (strict subset);
deviating-target block accepted by old rules, rejected by new
(`test_expected_target_enforcement`). A live partition scenario
(majority deviating miner + mixed-version network) was **NOT VERIFIED**
end-to-end with two binaries — neither binary's miner can produce a
deviating block; the partition claim follows from the rule subset
relation, stated as analysis, not as a live observation.

**Upgrade path:** sequential (rolling) upgrade is safe *iff* all blocks in
the shared history are reference-miner-produced (new nodes accept the old
chain; old nodes accept new-mined blocks because they also satisfy the
weaker old rules). If deviating blocks existed in history, a coordinated
upgrade (or fresh genesis) would be required — owner decision, see §8.
This must be called a **consensus upgrade**, not a routine bug fix:
validity rules change for crafted blocks.

## 6. F64-02 / F64-03 / F64-04 verification (F65 §5–6)

- **Wallet compat:** on-disk format unchanged (`AURWALLET1`/`AURENC1`
  writers untouched except permissions); a fixed pre-F64-format wallet
  vector loads under new validation and round-trips
  (`test_wallet_store` F65 block); truncated secret, wrong-pair secret,
  and `alg=65538` aliasing are rejected at load.
- **Permissions:** POSIX owner-only asserted in tests for wallet file and
  node identity file (`#ifndef _WIN32` guards; Linux CI compiles/exercises
  the POSIX path). Backup/restore copy semantics unchanged (file copies;
  restore refuses sibling overwrite per F63).
- **F64-04:** no wire-format or transcript change (diff limited to nonce
  draw); cross-version AUTH2 interoperates live (above).
  `ensure_crypto_init()` ignores `sodium_init` failure (pre-existing
  pattern); `randombytes_buf` does not require prior init — recorded as
  acceptable, not silently "fixed" beyond scope.

## 7. Test results (F65)

- Release build: OK (local, `build/cmake-release`).
- Unit suite: **checks=3693 failures=0** (F64 baseline 3548; F65 adds
  historical-boundary, reorg-across-boundary, snapshot-anchor, restart
  mid-reorg tests and wallet vector/permissions checks).
- Cross-version live smoke: PASS (4 directions, digests equal).
- ASan/UBSan/libFuzzer/TSan: via Linux CI on this branch (run ids in
  `docs/PROGRESS.md`); no long fuzz/soak repeated (no parser changes in
  F65; accept-path change covered by unit + CI sanitizer jobs).

## 8. Risks, limits, and owner decisions (PENDING)

1. **F65-01 snapshot/anchor divergence** — choose options 1/2/3 in §4
   before relying on snapshot-seeded nodes across boundaries. PENDING.
2. **Activation approach** — no public chain exists, so the clean option
   is rule-active-from-genesis for the future testnet (freeze after this
   merges). If a dev chain with deviating blocks must carry over, owner
   must choose coordinated upgrade vs fresh genesis. F65 chooses neither;
   **no activation height is proposed by the author**. PENDING.
3. **Merge recommendation for PR #2:** merge *before* freezing any testnet
   genesis, so the enforced rule is in the genesis-era rule set and no
   activation-height machinery is ever needed. If PR #2 were merged after
   a testnet launch with deviating history, §5's coordinated-upgrade
   caveat would apply. This is a recommendation, not a merge action.
4. NOT VERIFIED: real 2016-interval chains at production scale (fixtures
   scale the interval; the algorithm is interval-generic but wall-clock
   scale effects — e.g. anchor walks over pruned indexes at h≫2016 — are
   covered only by the fallback analysis); live partition under a
   majority deviating miner (analysis only, §5); snapshot equivalence in
   the anchor-below-snapshot case (disproven, §4).

## 9. Auditor handoff updates made in F65

`docs/AUDITOR_HANDOFF_F62.md` evidence section and `audit/13-limitations.md`
now reference this review and the F65-01 snapshot-anchor limitation;
`audit/02-consensus.md` already pointed at the F64-01 enforcement sites.
