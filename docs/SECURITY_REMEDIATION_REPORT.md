# SECURITY_REMEDIATION_REPORT.md — BTC-class research remediation summary (F66)

Scope: Bitcoin-attack-class analysis (`docs/BITCOIN_ATTACK_RESEARCH.md`),
attack-surface map (`docs/SECURITY_ATTACK_SURFACE_MAP.md`), threat model
(`docs/AURELIA_THREAT_MODEL.md`), coverage matrix
(`docs/ADVERSARIAL_TEST_MATRIX.md`), and live simulator runs
(`artifacts/adversarial/simulator-1`, `simulator-2`) executed alongside —
never instead of — the running 24h campaign (frozen binary sha256
`2514c038…`) and the HI worker. Internal testing only; **not an independent
audit**.

## Confirmed findings & remediation status

### F66-A001 — push/demo timestamp compounding bricks honest chain growth (High, tooling/availability)
- **Status:** FIXED on branch `f66-completion-campaign` (`0a058cd`), verified
  with a separately-built binary (15 consecutive push invocations accepted,
  digests converge). **Not present in the frozen campaign binary** by design;
  the campaign works around it controller-side (`honest_grow`).
- **Residual effect in campaign data:** chain timestamps from height 451 on
  carry the compounded offset; further fast mining from that tip is bounded
  by the future-timestamp rule, throttling honest growth to ~wall-clock
  rate until the offset burns off. This also blocked SIM-C01/C02's fresh
  mine-105 (future bound at ~height 696) — recorded INCONCLUSIVE there,
  with mechanics previously proven in HI smoke (pre-poisoning) and unit tests.
- **Consensus impact:** none. Validation correctly rejected the tool's
  blocks; no rule/genesis/parameter change made or needed.

### F65-01 — snapshot-anchor divergence (design limitation, owner decision pending)
Re-confirmed by simulator-adjacent unit evidence (F65). Not a new code bug
introduced by this research; options (retain headers / fail closed / resync
rule) remain PENDING owner choice in `docs/OWNER_DECISIONS_F63.md` lineage.
No change made here.

### Observations reclassified after analysis (not vulnerabilities)
- **SIM-A02 first-run "FAIL/High" → reclassified.** The seed-only observer
  adopted the withheld (valid) branch because it could see no other chain —
  correct sync semantics (same phenomenon as eclipse). Dual-seed rerun
  (simulator-2): observer seeing both branches stayed canonical — chainwork
  defense verified live. Original record preserved in simulator-1 evidence.
- **HI-P01 FAIL (real HI run) → reclassified Low availability note.** At the
  check moment A/B/D digests were identical and C's sync-copy timed out
  under the storm (C was a storm target); main-campaign convergence checks
  immediately before/after were OK and C recovered without intervention.
  No divergence occurred. Sync latency under bounded slowloris is the
  honest residual observation.
- **SIM-C02 rc=1×15** broadcasts failed at build stage (reused store had no
  mature spendable coin due to F66-A001 poisoning) rather than at mempool
  conflict — scenario still proves A responsiveness + convergence, but the
  conflict-rejection evidence rests on HI-T01 (real conflicting spends
  broadcast live, canonical unaffected) + unit mempool tests.

## Simulator results (this research)

Run 1 (`simulator-1`, 595s): A01 PASS (adopt+reorg-back exact digests),
A02 FAIL-as-scored (seed-only adoption, reclassified above), B01 PASS
(eclipse demonstrated + heal), B02 PASS, C01/C02 INCONCLUSIVE (F66-A001
poisoning), E01 PASS (combined fork delivery + pressure + heal).
Run 2 (`simulator-2`, targeted): A02-dual-seed PASS, C01 FAIL-as-scored
(spendable=0 root-caused to F66-A001 downstream, digests still matched),
C02 PASS (responsive + converged).
Main 24h campaign and HI worker were verified unaffected after each run
(checkpoint advancing, digests converged; HI worker's own T01 recorded
INCONCLUSIVE for the same F66-A001 reason — preserved honestly).

## Coverage gaps carried to auditor (no fake passes)

Fast-path equivalence fuzzing · ML-DSA seeded-keygen patch review ·
side-channel timing · sustained selfish-mining economics · majority-
attack economics (untestable ethically at scale) · snapshot-anchor remedy
(F65-01) · real 2016-interval production-scale replay (fixtures scale the
interval) · wallet/AUTH2/RPC parser fuzz corpus depth (harnesses added in
F66, corpus seeded; long coverage-guided runs are CI's 120s default).

## Commits in this research wave

- `291bcb0` high-intensity worker · `0a058cd` F66-A001 fix + grow workaround ·
  this wave: simulator, research docs, matrix updates (see git log).
- CI: `f66-completion-campaign` green at `0a058cd` (run 48753039599);
  final wave commit verified by its push/PR checks.

No genesis, emission, chain-id, or consensus-parameter changes were made.
No PR was merged. Aurelia is **not** claimed safe against all attacks and
has **not** been independently audited.

## F67 addendum (deep validation wave)

- **F67 manifest startup gate (FIXED, verified):** snapshot manifest was
  written but never verified at seeding time. `initialize_with_storage`
  now verifies network/chain/height/block_hash/utxo_count + MMR root
  (persisted .mmr) + SMT root (bounded rebuild) against snapshot-time
  state when a manifest exists; corrupt/tampered manifests refuse
  startup. Regression `test_snapshot_manifest_startup_gate`. No consensus
  change; campaign binary predates the gate (by design, frozen).
- **Fast-path equivalence (VERIFIED for structured cases):**
  `test_fastpath_equivalence` — 13 cases, verdicts + UTXO sets identical
  between ChainState fast/reorg paths and manual validation. Randomized
  differential fuzzing remains PARTIALLY VERIFIED (auditor item).
- **Seeded keygen (TESTED-PASS + pinned vector):** patch audited
  line-by-line (faithful FIPS 204 factorization, no production callers);
  pinned SHA3-256(pk@xi[i]=7i+1) = 16d248cc…50636 for cross-implementation
  reproduction. See `docs/CRYPTO_REVIEW_F67.md`.
- **Selfish mining model (PARTIALLY VERIFIED):** simplified γ=0
  publish/abandon strategy over real ChainState acceptance measured
  rewards 0.007/0.012/0.201/0.225 at shares 25/33/40/45% vs honest
  0.295/0.365/0.420/0.473 — unprofitable for this variant; optimal
  strategy/threshold NOT VERIFIED.
- **Simulator-3/4:** SIM-B03 peer-persistence recovery PASS; SIM-B04 long
  eclipse PARTIALLY TESTED (victim behavior correct; canonical outgrow
  precondition unmet within window because F66-A001 throttles honest
  growth — recorded, not hidden).
- **F65-01** remains OWNER DECISION REQUIRED (options A–E in
  `docs/CONSENSUS_SECURITY_F67.md`); no activation chosen, no consensus
  parameters changed in F67.
