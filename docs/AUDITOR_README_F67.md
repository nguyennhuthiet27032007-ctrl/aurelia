# AUDITOR_README_F67.md — Independent audit entry point (F67 update)

**Aurelia has not been independently audited.** This is the F67 deep-validation
handoff update; start from `docs/AUDITOR_README_F64.md` + `audit/` and apply
the deltas below. Branch: `f67-deep-validation` (stacked on
`f66-completion-campaign` → PR #2 → PR #1 → `main`). Campaign binary for
F64–F66 evidence: sha256 `2514c038…` — it **contains** the F64-01
difficulty enforcement but **not** the F66-A001 timestamp fix or the F67
manifest gate (both live only on this branch, verified in separate builds).
Always record the exact commit under audit.

## What changed in F67 (claims an auditor should re-derive)

1. **Snapshot manifest startup gate** (`context.cpp` initialize path):
   manifest fields + MMR root (persisted .mmr) + SMT root (bounded rebuild)
   are verified against snapshot-time state when a manifest exists;
   mismatch/corruption refuses startup. Regression:
   `test_snapshot_manifest_startup_gate`. Open design choice remains
   F65-01 (options A–E in `docs/CONSENSUS_SECURITY_F67.md`) — **owner decision**.
2. **Fast-path equivalence differential test** (`test_fastpath_equivalence`):
   13 crafted cases (valid, chained, double-spend, duplicate input,
   immature, bad sig, wrong chain, inflated output, zero-output, coinbase
   overclaim, bad merkle + reorg valid/invalid) — ChainState accept vs
   manual validate+post-view verdicts and UTXO sets identical.
   Randomized differential fuzzing remains recommended.
3. **Seeded-keygen:** patch is a faithful FIPS 204 KeyGen_internal
   factorization; **no production callers** of seeded paths; pinned
   test vector SHA3-256(pk@xi[i]=7i+1) =
   `16d248ccc3ca9f97663c2e51e91c5f9419014b1345c07a074a0e27c3eba50636`
   (reproduce with any FIPS 204 implementation). See `docs/CRYPTO_REVIEW_F67.md`.
4. **Selfish-mining model** (`test_selfish_mining_model`): real ChainState
   acceptance under a modeled lottery; simplified γ=0 publish/abandon
   strategy measured reward fractions 0.007/0.012/0.201/0.225 at shares
   25/33/40/45% vs honest 0.295/0.365/0.420/0.473 — simplified strategy is
   unprofitable at all tested shares; optimal-strategy threshold is
   **NOT VERIFIED** by this model.
5. **Storage:** `test_persist_prune_restart` pins prune+restart behavior
   and the F65-01 divergence at storage level. See
   `docs/STORAGE_RECOVERY_F67.md`.

## Evidence map (claim → artifact)

| Claim area | Primary evidence | Status |
|---|---|---|
| Difficulty enforcement (F64-01) | unit regression + live crafted rejection (campaign/HI/simulator) | TESTED-PASS |
| Fast-path equivalence | `test_fastpath_equivalence` (structured cases) | PARTIALLY VERIFIED (random differential pending) |
| Snapshot integrity gates | unit (manifest tamper, corrupt SMT/MMR, restart) + HI-S01 live | TESTED-PASS |
| Snapshot-anchor divergence (F65-01) | unit pinned divergence + storage-level pin | TESTED-FAIL (design limitation; owner decision) |
| Seeded keygen determinism/vector | unit + pinned digest above | TESTED-PASS (cross-impl reproduction by auditor requested) |
| Selfish mining resistance (γ=0 simplified) | unit model over real acceptance | PARTIALLY VERIFIED |
| Eclipse demonstrable + healable | SIM-B01/E01 live; B04 partial (F66-A001 precondition) | TESTED-PASS (bounded topology) |
| Peer persistence recovery | SIM-B03 live | TESTED-PASS |
| 24h campaign resilience | `artifacts/adversarial/campaign-1` (in progress at F67 write time) | PARTIALLY VERIFIED until accumulated ≥86400 |

## How to verify patches (F67 additions)

- F66-A001 fix: separate build dir (campaign binary untouched):
  `build/f66-fix` (or any clean build) — 15 consecutive `push` invocations
  accepted; pre-fix binary stalls on the 2nd+ invocation pattern at scale
  (campaign log evidence, height 451 stall).
- F67 manifest gate: `test_snapshot_manifest_startup_gate` (tamper height +
  recomputed checksum, garbage manifest, removed manifest remedy path).
- Differential: `test_fastpath_equivalence` case list in
  `docs/CONSENSUS_SECURITY_F67.md` §2.

## Reporting

Severity/process: `SECURITY.md` + `docs/VULNERABILITY_MANAGEMENT_F64.md`.
Findings template: `audit/FINDING_TEMPLATE.md`. Internal registers:
`docs/SECURITY_AUDIT_F64.md`, `docs/SECURITY_REMEDIATION_REPORT.md`.
