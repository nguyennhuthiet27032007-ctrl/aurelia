# INDEPENDENT_AUDIT_CHECKLIST_F67.md — Auditor checklist with evidence pointers

Status vocabulary: VERIFIED / TESTED-PASS / PARTIALLY VERIFIED / NOT TESTED /
NEEDS INDEPENDENT AUDIT / OWNER DECISION REQUIRED. Internal results below are
claims to re-derive, not conclusions. **No independent audit has occurred.**

## A. Consensus & difficulty (F67-01/02/04)
- [ ] Re-derive expected-target enforcement on fast AND reorg paths
  (`chainstate.cpp:118 expected_target_for`, `:234` check); boundary cases
  h%2016==0, anchor==genesis, interval edge values. Evidence: F64-01, F65.
- [ ] Snapshot-anchor divergence (F65-01): reproduce with
  `test_snapshot_anchor_fallback` + `test_persist_prune_restart`; assess
  options A–E in `docs/CONSENSUS_SECURITY_F67.md` §1. OWNER DECISION REQUIRED.
- [ ] Fast-path/full/reorg equivalence: extend `test_fastpath_equivalence`
  with randomized differential corpus (structured cases PASS — PARTIALLY VERIFIED).
- [ ] Selfish-mining economics with optimal strategies + propagation γ>0:
  NOT TESTED by F67 model (simplified γ=0 variant only) — NEEDS INDEPENDENT AUDIT.
- [ ] Historical compatibility of F64-01 on a real 2016-interval chain:
  fixtures scale the interval — PARTIALLY VERIFIED; production-scale replay
  NOT TESTED.

## B. Cryptography & seeded keygen (F67-03)
- [ ] Reproduce pinned ML-DSA vector: seed xi[i]=i*7+1 ⇒
  SHA3-256(pk)=`16d248cc…50636` with an independent FIPS 204 implementation.
- [ ] Audit vendored pq-crystals diff beyond the seeded-keygen patch
  (timing/fault behavior): NEEDS INDEPENDENT AUDIT.
- [ ] Confirm no production caller uses seeded keygen; review any future
  seed-derived wallet design before implementation.
- [ ] SLH-DSA parameter/seed-stretch construction review: NEEDS INDEPENDENT AUDIT.

## C. Network (F67-05)
- [ ] Eclipse bounds: seed/book diversity is operator trust — verify no
  code path trusts a single seed's chain *without* chainwork comparison
  (SIM-B01/A02 evidence; B04 partial).
- [ ] Peer-book poisoning persistence: SIM-B03 recovery path; long-term
  book hygiene NOT TESTED.
- [ ] AUTH2 transcript completeness/red-team downgrade attempts beyond
  replay (covered: replay, wrong alg/sizes, genesis mismatch).

## D. Storage & recovery (F67-06)
- [ ] Manifest gate bypass attempts (valid-checksum forgery of fields):
  unit-covered for height; root-field forgeries beyond tamper tests —
  PARTIALLY VERIFIED.
- [ ] Real disk-full (not fault-injected) behavior: NOT TESTED.
- [ ] Prune+snapshot+restart at production heights: fixtures only — PARTIALLY VERIFIED.

## E. Campaign/live evidence to sample-check
- [ ] 24h campaign checkpoint/findings/summary artifacts
  (`artifacts/adversarial/campaign-1`, sha256 `2514c038…`, F66-A001 frozen-
  binary disclosure) — verify digests/convergence claims independently.
- [ ] HI worker report + simulator-1..4 scenario records (incl. reclassified
  SIM-A02/HI-P01 analyses in `docs/SECURITY_REMEDIATION_REPORT.md`).
- [ ] F66-A001 fix commit `0a058cd` + separate-build verification evidence.
