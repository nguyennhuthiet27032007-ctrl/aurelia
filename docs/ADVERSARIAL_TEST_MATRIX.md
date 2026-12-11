# ADVERSARIAL_TEST_MATRIX.md — Attack coverage matrix (F66 BTC-class research)

Status key: **TESTED-PASS** (executed, defended) · **TESTED-FAIL** (executed,
defense failed — see finding) · **PARTIALLY TESTED** (some evidence, gaps remain) ·
**NOT TESTED** · **NEEDS INDEPENDENT AUDIT** (designed for external auditor).
Internal testing is not an independent audit. Campaign binary is frozen at
sha256 `2514c038…` (commit `322a4f1` tree); fixes verified separately do not
retroactively change campaign-binary results.

| Attack class | Scenario / evidence | Source | Status |
|---|---|---|---|
| Invalid target (post-F64 downstream) | crafted `badtarget` ×195+ (campaign) + HI-C01/X01 | F66 campaign + HI worker, live | TESTED-PASS |
| Invalid PoW | `badpow` injections | campaign/HI live | TESTED-PASS |
| Bad merkle / tx_count | `badmerkle`, `badtxcount` live | campaign/HI live | TESTED-PASS |
| Timestamp past/future | `badts_past`, `badts_future` live | campaign/HI live | TESTED-PASS |
| Unknown parent | `unknownparent` live | campaign/HI live | TESTED-PASS |
| Honest timestamp compounding (tooling) | F66-A001 stall at h451, reproduced on copies | campaign (real failure) | TESTED-FAIL → fixed on branch, verified separately (`0a058cd`, build/f66-fix), campaign binary still affected by design |
| Retarget boundary exploitation | unit fixtures interval=2/3 (F65), boundary reorg test | unit tests | TESTED-PASS |
| Fork / reorg (small) | racing validblocks, grow-cycle reorgs, deep-reorg unit test | campaign + unit | TESTED-PASS |
| Fork warfare via branch delivery | SIM-A01 observer adopts branch (h632) then reorgs back to canonical (h636), digests exact both ways | simulator-1 live | TESTED-PASS |
| Selfish withholding | SIM-A02 withheld branch vs dual-seeded observer (sees both branches, stays canonical); seed-only adoption = eclipse semantics (SIM-B01) | simulator-2 live | TESTED-PASS for capture-resistance with honest seed present; seed-only view is design limitation (see eclipse row); sustained selfish mining at scale NEEDS INDEPENDENT AUDIT |
| 51% / majority reorg | economics + small-scale mechanics only | research + SIM-A01 | PARTIALLY TESTED (mechanics; majority economics NOT TESTED and not testable ethically at scale) |
| Double-spend (branch) | conflicting spends from identical copies (HI-T01) | HI worker live | TESTED-PASS |
| Double-spend (mempool race) | SIM-C02 burst | simulator | see simulator summary |
| Tx replay across chains | chain_id checks (unit) + address prefix separation | unit/F50 | PARTIALLY TESTED |
| Tx malleability | txid excludes witness (design) + sig exact-verify | code + unit | TESTED-PASS (design-level); live malleated-tx injection NOT TESTED (needs AUTH2-capable injector — adversarial_peer extension candidate) |
| Mempool flooding | caps enforced; duplicate/conflict bursts (HI-T01, SIM-C02) | HI + simulator | TESTED-PASS within bounded rates |
| Dependency-chain exhaustion | SIM-C01 chained spends: live run blocked by F66-A001 poisoned timestamps (mine-105 hits future bound; wallet spendable=0 on reused store); mechanics previously proven live in HI-T01 smoke (pre-poison) + unit chained-spend tests | simulator + HI smoke + unit | PARTIALLY TESTED (blocked by F66-A001 history poisoning, not by a new defect) |
| AUTH2 replay | captured-sig replay ×3+ (campaign P2, HI-P02) | live | TESTED-PASS |
| AUTH2 malformed/downgrade | bad_auth2_pub/algo modes, wrong-genesis hellos | campaign raw + HI-P01 | TESTED-PASS |
| Eclipse (seed-only node) | SIM-B01: node seeded only by attacker fork adopts it (divergent tip at same height), then recovers canonical on honest reseed | simulator live | TESTED-PASS for demonstrability+recovery; eclipse itself is a design limitation (seed trust), not a code bug |
| Sybil pressure | identity churn + connection floods (bounded) | campaign raw churn | PARTIALLY TESTED (bounded topology only; absolute claims NOT made) |
| Partition + heal | campaign kill/heal B, HI combined finale | live | TESTED-PASS |
| Framing garbage/truncated/oversized | raw modes ×1500+ actions | campaign + HI-P01 | TESTED-PASS |
| Slow-loris / connection exhaustion | slowloris + churn bursts (bounded); HI-P01 real run: sync-copy from storm-loaded C timed out once (A/B/D identical, main-campaign convergence OK before/after) | campaign/HI live | PARTIALLY TESTED (bounded storms tolerated; sync latency under heavy slowloris degrades — Low, availability note) |
| Storage kill-9 mid-write | campaign storage events (past phases) + unit fault-injection F58 | live + unit | TESTED-PASS |
| Corrupt MMR/SMT/manifest copies | HI-S01 + SIM storage copies | HI live | TESTED-PASS (recover-or-refuse, no crash-loop observed) |
| Snapshot anchor divergence | F65-01 pinned by unit test | unit | TESTED-FAIL (documented design limitation; owner decision pending) |
| RPC auth bypass attempts | missing/wrong/oversized token → 401 (HI-R01, campaign rpc phase) | live on copy | TESTED-PASS |
| RPC malformed/oversized/flood | garbage, 200–300KB headers, heavy-endpoint flood | HI-R01 live | TESTED-PASS |
| Wallet corrupt files | truncated secret/pair/alg-overflow rejected (F64-02 unit) | unit | TESTED-PASS |
| Wallet permissions | owner-only POSIX asserted (unit, guarded) | unit + Linux CI | TESTED-PASS |
| Resource exhaustion (bounded) | churn/flood windows with RAM/disk guards | campaign/HI/sim | TESTED-PASS within stated bounds; unbounded exhaustion NOT TESTED (by design) |
| ML-DSA seeded-keygen patch | code review pointers only | audit/03 | NEEDS INDEPENDENT AUDIT |
| Fast-path vs full validation equivalence | F52 design + unit differential tests | unit | PARTIALLY TESTED (dedicated equivalence fuzzer recommended) |
| Side-channel (timing) | constant-time compares present; backend timing unmeasured | code | NEEDS INDEPENDENT AUDIT |

## Reading guidance

- "TESTED-PASS" means: the specific exercised scenario was defended under
  the stated bounded conditions on the private network. It never means
  "safe against all attacks" and never substitutes for independent audit.
- F66-A001 is the only TESTED-FAIL in the campaign binary and is a tooling
  bug in the miner CLI (consensus correctly rejected its blocks); the fix
  exists on this branch and passed separate verification.
- F65-01 (snapshot anchor) is TESTED-FAIL as a *design limitation* with an
  owner decision pending — listed here as PARTIALLY/FAIL in the snapshot
  row because the divergence is proven, by design.
