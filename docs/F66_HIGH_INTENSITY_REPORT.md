# F66_HIGH_INTENSITY_REPORT.md — 60-minute high-intensity adversarial worker

Worker: `scripts/high_intensity_worker.py` (detached, pid 9376),
workdir `artifacts/adversarial/high-intensity-1h/`, binary sha256
`2514c038…` (identical frozen campaign binary, commit tree `322a4f1`).
Committed on `f67-deep-validation` (stacked on `f66-completion-campaign`)
because the live campaign metrics/checkpoint files are locked by the
running controller and cannot be checked out across branches; content is
identical either way in the stacked PR chain.

## Timeline (real time)

- Start: 2026-12-11T09:55:27Z (worker log).
- End: start + 3861s active (`summary.json.active_duration_seconds`),
  complete=true. No simulated time.

## Scenario results (evidence: `scenarios.jsonl`, preserved verbatim)

| ID | Scenario | Status | Evidence summary |
|---|---|---|---|
| HI-C01 | consensus fork/block injection race | **PASS** | 4 validblock + 4 bad-mode injections; bad blocks rejected; all 4 nodes converged to identical tip/digest (566) before/after |
| HI-P01 | P2P storm (raw, all modes, 112 cycles) | **FAIL as recorded → reclassified Low** | A/B/D digests identical; sync-copy from C timed out under storm (C was a storm target). Main-campaign convergence checks bracketing the window were OK — sync latency under bounded slowloris, not divergence |
| HI-P02 | AUTH2 replay ×3 | **PASS** | every replayed signature rejected (connection closed, 0 post-replay bytes) |
| HI-T01 | tx conflicts/duplicates | **INCONCLUSIVE** | mine-105 hit the F66-A001 future-timestamp bound at height 696 (downstream effect of the poisoned campaign timestamps); scenario mechanics previously PASS in smoke at height ~530 |
| HI-S01 | storage corrupt-copies + kill-9 temp serve | **PASS** | truncated .mmr/.smt and flipped manifest copies all came up alive (rebuild/fallback); main nodes converged after |
| HI-R01 | RPC malformed/auth/flood on copy | **PASS** | open /info 200; garbage→405 response; oversized header→400/reset; token missing/wrong/oversized→401; correct→200; heavy-endpoint flood bounded |
| HI-X01 | combined layered finale + quiet convergence | **FAIL as recorded → reclassified** | 61 combined cycles; after 180s quiet, A/B digests identical (696) while sync-copies from C/D timed out under residual load. No divergent tip was ever observed from any responding node. Main-campaign checks remained OK |

Counts: PASS 4 (C01, P02, S01, R01), FAIL-as-recorded 2 (P01, X01 — both
sync-unavailability under load, analyzed above), INCONCLUSIVE 1 (T01).
Raw attacks executed: 346; crafted blocks: 69; temp serves: 1 sequence
(storage copies), all terminated (no leaked processes; ports 18751/18761
free after completion — verified).

## Findings

- **No new vulnerabilities found by this worker.** No node crashed from
  worker attacks; no invalid block/tx was accepted into any canonical
  chain; no UTXO divergence was ever observed (every responding node
  always matched tip+digest).
- **F66-A001 status:** unchanged — fix exists on branch (`0a058cd`,
  separately verified), campaign/HI binaries deliberately frozen without
  it. Its downstream effects were visible twice in this run (HI-T01
  INCONCLUSIVE; throttled honest growth), recorded honestly rather than
  hidden.
- **Sync-under-load observation (Low):** sync-copy queries against a
  storm-loaded node can exceed client timeouts (180–300s) while the node
  itself remains healthy and converged. Availability note for operators
  relying on sync-copy polling during attacks; no consensus impact.
- **Worker RAM telemetry defect (Informational, worker-side only):** the
  worker's free-RAM sampler returned its 99.0 fallback sentinel throughout
  (ctypes struct call failed on this host), so the RAM half of its resource
  guard was effectively disk-only during this run. Disk guard WAS active
  (min 88.9 GB free). Main-campaign metrics (independent sampler) provide
  the authoritative resource picture below. Fixing the sampler is a
  worker-tooling follow-up, not a product bug.

## Recovery & convergence

- Worker-end convergence check: A/B identical (696); C/D sync-copies timed
  out at that instant under finale load. Independently, the main campaign
  controller's own convergence checks (with heal restarts) remained OK
  across the whole window (46→49 checks), and post-worker main-campaign
  checkpoint continued advancing with all 4 nodes alive — the main
  campaign was not destabilized by the worker (its explicit design goal).
- Corrupt-copy temp serves: all recovered or remained cleanly alive;
  no main-node storage was ever touched in place (copies only).

## Resource peaks (authoritative: main campaign metrics.csv, 3824 samples)

- Node RSS peaks: A 42.0 MB, B 39.1 MB, C 38.5 MB, D 39.5 MB; last samples
  ~37–39 MB. Controller RSS ~16–25 MB.
- Disk free minimum: 88.9 GB (unchanged headroom throughout).
- Worker process footprint: short-lived adversarial_peer/RPC/temp-serve
  processes only; all terminated at worker end (verified ports free).

## Leftover risks

F65-01 snapshot-anchor divergence (owner decision pending) · F66-A001 in
frozen campaign binary (fix ready on branch) · sync latency under
slowloris-class load (Low) · worker RAM-sampler defect (tooling) ·
everything in `docs/ADVERSARIAL_TEST_MATRIX.md` marked PARTIALLY/NOT TESTED
or NEEDS INDEPENDENT AUDIT. Passing these scenarios does not imply safety
against all attacks, and this internal worker is not an independent audit.
