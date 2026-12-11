# 16 — Test instructions

Canonical: `docs/TEST_REPORT.md` (per-stage evidence), `test/` tree,
`doc/TESTING.md`.

- Unit: build with `AURELIA_BUILD_TESTS=ON` (default), run from repo root:
  `./aurelia_test` (Windows: `build/cmake-release/test/aurelia_test.exe`).
  Baseline at F64: checks=3548 failures=0 (F61 baseline was 3508; F64 adds
  `test_expected_target_enforcement` and expands wallet-store tests).
- Also via CTest: `ctest --test-dir build --output-on-failure`.
- Integration smoke: `bash test/integration_smoke.sh <aurelia-binary>`
  (3-node fork/partition/heal, crash kill-9, malicious probe).
- Python vectors: `test/consensus_vectors.py`, `test/attack_simulation.py`.
- Sanitizers: `-DAURELIA_SANITIZERS=ON` (ASan/UBSan) or CI linux-fuzz-tsan job.
- Fault injection: `-DAURELIA_FAULT_INJECT=ON` test builds only (env-gated
  crash points in storage paths; used by F58 campaigns via `build-fault/`).

Record the exact commit + binary hash with any test evidence you produce.
