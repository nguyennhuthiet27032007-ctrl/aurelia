# AUDITOR_README_F64.md — Hướng dẫn auditor (bắt đầu từ đây)

Aurelia has **not** been independently audited. This package prepares you to
audit it. Start here, then follow `audit/README.md`.

## 1. Get the exact source

- Repository: `nguyennhuthiet27032007-ctrl/aurelia`.
- Audited-state candidates: `main` @ `c1b471c`; `f62-external-validation`
  (PR #1, handoff/docs/scripts); `f64-security-remediation` (PR #2, F64
  internal-review fixes). **Record the commit you audit** — findings are
  only valid against a specific tree.
- No secrets belong in this repo. If you encounter credential material in
  the tree, stop and report it as a finding (see §5).

## 2. Build from source

Windows: `cmake --preset windows-clang-release && cmake --build --preset release`
(needs the `.deps/` OpenSSL 3.5 + LevelDB prefixes — see
`audit/15-build-instructions.md` for provenance caveats).
Linux: `bash scripts/make_release_linux.sh dist-linux` with the packages
listed there. CI (`.github/workflows/ci.yml`) is the reference environment.

## 3. Run the tests

- Unit suite from repo root: `aurelia_test` (currently 3548 checks).
- `ctest --test-dir build --output-on-failure` equivalent.
- Integration smoke: `bash test/integration_smoke.sh <binary>`.
- Sanitizers/fuzz: `-DAURELIA_SANITIZERS=ON` builds + the `linux-fuzz-tsan`
  job recipe in ci.yml (libFuzzer 120s). Details: `audit/16`, `audit/17`.

## 4. Reproduce known findings

`docs/SECURITY_AUDIT_F64.md` is the internal register. F64-01 (difficulty
not enforced) is now fixed on the remediation branch — verify by running
`test_expected_target_enforcement` and by crafting a wrong-target block
(steps in the register's Evidence field). F64-02 wallet cases are in
`test_wallet_store`. Treat register severities as claims to re-derive, not
conclusions: classifications say CONFIRMED only where reproduced.

## 5. Check the assumptions

`audit/12-assumptions.md` lists 8 load-bearing assumptions. Challenge each
explicitly; "assumption false" is a legitimate finding with impact analysis.

## 6. Report findings

Use `audit/FINDING_TEMPLATE.md` (one per finding: severity, classification,
evidence with exact commit, root cause file:function). Send reports through
the private channel in `SECURITY.md` — never a public issue for unpatched
issues. Severity definitions are in `SECURITY.md`; the handling pipeline
(triage → confirmation → patch → verification → disclosure) is documented
in `docs/VULNERABILITY_MANAGEMENT_F64.md`.

## 7. Verify patches

A fix is VERIFIED only when: the regression test fails on the pre-fix commit
and passes on the fix commit, the full unit suite passes, and CI (both jobs)
is green on the fix branch. Check run ids in `audit/18-ci-evidence.md` and
the PR that carries the fix — consensus-touching fixes are deliberately on
a separate branch/PR from the F62/F63 package for independent review.
