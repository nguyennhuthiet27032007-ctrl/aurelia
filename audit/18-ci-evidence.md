# 18 — CI evidence

Workflow: `.github/workflows/ci.yml` — two jobs on push/PR:
`linux-release` (build, unit, integration smoke, reproducible-build cmp,
artifact upload) and `linux-fuzz-tsan` (ASan/UBSan unit + libFuzzer 120s +
TSan unit). F64 added an ops-script regression step to linux-release
(genesis tool, backup/restore/symlink/sign/faucet refusals — real execution).

Notable green runs (verify on GitHub Actions tab):
48577417755 (F49 first Linux green) · 48583611607 (F50) · 48592120731 (F52) ·
48596994527 (F53) · 48602385299 (F54) · 48608110964 (F55) · 48612216806 (F56) ·
48620550497 (F57) · 48676440085 (F58–F60) · 48679105196 (F61) ·
48683042161 + 48684011461 (F62) · 48689504019 (F63+gitignore fix) ·
48690601485 (PR #1 head). F64 remediation branch runs are linked from PR #2.

Unit counts: 3508 (F61) → 3548 (F64, after F64-01/02 tests).
