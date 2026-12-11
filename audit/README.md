# Aurelia — Independent Audit Handoff Package (F64)

Status: **PREPARED FOR INDEPENDENT AUDIT — NOT AUDITED.** No independent
security audit has been performed or completed for Aurelia. This directory
is the auditor's entry point; canonical specifications live in `doc/` and
`docs/` and are referenced (not copied) from here so there is exactly one
source of truth per topic.

## Ground rules for this package

- Base reviewed state: `main` at `c1b471c`, plus branch
  `f62-external-validation` (PR #1, docs/scripts) and
  `f64-security-remediation` (PR #2, code fixes F64-01..04). Always record
  the exact commit you audited in your report.
- No private keys, tokens, passwords, or live wallet/chain data are (or
  must ever be) committed to this repository. If you find any, treat it as
  a finding and stop.
- Aurelia is pre-release. Do not send real funds to it (see `SECURITY.md`).

## Index

| # | Document | Canonical spec |
|---|----------|---------------|
| 01 | Architecture overview | `doc/ARCHITECTURE.md` |
| 02 | Consensus specification | `doc/CONSENSUS.md`, `doc/ECONOMICS.md` |
| 03 | Cryptography specification | `doc/CRYPTOGRAPHY.md`, `doc/POST_QUANTUM.md` |
| 04 | Transaction/block validation | `doc/TRANSACTION_SPEC.md`, `doc/BLOCK_SPEC.md` |
| 05 | P2P protocol | `doc/NETWORK_SPEC.md` |
| 06 | Authentication & identity (AUTH2) | `doc/NETWORK_SPEC.md` |
| 07 | Wallet & key management | `doc/WALLET.md` |
| 08 | Storage & recovery | `doc/DATABASE.md`, `docs/STATE_ARCHITECTURE_F55.md` |
| 09 | RPC security | `doc/RPC.md` |
| 10 | Threat model | `doc/THREAT_MODEL.md`, `docs/SECURITY_REVIEW.md` |
| 11 | Attack surface inventory | `docs/AUDITOR_HANDOFF_F62.md` §3 |
| 12 | Security assumptions | `docs/AUDITOR_HANDOFF_F62.md` §4 |
| 13 | Known limitations | `docs/SECURITY_AUDIT_F64.md` F64-07/08 |
| 14 | Historical vulnerability fixes | `docs/SECURITY_REVIEW.md`, `docs/TEST_REPORT.md` (F1–F61), `docs/SECURITY_AUDIT_F64.md` (F64) |
| 15 | Build instructions | `README.md`, `CMakePresets.json`, `.github/workflows/ci.yml` |
| 16 | Test instructions | `docs/TEST_REPORT.md`, `test/` |
| 17 | Fuzz corpus & reproduction | `fuzz/`, `.github/workflows/ci.yml` (linux-fuzz-tsan) |
| 18 | CI evidence | `docs/TEST_REPORT.md`, GitHub Actions runs |
| 19 | Auditor checklist | `docs/AUDITOR_HANDOFF_F62.md` §5 + F64 additions in `docs/SECURITY_AUDIT_F64.md` |

Top-level guides: `docs/AUDITOR_README_F64.md` (how to work),
`docs/SECURITY_AUDIT_F64.md` (internal findings register),
`docs/VULNERABILITY_MANAGEMENT_F64.md` (intake → patch → verify → disclose),
`audit/FINDING_TEMPLATE.md` (per-finding report template).
