# 10 — Threat model

Canonical: `doc/THREAT_MODEL.md`, `docs/SECURITY_REVIEW.md` §3 (maintained
open-issues list), `docs/TESTNET_READINESS.md` (risk matrix by area with
VERIFIED / IMPLEMENTED-UNVERIFIED / MISSING / EXTERNAL grading).

Adversary classes: remote unauthenticated peer, authenticated-but-malicious
peer, malicious miner (majority/minority hashrate), local attacker with
read access to operator files, malicious RPC client, supply-chain attacker
against build inputs. Out of scope: compromised operator machine, physical
access, social engineering (see `SECURITY.md`).

Auditor focus: re-grade the TESTNET_READINESS matrix against current code;
every IMPLEMENTED-UNVERIFIED item is a suggested audit target. F64 register
(`docs/SECURITY_AUDIT_F64.md`) supersedes older severity statements where
they conflict.
