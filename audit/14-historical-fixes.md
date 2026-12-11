# 14 — Historical vulnerability fixes

Ordered history (auditor: verify a sample against git):

- F1–F47 (initial hardening): `docs/SECURITY_REVIEW.md` §1 table (script
  parse crash, merkle mutation CVE-2012-2459 class, version/lock_time
  rules, mempool caps, RPC slow-loris deadline, constant-time MAC, …).
- F48–F50: SIGPIPE, `select_params` no-mainnet-fallback, network separation.
- F53–F56: signature cache hardening, compact relay caps, MMR/SMT,
  witness protocol, RPC digits-only height.
- F57: adversarial decode tests + fuzz harness extension; P0/P1 audit.
- F58: RAM/disk divergence rollback; durable atomic file writes.
- F59: kGetData per-connection cap (10,000).
- F60: wallet default algorithm follows network legacy policy.
- F61: wallet pubkey-size load check; trust/identity mutexes.
- F62: operator/release scripts (no src changes).
- F63: genesis freeze gate hardening; backup/restore sibling & symlink
  refusals; discovered `ops/seed-node.env.example` swallowed by .gitignore.
- F64: F64-01 expected-target enforcement (High), F64-02 wallet secret-key
  validation, F64-03 file permissions, F64-04 HELLO nonce CSPRNG —
  `docs/SECURITY_AUDIT_F64.md`.
