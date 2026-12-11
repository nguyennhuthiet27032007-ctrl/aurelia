# 11 — Attack surface inventory

Canonical maintained table: `docs/AUDITOR_HANDOFF_F62.md` §3 (11 surfaces:
P2P framing, AUTH2, relay/sync, PoW/retarget, mempool, RPC HTTP, wallet
store, storage writes, snapshot/manifest parse, CLI input, build supply
chain) — each with entry points, controls, and evidence status.

F64 updates since: expected-target enforcement closes the PoW-surface gap
(F64-01); wallet load surface hardened (F64-02); file-permission surface
(F64-03); HELLO nonce RNG (F64-04). Re-verify each row against the commit
you audit; line-level entry points are in docs 02–09 of this package.
