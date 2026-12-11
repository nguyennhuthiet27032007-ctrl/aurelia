# 09 — RPC security

Canonical: `doc/RPC.md`. Code: `src/rpc/server.cpp` (`handle_client` line 572).

- Observer-only surface (no wallet/signing/mutation methods exist).
- Transport: TLS REQUIRED by default (plaintext refused unless explicit
  `AURELIA_RPC_ALLOW_PLAIN=1` dev env); CA-issued certs via env in prod.
- Auth: optional `AURELIA_RPC_TOKEN` bearer token on EVERY request;
  length-gated `sodium_memcmp` constant-time compare (line ~619–628);
  missing/wrong → 401.
- Abuse controls: per-endpoint-class token buckets per peer IP (light
  burst 300/50s, heavy 60/5s), 429 on excess, 50 violations/5min → 60s IP
  ban, at most 64 concurrent handlers (503 beyond), 10s overall header-read
  deadline, digits-only `/height/` route.
- Input validation: hash/height hex parsing with try/catch → 404; unknown
  paths 404; query strings stripped before routing.

Auditor focus: header parsing edge cases (duplicate Authorization headers —
`find_header_value` takes the first match; verify no smuggling between
proxy and node), rate-limit keying behind NAT/proxies (per-IP), explorer
HTML escaping (all interpolated values are hex/numbers — verify exhaustively),
token handling in logs (must never log the token).
