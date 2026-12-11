# 03 — Cryptography specification

Canonical: `doc/CRYPTOGRAPHY.md`, `doc/POST_QUANTUM.md`.

Primitives and wrappers:
- SHA3-512/256 via OpenSSL EVP: `src/crypto/hash.cpp`.
- ML-DSA-65 (FIPS 204): `src/crypto/ml_dsa.cpp` — exact size checks before
  backend calls (lines 49–69), context string `AUR-MLDSA65-v1` passed as the
  ML-DSA context parameter. Backend: vendored pq-crystals reference
  (`src/crypto/third_party/dilithium/ref/`) + `aurelia-seeded-keygen.patch`
  — **auditor priority: review the patch and seeded-keygen path**.
- SLH-DSA via OpenSSL EVP: `src/crypto/slh_dsa.cpp` (sizes in `slh_dsa.h`:
  pk 32 B, sk 64 B).
- Ed25519-legacy (regtest only): libsodium detached sign/verify size-guarded
  in `src/crypto/signature.cpp`.
- Signature abstraction + cache: `signature.cpp:150 signature_verify` —
  size pre-guard, SHA3-512 cache key over (alg, pubkey, message, signature),
  bounded 8192 entries cleared wholesale.
- Domain separation: sighash `AUR-SIGHASH-ALL-v1` (`validation.cpp:55`),
  pubkey commitment `AUR-PUBKEY-v1`, AUTH2 `AUR-AUTH2-v1`, SMT/MMR node
  domains in `src/coins/`.

Auditor focus: cache keying completeness, context-string handling in the
vendored backend, SLH-DSA parameter choices, any place a hash is used
without domain separation.
