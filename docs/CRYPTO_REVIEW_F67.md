# CRYPTO_REVIEW_F67.md — ML-DSA-65 / SLH-DSA / seeded-keygen review (F67-03)

Scope: vendored pq-crystals ML-DSA reference + `aurelia-seeded-keygen.patch`,
Aurelia wrappers (`src/crypto/ml_dsa.cpp`, `slh_dsa.cpp`, `signature.cpp`),
wallet key handling, AUTH2 identity keys. Labels: VERIFIED / TESTED-PASS /
PARTIALLY VERIFIED / NOT TESTED / NEEDS INDEPENDENT AUDIT.

## 1. Seeded-keygen patch — what it actually changes

The patch is a minimal, faithful factorization of FIPS 204 ML-DSA.KeyGen
(algorithm 6) out of upstream `crypto_sign_keypair`:
`crypto_sign_keypair_seeded(pk, sk, xi)` copies the 32-byte seed into the
expansion buffer exactly where upstream drew `randombytes(SEEDBYTES)`, then
runs the identical shake256 expansion with K/L domain bytes.
`crypto_sign_keypair` retains upstream behavior byte-for-byte: draw xi from
`randombytes()` (shim → libsodium `randombytes_buf`, aborts on sodium_init
failure) and delegate. **No other upstream file is modified** (patch header
states this; diff verified line-by-line in F67).

Security distinctions that matter:
- **Deterministic-by-design ≠ weak:** seeded keygen is a pure function of
  xi (FIPS 204 KeyGen_internal). It is only as secret as xi.
- **Production callers of seeded paths: none.** Grep-verified: 
  `ml_dsa_65_keygen_from_seed` and `slh_dsa_keygen_from_seed` have no
  production callers (wallet/identity/miner creation all use random
  keygen). The seeded API is currently dead code outside tests — a future
  wallet-seed feature must treat xi as a top-secret wallet seed (encrypt
  at rest, zeroize, never log). Recorded as a design constraint, not a bug.
- **Seed reuse risk:** if a future feature derives multiple keys from one
  seed without domain separation, related-key exposure follows from the
  derivation design, not from ML-DSA itself. No such derivation exists today.
- **Memory hygiene:** wrappers `sodium_memzero` local secret copies after
  move (ml_dsa keygen + seeded; slh export). Upstream `seedbuf` stack copies
  are not zeroized (inherited upstream behavior, stack-resident, process-
  lifetime only) — Low/Informational, auditor may flag.

## 2. Test vectors & determinism (TESTED-PASS)

- ML-DSA-65 seeded keygen is deterministic (same xi ⇒ identical pk/sk),
  size-exact (pk 1952 B / sk 4032 B), seeded keys sign+verify, and
  cross-seed verification fails (`test_ml_dsa` F67-03 additions).
- **Pinned vector:** for xi[i] = i*7+1 (i<32), SHA3-256(pk) =
  `16d248ccc3ca9f97663c2e51e91c5f9419014b1345c07a074a0e27c3eba50636`
  is asserted in the unit suite. Because FIPS 204 KeyGen_internal(xi) is
  fully deterministic, any correct ML-DSA-65 implementation must derive
  this public key — the pin is a genuine cross-implementation check value
  for auditors to reproduce with independent tooling (e.g. OpenSSL 3.5
  ML-DSA or another FIPS 204 implementation fed the same xi).
- SLH-DSA seeded keygen (OpenSSL EVP, SHA3-512-stretched 48-byte seed
  param) is likewise deterministic with sign/verify round-trip
  (`test_slh_dsa`). Cross-implementation pinning for SLH-DSA was **NOT
  TESTED** (OpenSSL seed-parameter semantics are implementation-specific;
  treat the stretch construction as Aurelia-internal, not a standard KDF).
- Random keygen paths: libsodium CSPRNG via `randombytes_buf`
  (abort-on-init-failure in the dilithium shim — fail-closed, correct).

## 3. Wrapper & algorithm-confusion review (TESTED-PASS)

- Exact size gates before any backend call (pubkey/signature/secret) in
  `signature.cpp`, `ml_dsa.cpp`, `slh_dsa.cpp`; unknown alg ⇒ reject.
- Algorithm binding: locking script commits to (alg, pubkey); input alg
  must equal script alg; legacy Ed25519 rejected where params disallow;
  wallet `alg=` range-checked (no uint16 aliasing, F64-02).
- Domain separation: ML-DSA context `"AUR-MLDSA65-v1"`; sighash
  `"AUR-SIGHASH-ALL-v1"`; txid `"AUR-TXID-v1"` over no-witness form;
  pubkey commitment `"AUR-PUBKEY-v1"`; AUTH2 `"AUR-AUTH2-v1"`.
- Signature cache: pure-function memoization keyed over
  (alg, pubkey, message, signature) with size pre-guard and bounded
  clear-wholesale eviction — cannot change verdicts (F64-06 re-verified).
- Secret leakage: no secret material in logs (grep-verified paths logging
  errors only); password entry hidden-prompt only; wallet files owner-only
  (POSIX, F64-03).

## 4. Not verified / auditor items

- Vendored reference C code beyond the patch (timing side channels,
  fault behavior) — **NEEDS INDEPENDENT AUDIT**; no constant-time claim is
  made by this review.
- Cross-platform vector reproduction (same xi ⇒ same pk on Linux/glibc
  build) — the pinned digest enables it; not executed in F67 (Windows-only
  host for this wave; Linux CI builds the same sources).
- SLH-DSA parameter set choice (128s via OpenSSL name) and its
  seed-stretch construction — auditor review requested.
- Deterministic wallet-from-seed *feature* design (if ever proposed):
  needs its own spec + audit before any implementation.
