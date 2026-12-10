# Post-Quantum Cryptography Plan

Status: **ML-DSA-65 backend integrated (regtest+mainnet policy); SLH-DSA pending**

## Goals

Make transaction authorization and future P2P authentication resistant to
cryptographically relevant quantum computers without breaking UTXO verification.

## Signature policy

- Primary: ML-DSA-65 (FIPS 204). Public key 1,952 bytes, secret key 4,032 bytes,
  signature 3,309 bytes.
- Backup: SLH-DSA (FIPS 205) for algorithm diversity.
- Ed25519 is legacy/regtest only and must not be required for mainnet value.

## Current implementation status

- Algorithm IDs and locking-script commitments are algorithm-aware.
- ML-DSA-65 is implemented through the vendored pq-crystals/dilithium reference
  code in `src/crypto/third_party/dilithium` behind `src/crypto/ml_dsa.*` and the
  `signature_*` interface. Every signature is bound to the Aurelia context string
  `AUR-MLDSA65-v1`.
- `signature_algorithm_supported()` returns true for Ed25519-legacy (regtest only)
  and ML-DSA-65. SLH-DSA remains registered but unsupported.
- Mainnet params set `allow_legacy_signatures=false`; mainnet transactions must
  use ML-DSA-65 (or a future approved PQ algorithm).

## Migration rules (planned)

1. Add backend behind `signature_*` interface; no consensus logic changes.
2. Publish test vectors and benchmark CPU/memory/verification cost.
3. Enable PQ algorithm IDs by consensus version on testnet.
4. Let users create PQ addresses and migrate UTXOs voluntarily.
5. Define sunset rules for legacy algorithms only after adoption thresholds.

## Threat notes

- Grover reduces hash search complexity but does not break SHA3-512 by itself;
  PoW parameters must be re-evaluated closer to launch.
- Shor threatens ECDSA/RSA/discrete-log signatures; ML-DSA addresses that class.
- ML-KEM is for key establishment only and does not authenticate peers by itself.
