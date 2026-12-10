# Cryptography Specification

Status: **Draft**

## Primitives

Aurelia does not implement cryptographic primitives. Current dependencies:

- SHA3-512 / SHA3-256: libsodium `crypto_hash_sha3512` / `crypto_hash_sha3256`.
- Ed25519: libsodium `crypto_sign_ed25519_*`.
- ML-DSA-65: FIPS 204 via vendored pq-crystals/dilithium reference code
  (`src/crypto/third_party/dilithium`) wrapped by `src/crypto/ml_dsa.*`.
- SLH-DSA: FIPS 205 backup candidate; registered, no backend yet.

## Algorithm registry

| ID | Name | Status | Use |
|---:|---|---|---|
| 0 | none | consensus | coinbase input marker only |
| 1 | ed25519-legacy | implemented | regtest only; rejected by mainnet params |
| 2 | ml-dsa-65 | implemented | primary PQ target; vendored reference backend |
| 3 | slh-dsa | registered | backup candidate; backend pending |

## Domain separation

All hashes that are not raw SHA3 output use explicit domains:

- `AUR-BLOCK-v1`
- `AUR-TXID-v1`
- `AUR-MERKLE-LEAF-v1`
- `AUR-MERKLE-NODE-v1`
- `AUR-PUBKEY-v1`
- `AUR-SIGHASH-ALL-v1`

## Rules

- No custom crypto primitives.
- No floating point in consensus.
- Private keys must never be logged, sent over RPC, or stored plaintext by default.
- ML-KEM may be used for P2P session encryption only; it is not a transaction signature.
