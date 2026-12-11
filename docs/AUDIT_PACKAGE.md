# AUDIT_PACKAGE.md — Handover package for independent security audit

**Status: PREPARED, NOT AUDITED.** This package prepares evidence and scope
for a third-party audit. It does not claim any audit has been performed.
F62 update: see `docs/AUDITOR_HANDOFF_F62.md` for the indexed handoff
(single source of truth per topic), attack-surface inventory, security
assumptions, and the mandatory 10-item auditor checklist.

## Scope for the auditor

- Consensus: `src/consensus/`, `src/kernel/`, `src/primitives/`,
  `src/coins/`, `src/script/` — spec: `doc/CONSENSUS.md`, `doc/BLOCK_SPEC.md`,
  `doc/TRANSACTION_SPEC.md`, `doc/ECONOMICS.md`.
- Cryptography integration: `src/crypto/` (libsodium SHA3/Ed25519 wrappers;
  vendored pq-crystals ML-DSA reference under `src/crypto/third_party/`;
  SLH-DSA via OpenSSL EVP). Spec: `doc/CRYPTOGRAPHY.md`, `doc/POST_QUANTUM.md`.
- Networking: `src/net/` (envelope, HELLO/AUTH2, gossip), `src/rpc/`
  (observer HTTP + TLS). Spec: `doc/NETWORK_SPEC.md`, `doc/RPC.md`.
- Storage: `src/node/blockstorage.*` (LevelDB schema, undo, snapshots,
  pruning, canonical index), `doc/DATABASE.md`.
- Wallet/keys: `src/wallet/` (CLI, encrypted store), `doc/WALLET.md`.
- Node wiring: `src/node/context.*`, `src/main.cpp` (CLI surface),
  `doc/ARCHITECTURE.md`, `doc/THREAT_MODEL.md`, `doc/OPERATIONS.md`.

## Dependency inventory (for supply-chain review)

| Component | Source | Notes |
|---|---|---|
| libsodium | vendored headers + import lib under `src/libsodium/` (dll copied next to binary) | SHA3-512/256, Ed25519, Argon2id, XChaCha20-Poly1305, HMAC |
| OpenSSL 3.5 (static) | `.deps/openssl-install` (local build) | SLH-DSA EVP, TLS for RPC/P2P |
| LevelDB (static) | `.deps/leveldb-install` (local build) | Block store |
| pq-crystals/dilithium reference | vendored C sources `src/crypto/third_party/dilithium/ref/` + `aurelia-seeded-keygen.patch`, `LICENSE.upstream` | ML-DSA-65 backend behind `src/crypto/ml_dsa.*` |
| LZSS snapshot codec | implemented in `src/node/blockstorage.cpp` | No external compression dependency |
| Boost/none | — | No Boost dependency; sockets via Winsock/POSIX directly |

Versions actually linked into shipped artifacts must be re-confirmed from
the release build directory at handover time (`CMakeCache.txt`).

## Evidence already produced (internal, not a substitute for audit)

- Unit suite: **1726 checks / 0 failures** (see `docs/TEST_REPORT.md`).
- ASan/UBSan unit run: PASS (MinGW; leak check disabled, see report).
- Mutation fuzzing under ASan/UBSan: 300.000 iterations, no crash;
  coverage-guided libFuzzer/TSan **not yet run** (Windows/MinGW platform
  limitation — CI workflow prepared at `.github/workflows/ci.yml`).
- Consistency: Python independent consensus vectors PASS;
  reproducible release build SHA256 identical across two clean builds
  on this machine; 3-node integration smokes (fork race, partition/heal,
  crash kill-9 recovery, malicious probe) PASS.

## Known limitations to focus audit effort on

See `docs/SECURITY_REVIEW.md` section 3 for the maintained list. Headlines:

1. P2P transport is plaintext by default (TLS opt-in); gossip discovery is
   query/response during sync, not full automatic mesh discovery.
2. Node identity secret keys are stored in plaintext files (dev/regtest
   grade; needs OS key protection for production).
3. Canonical-chain index is an advisory cache with append-order fallback;
   fork-aware height semantics after pruning deserve review.
4. No independent consensus implementation has been written by a second
   team yet (Python arithmetic model only).
5. No production CA, signing key, or public testnet exists yet (DEPLOYMENT).

## Handover checklist (before auditor starts)

- [ ] Freeze a commit; record `git rev-parse HEAD` and working-tree status.
- [ ] Tag the exact source snapshot (including `.deps` build provenance note).
- [ ] Provide this package + `BAN_KE_HOACH.md` + `doc/` specs + `docs/`.
- [ ] Provide build instructions per platform (`README.md` + CI workflow).
- [ ] Agree scope, severity definitions, and disclosure process in writing.
