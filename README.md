# Aurelia (AUR)

Independent Layer-1 PoW/UTXO blockchain — C++20 implementation, SHA3-512
mining, post-quantum signatures (ML-DSA-65 primary, SLH-DSA), and optional
privacy: the sender chooses per payment between public, anonymous
(one-time outputs), confidential amounts (Pedersen commitments + range
proofs) and ring signatures that hide which coin funded the spend.

**Status: v1.0.0-rc2 release candidate — pre-mainnet, unaudited.**
A public testnet parameter set exists in `docs/PUBLIC_TESTNET_PARAMETERS.md`
but is still **PROPOSED**: no public testnet is running, no new genesis is
frozen, and mainnet has not been launched. Do not use this code for real
value. See `SECURITY.md` for reporting.

## Networks

| Network | chain_id | address prefix | genesis hash |
|---|---|---|---|
| mainnet params (pre-launch) | 1 | `aur1` | `416a1853…` |
| regtest (default) | 2 | `aur1` | `226f65f5…` |
| public testnet (PROPOSED) | 3 | `aut1` | `577c9a2e…` |

Select with `--network <name>` or `AURELIA_NETWORK` (default: regtest;
never silently falls back). Supply cap 5,000,000,000,000,000 base units
(50,000,000 AUR at 1e-8), 6,575,000 emission blocks at a 480 s target
interval with ASERT difficulty adjustment.

## Features

- **Consensus:** UTXO + LevelDB storage (undo records, snapshots v4,
  pruning), header-first sync with fork-aware reorg, deterministic
  parallel block execution (F80, sequential fallback on any anomaly),
  persistent validation thread pool, mempool with dynamic base-fee
  policy and ancestor-feerate (CPFP) block assembly.
- **Signatures:** ML-DSA-65 (FIPS 204, vendored pq-crystals reference with
  one documented local seeded-keygen change) and SLH-DSA (FIPS 205 via
  OpenSSL EVP) on mainnet/testnet params; Ed25519-legacy on regtest only.
  Aggregate multi-input signing (F69) shrinks PQ witness size ~N-fold.
- **Privacy (sender's choice per payment):**
  - *Public* — the default, long-term key revealed (F70 omission for
    repeat spends).
  - *Anonymous* — one-time outputs sealed to the recipient
    (`wallet anon-address`); unlinkable to their long-term key.
  - *Confidential* — Pedersen value commitments + range proofs hide
    amounts (anonymous payments are confidential by default now).
  - *Ring spends* — MLSAG signatures over decoy coins hide which coin
    funded the spend; key-image registry prevents double-spends.
- **Networking:** compact block relay, tip-gossip, IBLT mempool
  reconciliation (bidirectional), parallel + cross-peer block download
  with in-round chunk retry, peer scoring, authenticated P2P handshake.
- **Mining:** CPU miner, runtime-loaded OpenCL GPU miner (Windows/Linux,
  no SDK needed), Stratum-style pool relay (`poolserve`/`poolmine`) with
  share accounting (share target = block target ≪ 16).

## Build

CMake ≥ 3.20, C++20 compiler. Dependencies: vendored libsodium, OpenSSL
3.5+ (static prefixes under `.deps/` by default, override with
`AURELIA_OPENSSL_ROOT` / `AURELIA_LEVELDB_ROOT`) and LevelDB.

```powershell
cmake --preset windows-clang-release
cmake --build --preset release
.\build\cmake-release\test\aurelia_test.exe   # full unit suite
```

Linux: see `.github/workflows/` (the same presets drive CI: release,
ASan/UBSan, libFuzzer, TSan, integration smoke, reproducible build).
Release packaging: `scripts/make_release.sh [outdir]` (Windows) /
`scripts/make_release_linux.sh` — unsigned unless
`AURELIA_RELEASE_GPG_KEY` is set.

## Quickstart (regtest)

```powershell
.\build\cmake-release\src\aurelia.exe wallet new alice.dat
.\build\cmake-release\src\aurelia.exe mine 120 alice.dat alice.aub
# public payment:
.\build\cmake-release\src\aurelia.exe wallet send alice.dat <bob_address> 1000 alice.aub
# anonymous + confidential + ring-hidden payment:
.\build\cmake-release\src\aurelia.exe wallet anon-address bob.dat
.\build\cmake-release\src\aurelia.exe wallet send alice.dat <bob_anon_address> 1000 alice.aub
```

## Documentation

- `docs/F81_COMPLETE_REMAINING_REPORT.md` … `F84_RING_AND_FEES_REPORT.md` —
  recent feature reports with measurements and stated limits.
- `docs/PUBLIC_TESTNET_PARAMETERS.md` — proposed testnet parameters and
  the launch runbook (owner approval pending).
- `docs/RELEASE_NOTES_v1.0.0-rc1.md` — what this release candidate contains.
- `doc/` — draft specifications (normative only where marked final).
- `docs/PROGRESS.md` — chronological implementation log.

## Security

No independent audit has been performed. Do not use for real value.
Report suspected consensus/crypto issues privately first; see
`SECURITY.md`.
