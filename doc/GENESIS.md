# Genesis Preparation (NOT an official genesis)

Status: **Preparation only.** No official mainnet genesis has been created or
published. This document records exactly how the current genesis block is
constructed in code so that, once the project owner approves the final
parameters, the official genesis can be reproduced and verified by anyone.

## Current construction (in code)

Genesis is built deterministically by `make_genesis()` in
`src/kernel/chainstate.cpp` from the selected `ConsensusParams`:

| Field | Value |
|---|---|
| version | 1 |
| previous_hash | 64 zero bytes |
| merkle_root | 64 zero bytes |
| timestamp | 1735689600 (2025-01-01T00:00:00Z) |
| target | `params.initial_target` (mainnet: pow_limit; regtest: max target) |
| nonce | 0 |
| tx_count | 0 (genesis carries no transactions — no premine) |

Network magic (P2P envelope): `0x31525541` ("AUR1", little-endian on wire).
Chain IDs: 1 = mainnet parameters, 2 = regtest parameters.

## Reproducing the genesis hash today

```
aurelia.exe info 1   # prints genesis=... for mainnet parameters
aurelia.exe info 2   # prints genesis=... for regtest parameters
```

The genesis hash is `SHA3-512("AUR-BLOCK-v1" || header_serialization)` with
the fields above. Anyone building from the same source with an identical
toolchain can reproduce it; the reproducible-build procedure and hashes are
covered in `docs/TEST_REPORT.md` (release section).

## Before an official genesis may be created

1. Consensus parameters locked (difficulty algorithm decision ASERT vs
   AUR-DIFF-1, min/max target bounds, timestamps rules) — see
   `doc/CONSENSUS.md` open issues.
2. Independent audit completed and findings addressed.
3. Private testnet run with the exact genesis parameters on the testnet
   chain id, then promoted unchanged to mainnet parameters (only chain id /
   network magic differ, and that difference must be an explicit, reviewed
   parameter change).
4. Owner approval of: genesis timestamp, initial target/difficulty, network
   magic, and chain ids.

Until then, regtest/demo genesis values must not be presented as mainnet
parameters.
