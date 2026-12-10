# Architecture

Status: **Draft**

## Implemented modules

- `src/util`: deterministic serialization and hex helpers.
- `src/crypto`: libsodium-backed SHA3 and signature abstraction.
- `src/primitives`: outpoint, transaction, block, merkle.
- `src/script`: locking-script encode/parse/commitment checks.
- `src/consensus`: params, BigUInt, subsidy, chainwork/retarget, validation.
- `src/coins`: UTXO view.
- `src/kernel`: chainstate with undo-based disconnect (tip UTXO view + per-entry undo lists) and chainwork tip selection.
- `src/mempool`: simple conflict-aware mempool.
- `src/mining`: block template creation and CPU nonce search.
- `src/net`: MVP TCP transport and message codec (`HELLO`, `BLOCK`, `TX`, `PING/PONG`).
- `src/rpc`: MVP observer-only HTTP JSON endpoints.
- `src/wallet`: key/address helpers, input signing, plaintext regtest store, and send/mine CLI support.
- `src/node`: minimal context wiring chainstate + mempool + LevelDB block storage (with undo records, UTXO snapshots, pruning).

## Dependency rules

- `primitives` must not depend on `node`, `wallet`, `rpc`, or `interfaces`.
- `consensus` must not depend on wallet/RPC/explorer.
- `crypto` must not contain economic logic.
- `kernel` owns chainstate; `coins` owns UTXO storage abstraction.
- `mempool` and `policy` are not consensus.
- `wallet` uses signature interfaces only.

## Current MVP compromises

- Chainstate keeps only the tip UTXO view plus per-entry undo lists;
  branch views are rebuilt by disconnect/reconnect walks to the common
  ancestor. On disk, LevelDB holds blocks, hash index, undo records and
  UTXO snapshots (RocksDB migration remains a long-term option).
- Signature verification supports Ed25519-legacy for regtest only.
- Network is multi-peer serve MVP with header-first sync and peer scoring;
  RPC is observer-only (TLS/token-auth/rate-limit supported). Full explorer
  and production wallet persistence are not implemented.
