# 01 — Architecture overview

Canonical: `doc/ARCHITECTURE.md`. Code map (entry points):

- Node binary & CLI surface: `src/main.cpp` (commands dispatch; `make_hello`).
- Chainstate/kernel: `src/kernel/chainstate.cpp` — `ChainState::accept_block`
  (line 208), `expected_target_for` (line 118, F64-01), undo-based reorg.
- Consensus: `src/consensus/` — `validation.cpp:338 validate_block`,
  `chainwork.cpp:45 retarget_target`, `subsidy.cpp` (emission), `params.cpp`.
- Crypto: `src/crypto/` — `signature.cpp` (verify cache), `ml_dsa.cpp`,
  `slh_dsa.cpp`, vendored pq-crystals in `src/crypto/third_party/dilithium/ref/`.
- Coins/state: `src/coins/` (UTXO view, MMR accumulator, Sparse Merkle Tree).
- Node/storage/RPC wiring: `src/node/context.cpp`, `src/node/blockstorage.cpp`,
  `src/rpc/server.cpp` (`handle_client` line 572).
- Networking: `src/net/net.cpp` (transport, AUTH2 `perform_hello` line 860),
  `src/net/protocol.cpp` (`decode_message` line 66).
- Wallet: `src/wallet/wallet.cpp`, `src/wallet/store.cpp`
  (`parse_wallet_stream` line 70).

Auditor focus: dependency rules in ARCHITECTURE.md (primitives must not
depend on node/wallet/rpc; consensus must not depend on wallet/RPC) — verify
no layering violation lets non-consensus code influence validity.
