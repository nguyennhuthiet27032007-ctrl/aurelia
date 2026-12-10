# Roadmap

Status: **Draft**

| Phase | Goal | Status |
|---|---|---|
| 0 | Research blockchain/PQC/economics | In progress (`doc/research/`) |
| 1 | Normative specs | Draft docs created; review pending |
| 2 | C++ core primitives | Implemented for regtest |
| 3 | Serialization/merkle/PoW | Implemented + tests |
| 4 | Crypto/PQ signatures | Ed25519 regtest + ML-DSA-65 vendored backend; SLH-DSA pending |
| 5 | Transaction/UTXO validation | Implemented + tests |
| 6 | Consensus/chainwork/reorg | Implemented MVP + tests |
| 7 | Production storage | MVP append-only file storage; RocksDB pending |
| 8 | Mining | CPU regtest miner implemented |
| 9 | P2P | MVP hello/auth(PSK)/block/tx/getblock/gettx/headers, multi-peer, sync, 64-peer cap; no discovery/TLS |
| 10 | Mempool | Basic implemented |
| 11 | Wallet | MVP store (plain+Argon2id/XChaCha20) + send/mine CLI |
| 12 | RPC | MVP observer HTTP endpoints; no wallet/admin |
| 13 | Explorer | MVP `/explorer` HTML page via RPC; no tx/block browser |
| 14 | Private/public testnet | Regtest + localhost P2P/RPC verified |
| 15 | Audit/stress | Internal tests only; no independent audit |
| 16 | Genesis/mainnet | Blocked |
