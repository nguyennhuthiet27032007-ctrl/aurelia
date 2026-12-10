# Mainnet Launch Checklist

Status: **Not ready**

Mainnet must not launch until all items are satisfied:

- [ ] Normative specs approved (`CONSENSUS`, `BLOCK_SPEC`, `TRANSACTION_SPEC`, `ECONOMICS`, `CRYPTOGRAPHY`, `POST_QUANTUM`).
- [ ] ML-DSA-65 backend integrated from a vetted library with test vectors.
- [ ] Independent consensus and cryptography audit completed.
- [ ] Production storage (RocksDB or equivalent) with undo data.
- [ ] P2P protocol implemented and adversarially tested.
- [ ] Wallet backup/recovery and PQ migration path tested.
- [ ] RPC/explorer implemented with auth and least privilege.
- [ ] Multi-node public testnet with miners, wallets, reorgs, and partitions.
- [ ] Reproducible builds, signed releases, genesis parameters published.
- [ ] Incident response and disclosure process exercised.

Current blocker: post-quantum signature backend and production storage/network.
