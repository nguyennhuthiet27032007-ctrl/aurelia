# Aurelia v1.0.0-rc1 — release notes

Release candidate for public-testnet preparation. **Unsigned** (no GPG
key is configured for this project yet; `scripts/make_release.sh` signs
only when `AURELIA_RELEASE_GPG_KEY` is set). **Not mainnet**: the public
testnet parameter set is still PROPOSED and no genesis freeze has
happened. No independent security audit has been performed.

## Highlights since 0.1.0-spec

- **Privacy stack (sender's choice per payment):** one-time anonymous
  outputs (F82), confidential amounts via Pedersen commitments +
  range proofs (F83), and MLSAG ring signatures with a key-image
  registry (F84). Public payments remain the default and unchanged.
- **Sync:** pipelined + parallel + cross-peer block download with
  in-round chunk retry, RTT-adaptive sizing, peer scoring, IBLT
  bidirectional mempool reconciliation (F73–F79, F81).
- **Mining/pool:** OpenCL GPU miner with measured kernel selection
  (Linux port included), pool relay v2 with share accounting
  (F71, F75, F79, F81), dynamic base-fee market + CPFP assembly (F72).
- **Validation performance:** deterministic parallel block execution
  with sequential fallback (F80), persistent validation thread pool,
  revealed-key omission (F70), aggregate PQ signing (F69).
- **Storage/ops:** snapshot v4 (adds spent key images), pruning,
  header retention (F68), genesis freeze gate + bootstrap/backup/
  restore/faucet tooling (F62–F63, hardened in CI).

## Compatibility notes

- Public transaction serialization is byte-identical to 0.1.0-spec for
  non-confidential txs; confidential witnesses use an optional suffix
  (both 40-byte `fee||excess` and legacy 32-byte forms decode).
- Snapshot format v4 is written to new snapshots; v3/v2/v1 snapshots
  still load (empty key-image set for ≤v3 — sound because ring spends
  did not exist before F84).
- Local regtest/test data created before F83 should be re-created:
  confidential coins from those builds are spendable, but test chains
  are throwaway by design.

## Known limitations

- Ring anonymity set defaults to ≤11 (decoys drawn from ring-capable
  coins in the wallet's UTXO view); early/small sets are weaker.
- CT range proofs are 12.480 bytes per output (per-bit Sigma proofs);
  an aggregated Bulletproofs-style proof is future work.
- CT fees default to 0 in wallets (`AURELIA_SEND_FEE` overrides);
  public-payment fees are implicit in change, as before.
- RPC is observer-style: anonymous/confidential balances are
  wallet-local (scan-based) and not exposed by address lookup.
- Timing/volume metadata remains visible to network observers.

## Verification

```bash
cmake --preset windows-clang-release   # or your platform preset in CI
cmake --build --preset release
./build/cmake-release/test/aurelia_test.exe   # expect: failures=0, ALL TESTS PASS
sha256sum -c SHA256SUMS.txt            # inside the release directory
```

CI (`.github/workflows/`) runs both jobs green on this tree: Linux
release (unit tests, 3-node integration smoke, reproducible-build
check) and ASan/UBSan + libFuzzer + TSan.

## Next step to public testnet

Everything in `docs/PUBLIC_TESTNET_PARAMETERS.md` is prepared except the
owner approvals listed there (parameter freeze, genesis creation,
seed operators, GPG identity if signing). One approval flips the gate:
`scripts/genesis_tool.py freeze` refuses to run until then, by design.

## v1.0.0-rc2 (post-scan respin)

Identical scope to rc1 plus the five-pass scan fixes (key-image
snapshot-horizon reconstruction, janitor/doctor exception
firewalls). Verified: 10/10 + 3/3 consecutive full-suite runs green
(15.226 checks), CI green on both jobs. Binary `version` reports
`1.0.0-rc2`; the rc1 tag remains on dc09987 for reference.
