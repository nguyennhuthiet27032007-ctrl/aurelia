# Security Policy

Aurelia is pre-release software. Do not send real funds or rely on balances.

## Reporting

Report suspected vulnerabilities privately to the repository maintainers first.
Include:

- affected component and commit/hash;
- reproduction steps or payload;
- impact assessment (consensus, crypto, wallet, network, storage);
- whether the issue is exploitable by a remote peer, miner, or local user.

Do not open public issues for unpatched critical vulnerabilities.

## Scope

In scope: consensus validation, serialization, UTXO handling, signature verification,
mining/chainwork, wallet key handling, P2P/RPC when implemented, build/release process.

Out of scope: social engineering, physical access, attacks requiring compromised
end-user devices, and issues already documented as known limitations in `README.md`.

## Current known limitations

- No independent audit has been completed.
- ML-DSA/SLH-DSA backends are not integrated; mainnet params reject legacy signatures.
- Regtest permits Ed25519-legacy signatures for development only.
- Chainstate keeps per-index UTXO views in memory; production storage is pending.
- P2P is a single-peer MVP without authentication, rate limits, or header sync.
- RPC is observer-only HTTP without authentication/TLS; do not expose it publicly.
- `wallet/store` plaintext mode is regtest-only; encrypted mode exists but
  passwords are passed as CLI args for MVP (not secure entry).
