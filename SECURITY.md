# Security Policy

Aurelia is pre-release software. Do not send real funds or rely on balances.
**No independent security audit has been completed** — internal review
registers (`docs/SECURITY_REVIEW.md`, `docs/SECURITY_AUDIT_F64.md`) are not
a substitute.

## Reporting a vulnerability

Report suspected vulnerabilities **privately** to the maintainers. Do not
open public issues or pull requests describing unpatched vulnerabilities.

Preferred channel: GitHub private vulnerability reporting on this
repository (Security tab → "Report a vulnerability") when enabled;
otherwise contact the maintainers privately via the repository owner.

Please include (template: `audit/FINDING_TEMPLATE.md`):

- affected component and exact commit;
- reproduction steps or payload bytes;
- impact assessment (consensus, crypto, wallet, network, storage, RPC, build);
- exploiter position: remote peer, miner, RPC client, or local user;
- your suggested severity (Critical/High/Medium/Low/Informational —
  definitions in `docs/VULNERABILITY_MANAGEMENT_F64.md` §2).

Handling follows `docs/VULNERABILITY_MANAGEMENT_F64.md`: private intake →
triage/classification → confirmation → patched release with regression
test → verification → coordinated disclosure.

## Scope

**In scope:** consensus validation, serialization, UTXO/chainstate,
signature verification (incl. ML-DSA-65/SLH-DSA wrappers), mining/chainwork
and difficulty enforcement, wallet key handling and store formats, AUTH2/P2P,
RPC server (TLS/token/rate limits), storage/crash consistency, genesis
parameter tooling, and the build/release process.

**Out of scope:** social engineering, physical access, attacks requiring a
already-compromised operator machine, and issues already documented as
known limitations (`docs/SECURITY_AUDIT_F64.md` F64-07/F64-08,
`docs/SECURITY_REVIEW.md` §3) unless you have new evidence they are worse
than documented.

## Current accurate posture (updated F64)

- P2P: AUTH2 (ML-DSA-65) handshake is mandatory since protocol v2;
  TOFU/strict pinning; TLS transport is optional defense-in-depth.
- RPC: observer-only HTTP **with TLS required by default**, optional bearer
  token (constant-time), per-class rate limits and IP bans. Do not expose
  without TLS/token and a reverse proxy.
- Wallet: encrypted store (`newenc`, Argon2id) exists; password entry via
  hidden prompt/`-`, never argv in scripts. Plaintext mode is regtest-only.
- Signatures: ML-DSA-65 primary; Ed25519-legacy accepted only where network
  params allow it (regtest). Mainnet/testnet params reject legacy.
- Releases are currently **unsigned** (no official GPG key provisioned yet);
  verify downloads with SHA256SUMS (`scripts/verify_release.sh`).
