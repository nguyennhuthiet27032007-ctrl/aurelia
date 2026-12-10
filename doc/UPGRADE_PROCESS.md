# Upgrade Process

Status: **Draft**

## Principles

- No admin key.
- No secret upgrade mechanism.
- Consensus changes require public specification, test vectors, testnet soak,
  and independent review before activation.
- Software rollback is allowed only when it does not alter consensus validity.

## Process

1. Proposal with motivation and threat analysis.
2. Normative spec update and test vectors.
3. Implementation behind explicit version gates.
4. Unit, fuzz, sanitizer, and multi-node tests.
5. Public testnet activation with monitoring.
6. Scheduled mainnet activation only after criteria in `MAINNET_LAUNCH.md`.

## Emergency response

- Consensus bug: stop releases, publish analysis, prepare user-opt-in migration.
- Crypto vulnerability: disable affected algorithm for new signatures, keep
  verification rules unchanged until a consensus-approved transition.
- Supply bug: treat as critical; no silent patch.
