# Security (documentation)

Status: **Draft**

See root `SECURITY.md` for reporting. This file tracks security-relevant design
notes.

## Implemented controls

- Bounds-checked deserialization.
- No floating point in consensus arithmetic.
- Integer-only subsidy and BigUInt target math.
- Signature algorithm registry; mainnet rejects legacy signatures.
- Coinbase maturity and subsidy+fee caps.
- Chainwork-based tip selection.

## Required before release

- Independent audit.
- Fuzz corpus minimization and regression tests.
- Constant-time review of signature integration.
- Key management and backup design review.
- Network DoS review after P2P exists.
