# Economics Research Notes

Status: **Draft**

## Emission

The implemented schedule is a discrete quadratic decay to exactly 50,000,000 AUR.
It avoids abrupt halvings but still reduces miner revenue over time; fee policy
must be studied before assuming security.

## Miner incentives

Questions to model:

- Revenue = subsidy(height) + fees. What fee floor keeps nodes online?
- How does issuance decline affect hashrate at low prices?
- Can a hashrate spike manipulate `AUR-DIFF-1` within clamp bounds?
- What happens if hashrate collapses and observed time hits `span*4`?

## Attack surface

- Nothing-at-stake is not applicable to PoW, but selfish mining and stale rates are.
- Low decentralization plus predictable emission can centralize mining.
- Treasury/foundation funding must be transparent; no admin mint is allowed.
