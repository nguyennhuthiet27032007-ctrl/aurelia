# Economics Specification

Status: **Draft**

## Supply

- Total supply: `S = 5,000,000,000,000,000` base units = 50,000,000 AUR at 1e-8.
- Premine: 0. Founder allocation: 0. Hidden minting: forbidden.

## Emission

Continuous quadratic schedule over `N = 6,575,000` blocks (~100 years at the F68-decided 480-second interval; changed pre-genesis from 52,596,000 — see `docs/F68_BEYOND_BITCOIN_REPORT.md` §4):

```
C(h) = floor(S * h * (2N - h + 1) / (N * (N + 1)))   for 0 <= h <= N
C(h) = S                                            for h > N
R(h) = C(h) - C(h-1)
```

Implemented with `unsigned __int128` intermediates; no floating point.

Properties verified by tests:

- `C(0) = 0`, `subsidy(0) = 0`.
- `C(N) = S` exactly.
- `C(h) = S` for all `h >= N`.
- `sum_{h=1..1000} R(h) = C(1000)`.

## Fees

- Fee = `sum(input values) - sum(output values)` for each non-coinbase transaction.
- Fees are paid to the coinbase miner and create no new supply.
- Coinbase output must be `<= subsidy(height) + total_fees`.

## Security notes

A fixed supply does not guarantee value or security. Mining incentives depend on
price, fees, hardware, and decentralization. These must be modeled before mainnet.
