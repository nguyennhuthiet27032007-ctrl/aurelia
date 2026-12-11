# Aurelia Consensus Specification

Status: **Draft**

## Scope

This document defines the consensus rules implemented by the current C++ core and
the rules required before any testnet/mainnet release. It is not yet an approved
normative specification.

## Parameters

| Parameter | Value |
|---|---|
| chain_id mainnet | 1 |
| chain_id regtest | 2 |
| total supply units | 5,000,000,000,000,000 |
| emission blocks N | 6,575,000 (F68: ~100 years at 480 s) |
| block interval target | 480 seconds (F68 decision, pre-genesis) |
| difficulty interval | 2,016 blocks |
| MTP window | 11 blocks |
| max future block time | 2 hours |
| coinbase maturity | 100 blocks |
| PoW hash | SHA3-512 |
| PoW target width | 512 bits, big-endian |

Regtest sets `pow_limit` and `initial_target` to the maximum 512-bit target and
permits Ed25519-legacy signatures. Mainnet disables legacy signatures until an
approved post-quantum backend exists.

## Validity rules

A block is valid only if all of the following hold:

1. `header.version == 1`.
2. `header.tx_count == transactions.size()` and `1 <= transactions.size() <= 100000`.
3. `header.target != 0` and `target <= pow_limit`.
4. `header.target` equals the branch-expected target (F64-01, ASERT as
   activated in F68): the ASERT-style exponential adjustment from the
   branch epoch anchor (see Difficulty). Enforced in
   `ChainState::accept_block` (`expected_target_for`); unstamped legacy
   entries fall back to the AUR-DIFF-1 walk, and an unindexed anchor
   falls back to the parent target (see F65-01 / header-retention note).
   This makes difficulty a consensus rule, not miner policy.
5. `SHA3-512(domain || header) <= target` where the hash is interpreted as a
   512-bit unsigned integer.
6. `header.timestamp > median_time_past(parent)` and
   `header.timestamp <= now + 7200`.
7. `header.merkle_root == merkle_root(txids)`.
8. Exactly one coinbase transaction exists and it is first.
9. Every non-coinbase transaction has valid inputs, no duplicate inputs, no
   double spend inside the block, no immature coinbase spend, `SIGHASH_ALL`,
   p2sig-parseable output scripts, and valid signatures under the locking-script rules.
10. Coinbase outputs are `<= subsidy(height) + fees(block)`.
11. The resulting UTXO set is consistent and total issued value never exceeds
    the emission schedule.

## Difficulty

Activated algorithm (F68 decision, pre-genesis — no live chain exists to
migrate): **ASERT-style exponential anchor adjustment**, halflife 96 blocks.
The anchor is the epoch-start block of the parent's branch (epoch length =
`difficulty_interval_blocks` = 2016), stamped into each accepted entry at
acceptance time so verification is O(1):

```
expected = (tip_height - anchor_height) * block_interval_seconds
actual   = tip_time - anchor_time
exponent = (expected - actual) / (96 * block_interval_seconds)   [in bits]
target   = clamp(anchor_target * 2^(-exponent), [min_target, pow_limit])
```

Implemented in integer arithmetic (`asert_next_target`, 1/8-bit
quantization): fast chains raise difficulty smoothly per block; slow
chains ease it; there is no boundary jump. Rationale and differential
simulation vs AUR-DIFF-1/LWMA: `docs/F68_BEYOND_BITCOIN_REPORT.md` §5.

Historical note: **AUR-DIFF-1** (2016-block retarget,
`observed clamp [span/4, span*4]`, `target *= observed/span`) was the
algorithm through F67 and its `retarget_target` implementation remains in
tree for test vectors; it is no longer on the consensus acceptance path.

Mainnet sets a minimum target floor at approximately `pow_limit / 2^32`.
Regtest keeps no extra floor for testing.

All arithmetic uses `BigUInt`/`__int128`; no floating point is used in
consensus paths (the ASERT prototype's fractional-bit factors are integer
rationals, `chainwork.cpp`).

## Chain selection

Each index entry stores `chainwork = parent.chainwork + work(target)` where
`work(target) = floor((2^512 - 1) / target)`. The active tip is the valid block
with strictly greater chainwork. Equal-work ties keep the existing tip. Reorgs are
supported by storing a UTXO view per index entry; this is a correctness-first MVP
and must be replaced by undo-data storage for production.

## Open issues

- Final PoW target limits and initial mainnet target are not benchmarked.
- ASERT or another reviewed difficulty algorithm may replace `AUR-DIFF-1`.
- Signature policy for mainnet is unresolved until ML-DSA backend lands.
- Storage currently keeps one `CoinsView` per accepted block in memory.
