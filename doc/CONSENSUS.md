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
| emission blocks N | 52,596,000 |
| block interval target | 600 seconds |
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
4. `header.target` equals the branch-expected target (F64-01): the parent
   target, except at retarget heights (`h % 2016 == 0`) where it must equal
   the AUR-DIFF-1 recomputation from the anchor block. Enforced in
   `ChainState::accept_block` (`expected_target_for`); when the anchor is
   not indexed (pruned/snapshot-seeded chain) the parent target is expected,
   mirroring the miner's fallback. This makes difficulty a consensus rule,
   not miner policy.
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

Implemented retarget identifier: `AUR-DIFF-1`.

For a block at height `h` where `h % 2016 == 0`, the target is recomputed from the
anchor block at `h - 2016` and the parent at `h - 1`:

```
span    = 2016 * 600
observed = clamp(parent.time - anchor.time, span/4, span*4)
next    = clamp(anchor.target * observed / span, pow_limit bounds)
```

Mainnet sets a minimum target floor at approximately `pow_limit / 2^32` so repeated
fast retargets cannot force the target to an impossible value. Regtest keeps no
extra floor for testing.

All arithmetic uses `BigUInt`; no floating point is used. This is a deterministic
integer retarget, not yet the final ASERT parameterization. It must be re-reviewed
before testnet.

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
