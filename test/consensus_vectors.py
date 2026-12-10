#!/usr/bin/env python3
"""Independent consensus vectors derived directly from the formulas in
doc/CONSENSUS.md and doc/ECONOMICS.md. This is a second, minimal
implementation used to cross-check the C++ unit-test vectors in
test/test_main.cpp (test_difficulty_vectors / subsidy checks): if both
agree, the arithmetic matches the spec as written.

Run: python3 test/consensus_vectors.py   (or: python test/consensus_vectors.py)
"""

SPAN = 2016 * 600
MAX_TARGET = (1 << 512) - 1
TOTAL_SUPPLY = 5_000_000_000_000_000
EMISSION_BLOCKS = 52_596_000


def retarget(anchor, observed_raw, pow_limit=MAX_TARGET, min_target=0):
    observed = min(max(observed_raw, SPAN // 4), SPAN * 4)
    nxt = anchor * observed // SPAN
    if nxt == 0:
        nxt = 1
    if nxt > pow_limit:
        nxt = pow_limit
    if min_target and nxt < min_target:
        nxt = min_target
    return nxt


def cumulative(h):
    if h <= 0:
        return 0
    if h >= EMISSION_BLOCKS:
        return TOTAL_SUPPLY
    return (TOTAL_SUPPLY * h * (2 * EMISSION_BLOCKS - h + 1)) // (
        EMISSION_BLOCKS * (EMISSION_BLOCKS + 1)
    )


def main():
    # AUR-DIFF-1 vectors (same numbers asserted by the C++ unit test).
    assert retarget(MAX_TARGET, SPAN) == MAX_TARGET
    assert retarget(MAX_TARGET, SPAN // 2) == (1 << 511) - 1
    assert retarget(MAX_TARGET, SPAN * 4) == MAX_TARGET
    assert retarget(MAX_TARGET, 0) == (1 << 510) - 1
    assert retarget(MAX_TARGET, SPAN // 4) == (1 << 510) - 1
    cur = MAX_TARGET
    for _ in range(5):
        cur = retarget(cur, SPAN // 4)
    assert cur == (1 << 502) - 1, hex(cur)
    # Mainnet floor: pow_limit has 4 leading zero bytes (480 one-bits),
    # min_target = pow_limit // 2^32; retargeting down from the floor stays.
    pow_limit_main = (1 << 480) - 1
    min_target = pow_limit_main // (1 << 32)
    assert retarget(min_target, SPAN // 4, pow_limit_main, min_target) == min_target
    # Emission invariants.
    assert cumulative(0) == 0
    assert cumulative(EMISSION_BLOCKS) == TOTAL_SUPPLY
    assert cumulative(EMISSION_BLOCKS + 1) == TOTAL_SUPPLY
    assert sum(cumulative(h) - cumulative(h - 1) for h in range(1, 1001)) == cumulative(1000)
    assert cumulative(EMISSION_BLOCKS) - cumulative(EMISSION_BLOCKS - 1) > 0
    # --- Simulations (hastrate shocks / timestamp manipulation) ---
    # Sustained 4x hashrate: each interval is mined in span/4, so the target
    # quarters every retarget until it reaches the mainnet floor and stays.
    cur = pow_limit_main
    for _ in range(40):
        cur = retarget(cur, SPAN // 4, pow_limit_main, min_target)
    assert cur == min_target
    # Timestamp manipulation floor: even with minimally stamped blocks
    # (2016s elapsed over a whole interval) the clamp bounds the gain to
    # one quartering per interval — same as the honest span/4 case.
    assert retarget(MAX_TARGET, 2016) == (1 << 510) - 1
    # Slow chain: observed clamps to span*4, target at most quadruples
    # per interval (and never exceeds pow_limit).
    assert retarget(MAX_TARGET // 16, SPAN * 40) == (1 << 510) - 4
    assert retarget(pow_limit_main, SPAN * 40, pow_limit_main, min_target) == pow_limit_main
    print("consensus vectors OK")


if __name__ == "__main__":
    main()
