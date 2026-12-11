# 02 — Consensus specification

Canonical: `doc/CONSENSUS.md` (validity rules 1–11 incl. F64-01 expected
target), `doc/ECONOMICS.md` (emission), `src/consensus/params.h` (per-network
parameter sets; mainnet values are the launched identity, testnet PROPOSED).

Key code:
- Retarget (AUR-DIFF-1): `src/consensus/chainwork.cpp:45 retarget_target`,
  clamp at line 30; BigUInt in `src/consensus/biguint.cpp` (`mul_small`
  line 121, `divmod` line 152 — throws on zero divisor, callers guard).
- Enforcement: `ChainState::expected_target_for` (`chainstate.cpp:118`),
  checked in `accept_block` (line 234) on BOTH fast and reorg paths.
- Miner mirror: `src/mining/miner.cpp` `next_target_for_height` (tip-chain
  semantics; falls back to parent target when anchor unindexed — enforcement
  mirrors this).
- Emission: `src/consensus/subsidy.cpp` — C(h)=floor(S*h*(2N-h+1)/(N*(N+1)))
  in __int128; C(N)=S exactly.

Auditor focus: boundary heights (h % 2016 == 0), anchor==genesis, timestamp
extremes (anchor_time > tip_time → observed clamped to span/4), chainwork
tie semantics (strictly greater wins; ties keep tip), snapshot-seeded chains
where the anchor is unindexed.
