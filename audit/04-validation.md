# 04 — Transaction/block validation

Canonical: `doc/TRANSACTION_SPEC.md`, `doc/BLOCK_SPEC.md`, `doc/CONSENSUS.md`.

Key code:
- `validate_block` (`src/consensus/validation.cpp:338`): header version,
  target bounds + expected target is enforced at chainstate layer (see 02),
  PoW, MTP/future timestamps, mutated-merkle rejection, weight cap,
  coinbase position/uniqueness, overlay tx validation, fee accounting,
  coinbase ≤ subsidy+fees.
- `validate_transaction_impl` (line 188): version/lock_time v1-only,
  duplicate-input rejection, per-input signature verification (with optional
  parallel pre-verdicts consumed in sequential order — phase A/B/C design at
  lines 416–488; equivalence argument in comments, **auditor priority:
  fast-path vs sequential-path equivalence fuzzing**), output script parse,
  in_sum ≥ out_sum in __int128, coinbase maturity.
- Parallel pre-verification (F52): worker count from env clamped [0,64];
  results are pure-function verdicts, state transitions stay sequential.

Auditor focus: same-block chained spends, duplicate txids, zero-value
outputs, coinbase with zero outputs (accepted — burns subsidy, no inflation),
fee overflow edges, MTP window computation (`median_time_past_for`).
