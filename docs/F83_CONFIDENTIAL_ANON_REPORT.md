# F83_CONFIDENTIAL_ANON_REPORT.md — anonymous means hidden amounts too

Branch `main`. Suite **14.617 checks / 0 failures** locally; CI on
`main` after push. F82 hid the recipient; F83 hides the amount as
well, so an anonymous payment now hides sender key, recipient key
and value from chain analysis. (Graph edges — which coins fund which
outputs — remain visible in any UTXO system without ring signatures;
that residual leak is stated in §4.)

## 1. Construction (src/crypto/ct.{h,cpp})

Pedersen commitments over secp256k1 (OpenSSL EC): `C = v*G + r*H`,
H a nothing-up-my-sleeve hash-to-curve point (`AUR-CT-H-v1`).
Homomorphism gives the balance equation
`sum(in) == sum(out) + excess*H`, where the excess blinding scalar
rides in the transaction witness (`ct_excess`, optional trailing
suffix in the full serialization — public txs stay byte-identical,
txids unchanged). Public coins participate with blinding 0
(`C = value*G`), so mixed public→CT and CT→public flows work with
fee 0 in CT mode.

Range proofs: each CT output decomposes its value into 64 bit
commitments `C_i = b_i*G + r_i*H` with `sum(2^i*C_i) == C` (outer
blinding defined as that weighted sum; `r_63` derived from the
caller's blinding via the modular inverse of 2^63), and every bit
carries a Fiat-Shamir OR-proof (`C_i` opens to 0 or to G). Proof
size 12.480 bytes/output — deliberately simple per-bit Sigma proofs
for v1; an aggregated Bulletproofs-style proof is future work.

## 2. Script v3 and wallet flow

v3 locking script: v1 header (version 0x03) + payload
`value_commitment(33) || proof_len u16le || range_proof || sealed`,
sealed = `(one_time_seed || value || blinding)` to the recipient's
curve25519 key (F82 conversion). The output's plaintext `value`
field is 0 on chain. Sender choosing an anonymous address now
always creates a v3 CT payment (F82 v2 outputs remain spendable).
Change in CT mode is itself a CT output sealed to the sender's own
anonymous address, so the wallet recovers it by scanning — no new
storage. `scan_anon_coins` returns plaintext value + blinding for
CT coins (verifying `pedersen_commit(value, blinding)` against the
on-chain commitment before trusting the sealed opening).

## 3. Consensus guards found in the full rescan

- `validate_transaction_impl`: CT mode (any CT input/output)
  replaces plaintext sums with range-proof verification + the
  balance equation; fee is 0.
- **Phantom-fee holes closed in four places**: `validate_block`
  (sequential and F80-parallel commit loops), miner
  `fees_for_txs`, mempool selection/`fee_admissible`. Without these,
  `in_sum − out_sum` over zeroed CT values would mint unbacked
  coinbase rewards.
- Coinbase outputs reject confidential scripts (a CT coinbase output
  has plaintext value 0 → free money).
- Aggregate (F69) spends reject confidential inputs/outputs.
- RNG hardening: blinding generation never falls back to 0 silently
  (a zero blinding would leak the bit it blinds).

Bugs caught by tests during development: OpenSSL 3 `EC_GROUP_get_generator`
removal and deprecated affine-coordinates API (hash-to-point), and the
missing 2^63 factor in blinding derivation — both proven by the
standalone prover/verifier roundtrip before integration.

## 4. Limits (plainly)

- Amounts, recipient and sender *keys* are hidden in anonymous mode;
  the input→output **graph edges and timing remain visible** (ring
  signatures would be needed to break the graph link itself; not
  attempted).
- CT txs pay fee 0 (balance equation has no fee term yet); mempool
  policy admits them, block assembly deprioritizes them.
- Proof size/weight: ~12,5 KB per CT output in the stripped size
  (×4 weight). Fine at current scale; aggregate proofs later.
- Pre-F83 local chain data remains readable (coin/output formats
  unchanged; CT is purely additive), but CT coins are only created
  by upgraded wallets.

## 5. Evidence

- `test_f83_confidential_transactions`: Pedersen homomorphy/balance
  accept+reject, range proofs for 0/1/5/10^6/2^63/2^64−1 plus tamper
  and mismatch negatives, synthetic CT scan, end-to-end chain flows
  (public→CT→public→CT-change), tampered-excess rejection,
  phantom-fee coinbase rejection, confidential-coinbase rejection,
  aggregate-CT rejection.
- Live CLI (regtest): Alice→Bob anonymous 5.000.000 (CT) →
  Bob balance `anon_spendable=5000000` → Bob sends 3.000.000 public
  → Bob keeps 2.000.000 CT change; Alice's own CT change
  (1.515.911.160) recovered by her scan. Suite 14.617 checks green.
