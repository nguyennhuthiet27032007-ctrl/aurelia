# F84_RING_AND_FEES_REPORT.md — ring signatures (sender anonymity) + CT fees

Branch `main`. Suite **14.931 checks / 0 failures** locally; CI on
`main` after push. With F82+F83+F84, an anonymous payment hides the
sender key, the recipient key, and the amount; this round also hides
*which* UTXO funded it.

## 1. Ring signatures (MLSAG over secp256k1, src/crypto/ring.{h,cpp})

- New key derivation from the one-time seed:
  `secret = SHA3-512("AUR-RING-SECRET-v1" || seed) mod n`,
  `pub = secret*G`. The public key rides in script v4
  (`0x04`: v3 CT payload + trailing 33-byte ring pubkey); every new
  CT payment is v4. v3 coins remain spendable non-ring.
- MLSAG (CryptoNote-style): key image `I = x*Hp(P_real)` with
  `Hp` a domain-separated hash-to-curve; challenge chain
  `c_{i+1} = H(msg || P_i || L_i || R_i || I)`,
  `msg = SHA3-512("AUR-RING-MSG-v1" || txid || input_index)`.
  Since F80, ring inputs carry the proof blob in the signature field
  (`sig_hash_type = kSigHashRing`, new algorithm enum
  `kSecp256k1Ring`); no pubkey is revealed and nothing is added to
  the revealed-key index.
- Wallet: decoys are sampled at random from all ring-capable coins
  in the UTXO set (up to 10 + real), real member at a random
  position. Any v4 coin selected for spending is ring-signed
  automatically by `wallet send`.

## 2. Key-image registry (consensus)

Double-spending the same ring key from *different* coins (only
possible with a reused one-time seed) is stopped by key images:

- `validate_transaction/block` take the parent spent-image set;
  duplicates within a tx or block are rejected
  (`key image already spent` / `duplicate key image in transaction`).
- `ChainState` maintains the tip set; each `Entry` records its
  block's images as undo data, so reorgs and `rollback_to_hash`
  restore the set of the winning branch exactly (reconstructed via
  `key_images_at`, with the snapshot-horizon base handled via the
  snapshot's stored set).
- Snapshots move to **v4** (`AURSNAP4`): v3 payload + sorted
  key-image section. v3 snapshots load with an empty set — sound,
  because ring spends did not exist before F84.
- Blocks containing ring inputs skip the F80 parallel executor
  (sequential path handles image uniqueness in order; no shared
  mutable state for workers).

## 3. CT fees

CT transactions now carry an explicit plaintext fee
(`Transaction.ct_fee`, serialized in the witness suffix as
`fee_u64le || excess`, legacy 32-byte suffix still readable).
Balance: `sum(in) == sum(out) + fee*G + excess*H`. The fee is
credited to the coinbase by block validation, the miner and the
mempool (selection + adaptive floor). Wallets default to fee 0
(`AURELIA_SEND_FEE` env overrides), matching public sends today.

## 4. Bugs caught by tests during the round

- MLSAG challenge off-by-one (published challenge must be the one
  *arriving* at index 0).
- `ring_message_for` built its digest from two different temporaries
  (iterator UB → length_error crash).
- Miner/mempool CT detection knew only script v3, so v4 outputs
  phantom-fee'd (the exact F83 bug class, one layer up).

## 5. Evidence and remaining limits

- `test_f84_ring_signatures`: MLSAG roundtrips at ring positions
  0/middle/last and size-1, wrong-message / outsider-pubkey /
  tampered-response negatives, key-image stability across rings,
  duplicate-member and secret-mismatch signing rejection, v4 scan,
  end-to-end ring spend accepted, pre-spent-image rejection, and
  second-spend rejection. Live CLI: Bob's CT coin spent via ring
  (decoy = Alice's CT change) accepted; balances consistent.
- Limits: anonymity set is the wallet's decoy sample (≤11 by
  default, drawn from ring-capable coins only — early-chain sets are
  small); timing/volume metadata still leaks; ring spends are
  ~20–40 ms of EC work per input (no F80 parallelism); CT fees are
  wallet-opt-in via env for now.
