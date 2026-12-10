# Transaction Specification

Status: **Draft**

## Structure

```
version u32
chain_id u32
inputs compact_size + TxInput[]
outputs compact_size + TxOutput[]
lock_time u32
witness compact_size(input_count) + per-input witness fields
```

TxInput no-witness fields: `previous_outpoint (txid32 + index u32)`, `sequence u32`.
TxOutput: `value u64`, `compact_size(locking_script_len)`, `locking_script`.

Witness fields per input: `sig_algorithm u16`, `sig_hash_type u8`,
`compact_size(signature_len)+signature`, `compact_size(public_key_len)+public_key`.
Witness data is excluded from `txid` but included in block storage and validation.

## Transaction id

```
txid = SHA3-512("AUR-TXID-v1" || serialize_no_witness)[0..32)
```

## Locking script

Current draft P2SIG script:

```
version u8 = 0x01
algorithm u16
commitment_len u8 = 32
commitment[32]
```

`commitment = SHA3-512("AUR-PUBKEY-v1" || algorithm u16 || pubkey_len compact || pubkey)[0..32)`.

## Sighash

Only `SIGHASH_ALL = 0x01` is implemented.

```
preimage = "AUR-SIGHASH-ALL-v1"
         || serialize_no_witness(tx)
         || input_index u32
         || spent_value u64
         || compact_size(spent_locking_script_len) || spent_locking_script
         || sig_hash_type u8
digest = SHA3-512(preimage)
signature verifies over digest bytes
```

The spent coin's value and locking script are part of the preimage to prevent
signature replay across different UTXOs.

## Rules

- `version` must be 1 (`kTxVersion1`); other versions are rejected.
- `lock_time` is reserved in version 1 and must be 0 until a later consensus
  version defines its semantics. Nonzero values are rejected so that
  implementations cannot diverge on validity.
- Non-coinbase inputs must reference existing UTXOs and pass signature verification.
- Inputs must be unique inside the transaction and must not conflict with the UTXO view.
- Only `SIGHASH_ALL` is valid; other sighash bytes are rejected.
- Every output locking script must parse as the p2sig format; unspendable or
  unknown scripts are rejected at consensus for this MVP.
- compactSize integers must be canonical (minimal encoding).
- `sum(inputs) >= sum(outputs)`; the difference is the fee.
- Coinbase spends require `spend_height - coin.height >= 100`.
- `chain_id` must equal consensus params.
