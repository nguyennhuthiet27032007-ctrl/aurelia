# Block Specification

Status: **Draft**

## Header layout

All integers are little-endian unless stated otherwise. `Target` is a fixed
64-byte big-endian unsigned integer.

| Field | Type | Size |
|---|---:|---:|
| version | u32 | 4 |
| previous_hash | Hash512 | 64 |
| merkle_root | Hash512 | 64 |
| timestamp | u64 | 8 |
| target | Target | 64 |
| nonce | u64 | 8 |
| tx_count | u32 | 4 |
| **total** | | **216 bytes** |

## Block hash

```
block_hash = SHA3-512("AUR-BLOCK-v1" || header_serialization)
```

PoW is valid iff `block_hash <= header.target` under fixed-width big-endian
comparison.

## Block serialization

```
header_serialization (216 bytes)
compact_size(transaction_count)
for each transaction:
    compact_size(transaction_full_size)
    transaction_full_serialization
```

`header.tx_count` must equal both the compact size and the parsed transaction count.

## Merkle root

Transaction id:

```
txid = SHA3-512("AUR-TXID-v1" || tx_no_witness)[0..32)
```

Merkle leaf:

```
leaf = SHA3-512("AUR-MERKLE-LEAF-v1" || txid)
```

Merkle node:

```
node = SHA3-512("AUR-MERKLE-NODE-v1" || left || right)
```

When a level has an odd number of nodes, the last node is duplicated. An empty
transaction list has a zero merkle root; consensus blocks must contain at least a
coinbase transaction.

## Rules

- `tx_count <= 100000`.
- Total serialized block weight policy limit: 4 MiB MVP.
- Genesis is exempt from PoW/UTXO checks and has `tx_count = 0`.
