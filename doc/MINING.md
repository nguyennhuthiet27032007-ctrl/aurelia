# Mining

Status: **Draft**

## Implemented

- `make_coinbase`: single null input, one output paying `subsidy(height)+fees`.
- `create_block`: selects provided transactions, computes fees from current UTXO,
  builds coinbase + merkle root + target.
- `next_target_for_height`: uses parent target except at difficulty intervals,
  where `AUR-DIFF-1` retarget is applied.
- `mine_block`: CPU nonce search until `SHA3-512(header) <= target`.

## Not implemented

- GPU/FPGA/ASIC backends.
- GetBlockTemplate/RPC mining API.
- Stale block handling over P2P.

## Rules

- Miner cannot create coins beyond subsidy+fees.
- Miner cannot reorder/alter transactions after template validation.
- Every block is independently validated by receiving nodes.
