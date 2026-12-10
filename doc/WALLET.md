# Wallet

Status: **MVP implemented for regtest / not production**

## Implemented

- `create_wallet_key`: Ed25519-legacy (regtest) and ML-DSA-65 key generation.
  CLI `wallet new/newenc <path> [ed25519|mldsa]` (default ed25519).
- `encode_address` / `decode_address`: draft `aur1...` address format.
- `sign_transaction_input`: consensus sighash signing.
- `src/wallet/store`: plaintext-hex wallet file save/load with self-checks.
- `src/wallet/store` encrypted mode: Argon2id KDF + XChaCha20-Poly1305
  (`AURENC1` file). CLI: `wallet newenc`, optional password arg for
  `info`/`send`/`mine`/`balance`. Password `-` reads from stdin; on Windows it is
  read without echo via `_getch` (no argv exposure); on POSIX the prompt
  disables echo via termios when available.
- CLI: `wallet new`, `wallet newenc`, `wallet info`, `wallet balance`,
  `wallet backup <path> <backup_path>`, `wallet restore <backup_path> <path>`,
  `mine <blocks> <wallet> [storage] [password]`,
  `wallet send <wallet> <to_address> <amount> [storage] [password]`.
  Importing a wallet on a new machine = `wallet restore` from its backup file.
  `wallet balance` sums mature spendable UTXOs for the wallet locking script.

`wallet send` selects mature wallet UTXOs (multi-input when needed), builds a
payment+change transaction, signs every input, adds it to the mempool, mines the
next regtest block including mempool transactions, persists the block, and
prints the txid/height.

## Address format (draft)

```
aur1 || alg_hex(4) || commitment_hex(64) || checksum_hex(8)
checksum = SHA3-256("payload")[0..4)
```

## Security warning

`wallet/store` plaintext mode writes private key material as hex and is for
regtest development only. Use `newenc`/encrypted mode for anything sensitive;
production still needs backup/restore drills on the target platform
and no private-key exposure over RPC (secure password entry exists:
`wallet newenc` + hidden prompt or `-` on stdin, never argv in scripts).
