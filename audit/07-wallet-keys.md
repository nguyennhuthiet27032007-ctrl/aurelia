# 07 — Wallet & key management

Canonical: `doc/WALLET.md`. Code: `src/wallet/`.

- Key generation per network policy: legacy Ed25519 only where params allow
  (regtest); ML-DSA-65 default on testnet/mainnet params (F60 fix — wallets
  must never be issued unspendable algos). Locking script = P2SIG commitment
  over (alg, pubkey); address = prefix || alg || commitment || checksum.
- Store formats: plaintext `AURWALLET1` (regtest-only, WARNING in docs) and
  encrypted `AURENC1` (Argon2id interactive + XSalsa20-Poly1305 secretbox,
  random salt/nonce per file — `store.cpp` `derive_wallet_key` line ~150,
  `load_wallet_encrypted` line 227).
- Load validation (`parse_wallet_stream` line 70): exact pubkey AND secret
  key sizes per alg (F61/F64-02), alg uint16 range, locking-script and
  address recomputation, sign/verify self-check binding secret↔pub (F64-02).
- Password handling: never required via argv in scripts; `-` reads hidden
  prompt (`wallet_password_arg`, `src/main.cpp`); env-var paths in ops docs.
- File permissions: owner-only on POSIX after write (F64-02/03).

Auditor focus: KDF parameter agility (fixed interactive params — rotation
path?), secretbox nonce reuse (random 192-bit per save to new salt — verify
no path reuses (key,nonce)), plaintext-mode footguns in operator docs,
backup/restore copy semantics (`wallet backup/restore` = file copy).
