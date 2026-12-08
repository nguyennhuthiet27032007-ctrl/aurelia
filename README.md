<p align="center"><img src="assets/logo.png" alt="AURELIA coin" width="160"></p>

# AURELIA (AER) — Independent Blockchain

> **Status: real running software, public source. AER has no market listing or price yet,
> and no independent security audit has been completed — do not treat balances as cash.**
> AURELIA is a self-standing chain: its own genesis, its own consensus rules,
> no dependency on Bitcoin/Ethereum/Solana infrastructure and no central server
> operated by the project. The node, wallet, P2P handshake and browser GUI wallet
> in this repository are working implementations, not mocks.

## What works (verified by running the code)

- **Independent C++ node** (`src/aurelia_node.exe`): own genesis (premine 0),
  emission schedule, difficulty retarget, checkpoints, reorg guard.
  - Cap: 10,000,000,000 AER. Reward: 100 AER/block (miner 95% / treasury 5%).
  - Halving every 50,000,000 blocks (~951 years at 600s/block):
    50% of supply after ~951 years; 99% after ~6,300 years (halving chain sums exactly to the 10B cap).
  - Annual issuance is fixed by the height schedule (5,259,600 AER/year in epoch 0)
    regardless of how many miners join — difficulty only keeps block time at ~600s.
- **Ed25519 + SHA-512 in portable C++**, matching RFC 8032 test vectors byte-for-byte
  (public key + signature), including tamper detection.
- **Real wallet/ledger in C++**: seed-derived Ed25519 keys, `AER...` base58 addresses
  with checksum, signed transfers with per-sender nonce (replay-proof),
  balance conservation audited by replaying block payouts.
- **P2P over TCP (Winsock)**: nodes listen on a port, dial peers directly
  (no central server), exchange `HELLO`/`BLOCK` frames, and **validate every block
  before appending** (hash chain, reward schedule, checkpoint guard).
  Fork choice = most cumulative work; checkpoint heights can never be rewritten.
  Verified locally: two node processes synced 2,000 blocks with identical tip hash
  and zero validation errors.

## Known limitations (read before running)

- Tested with **2 processes on localhost** only — not yet over the public Internet/NAT,
  no persistent peer discovery; dial-out retries with backoff (~30s) and long-lived
  nodes re-sync with peers periodically, but a peer down longer than that needs a manual re-dial.
- Consensus validation is strict: every node recomputes the full difficulty schedule
  (bootstrap retarget) and checks each block's proof-of-work target before acceptance.
  Fork choice = strictly greater cumulative work, reorg depth <= 100, checkpoints immutable.
- Transfers carry a signed miner fee (part of the signed payload); fees pay the block miner.
- Ed25519 signing/verification uses **libsodium** (audited, constant-time;
  vendored under `src/libsodium/`, link with `-lsodium`). The old self-written
  `ed25519.h` is kept as reference only and is NOT compiled. Same seed -> same address;
  signatures made by the old backend still verify (RFC 8032 wire-compatible).
- Wallet recovery is **BIP39-standard**: 24-word mnemonic (official 2048-word list
  in `bip39_words.h`), PBKDF2-HMAC-SHA512 seed derivation, verified against the
  official BIP39 test vectors. HD derivation is built (`hd_wallet.h`, hardened m/44'/0xA0E1'/account'/0'/index'): `aurelia_node.exe hd [account] [max_index]`. The legacy direct-seed account remains available and is NOT migrated silently.
- Chain state persists to disk (`aurelia_chain.txt` / `aurelia_chain_p2p_<id>.txt`) and is
  fully re-validated (hash chain + reward schedule + every embedded signed tx) on every load.
- Signed transfers are first-class: `send` signs locally, the browser wallet signs offline,
  and `sendraw` admits an externally signed transfer after full re-validation;
  balances move only via validated, nonce-ordered txs. `minehere` only mines.
- Persistence is an auditable append-only text store (not a production database yet).
  A browser GUI wallet is included (`index.html`); AER has no exchange listing or market price.
- Nothing here is financial advice; AER has no market price.

## Build & run (Windows, MinGW g++)

Requires `g++` supporting `-std=gnu++14` and Winsock (`-lws2_32`). From `src/`:

```bat
g++ -O2 -std=gnu++14 -pthread -Ilibsodium/include -o aurelia_node.exe main.cpp -Llibsodium -lsodium
aurelia_node.exe test
aurelia_node.exe demo 5000

g++ -O2 -std=gnu++14 -o p2p_node.exe p2p_node.cpp -lws2_32 -pthread -Ilibsodium/include -Llibsodium -lsodium
```
Keep `libsodium.dll` next to the `.exe` files at runtime (a 64-bit build is vendored
in `src/libsodium/`; or install libsodium 1.0.22 from https://libsodium.gitbook.io).

Run the built-in test suite (consensus, retarget, checkpoints, treasury split):

```bat
aurelia_node.exe test
:: expected: ALL TESTS PASS
```

Two-node local sync test (two terminals):

```bat
:: Terminal B (genesis only, listening)
p2p_node.exe 27181 "" B 0

:: Terminal A (mines, dials B, pushes blocks)
p2p_node.exe 27180 127.0.0.1:27181 A 2000
```

Expected: both nodes end at the same height/tip hash with `validate_errors=0`.

## Repository layout

- `src/` — production-track C++ sources (`main.cpp`, `p2p_node.cpp`,
  `consensus.h`, `ed25519.h`, `sha256.h`, `sha512.h`, `wallet.h`, `p2p.h`) + tests
- `docs/public-info.md`, `docs/status.md` — public parameter sheet and verified status report (Vietnamese)
- `README.md` (this file), `docs/status.md` — verified status report

## Security rules for contributors

- Never commit private keys, seeds, `.env` files, or tokens (see `.gitignore`).
- Treat every seed in tests as public test data only — never reuse for real value.
- If you find a validation bug, open an issue with the failing block/transfer payload.

## License
MIT — see `LICENSE`. Open-source software; AER has no market price or listing.
