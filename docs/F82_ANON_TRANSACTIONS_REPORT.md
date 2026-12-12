# F82_ANON_TRANSACTIONS_REPORT.md — sender-chosen anonymous payments

Branch `main` (post-F81 stack). Suite **14.286 checks / 0 failures**
locally; CI on `main` after push.

## 1. The feature

The sender chooses per payment whether it is **public** (default,
unchanged) or **anonymous**:

- Public: pays the recipient's long-term P2SIG locking script, exactly
  as before (F70 omission etc. untouched).
- Anonymous: pays a fresh **one-time** Ed25519 key. The output uses a
  new locking-script version `0x02`: same header as v1
  (`alg || len || commitment`) plus an opaque payload — a libsodium
  sealed box containing the one-time seed, sealed to the recipient's
  curve25519 public key. That key is derived by libsodium's
  Ed25519→curve25519 conversion from the recipient's existing Ed25519
  seed, so **no wallet format change** is needed and only
  Ed25519Legacy wallets can receive/scan anonymous outputs.

On-chain, an anonymous output commits to a one-time public key that
has never appeared before. Spending it reveals only that one-time key
(plus its signature): the payment is **unlinkable to the recipient's
long-term address** — balance/chain analysis cannot cluster it with
the recipient's other coins. The recipient scans for their anonymous
coins (`wallet balance` includes them; `wallet send` can spend them,
mixed freely with public coins).

Sender-side UX: the *address type* selects the mode.

- `wallet anon-address <path>` prints the recipient's anonymous
  address (`anr1ffff…`, curve25519 pub + checksum, network-prefixed
  like normal addresses).
- `wallet send <path> <address> <amount> <storage>` — a normal
  address pays publicly; an anonymous address pays anonymously.
  `tx broadcast` behaves the same.

## 2. Consensus impact (deliberately minimal)

- `parse_p2sig_locking_script` now also accepts version `0x02`
  (commitment parsed identically; payload exposed but ignored by
  validation). Everything downstream — signature check, F70 revealed
  index, aggregation shape checks, mempool, block weight — works
  unchanged: an anonymous coin is spent exactly like a normal coin
  whose key you happen to hold. No wire-format change (the script is
  self-describing bytes inside the existing output), no new
  transaction fields, old blocks/nodes unaffected except that v2
  outputs are only *created* by upgraded wallets.
- Aggregate (F69) signing is not used when any selected input is an
  anonymous coin (distinct one-time scripts/keys); those inputs are
  signed per-input.

## 3. Stated limits (plainly)

- **Amounts are public.** No confidential transactions: observers see
  the value of every anonymous output. Amount hiding needs Pedersen
  commitments + range proofs and is out of scope here.
- **Sender linkability is unchanged.** Spending inputs reveal their
  keys as usual (sender anonymity would need ring signatures).
  F82 hides the *recipient*, chosen by the sender per payment.
- One-time seeds travel sealed to the recipient's curve25519 key; if
  that long-term key leaks, past anonymous coins are identifiable and
  spendable (same trust shape as any stealth scheme without forward
  secrecy for the view key).
- Scanning costs one sealed-box open per v2 output in the UTXO set;
  fine at current scale, a view-tag optimization can come later.

## 4. Evidence

- `test_f82_anon_transactions`: script v2 roundtrip/rejection, anon
  address codec (roundtrip, wrong-prefix and tamper rejection),
  ML-DSA wallet refusal, synthetic scan (owner finds, stranger and
  tampered payload do not), and an end-to-end chain flow: public
  coin → anonymous output (block accepted) → recipient scans →
  spends the one-time coin publicly (block accepted, coin gone).
- Live CLI (regtest): Alice `wallet send` to Bob's anonymous address
  (5.000.000) → Bob `wallet balance` shows
  `anon_spendable=5000000 anon_utxos=1` → Bob sends 3.000.000 back to
  Alice's public address spending the anonymous coin; change returns
  as a normal public coin. All steps accepted by consensus.
- Suite: 14.286 checks / 0 failures (F81's 13.995 + 291 new).

## 5. Workspace cleanup (same round)

Full audit of `D:\Aurelia`: removed all scratch (`.tmp` test wallets/
chains/logs, `.zcode`, stale root binaries in `build/`, old `build/dil`,
test-state files under the build tree). Remaining ignored entries are
only: `.deps/` (OpenSSL/LevelDB prefixes — required to rebuild),
`build/` (only the active `cmake-release` tree), and the node identity
files (deleting them would change this node's identity). The vendored
Dilithium seeded-keygen patch — previously ignored by the `*seed*`
glob — is now tracked in git (`-f`) since it documents the only local
change to upstream sources and fresh clones need it to reproduce the
build. Tracked project content (source, tests, docs, scripts) is
untouched.
