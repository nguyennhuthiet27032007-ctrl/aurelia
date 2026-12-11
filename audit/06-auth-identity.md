# 06 — Authentication & identity (AUTH2)

Canonical: `doc/NETWORK_SPEC.md` (AUTH2 sections). Code: `src/net/net.cpp`.

- `perform_hello` (line 860): framing magic bound to local network BEFORE
  bytes flow; chain_id + genesis_hash equality enforced (zero genesis =
  pre-F50 peer → explicit reject); AUTH2 mandatory for protocol ≥2.
- Handshake: ML-DSA-65 pubkey exchange, then signatures over
  SHA3-256("AUR-AUTH2-v1" || chain_id || versions-in-nonce-order || nonces ||
  tips || genesis hashes || pubkeys). Nonce-order canonicalization makes
  both sides compute the identical transcript. HELLO nonce now from
  libsodium CSPRNG (F64-04, `make_hello` in `src/main.cpp`).
- Trust: `peer_trust_check` (line 771) — tofu pin-on-first-use / strict
  pre-pinned; deny-list by pubkey (`.deny` file) binds even in tofu mode;
  trust+identity file mutation serialized by mutexes (F61).
- Identity: `node_identity_load_or_create` (line 698) — self-generated
  ML-DSA-65 keypair, plaintext file with owner-only POSIX perms (F64-03);
  exact size validation on load.

Auditor focus: transcript completeness (anything security-relevant NOT
bound?), nonce-ordering edge cases (equal nonces), tofu bootstrap window,
strict-mode silent rejection ergonomics, trust-file parsing robustness.
