# Network Protocol

Status: **MVP implemented / not production**

## Implemented envelope

```
magic u32 = 0x31525541
version u32 = 1
type u16
payload_len u32
checksum u32  // first 4 bytes of SHA3-512(header_without_checksum || payload)
payload
```

Header size is 18 bytes; max payload 4 MiB. compactSize-style varints are not
used in the envelope.

## Implemented messages

- `HELLO`: chain_id, version, height, tip_hash, nonce.
- `GET_BLOCK`: u64 height or 64-byte block hash; peer responds `BLOCK` or
  `BLOCK_NOT_FOUND`. Height lookup assumes append-order for the MVP linear chain.
- `GET_TX`: 32-byte txid; peer responds `TX` (full serialization) or
  `TX_NOT_FOUND`.
- `GET_HEADERS`: u64 start height; peer responds `HEADERS` (compact count +
  fixed 216-byte headers, max 2000 per response).
- `AUTH`: legacy PSK proof — **removed** after the AUTH2 migration was
  verified (type value reserved, never sent). `AURELIA_AUTH_KEY` is ignored.
- `AUTH2_PUB` / `AUTH2_SIG` (authenticated handshake, protocol v2): each side
  sends its ML-DSA-65 (FIPS 204, post-quantum) identity public key, checks it
  against the trust file (`tofu`: pin on first use; `strict`: only
  pre-pinned keys), then signs a challenge binding chain id, both nonces,
  both tips, both HELLO versions and both identity keys (tampering with a
negotiated version breaks verification — downgrade protection). Configure with
  `AURELIA_PEER_AUTH_MODE=tofu|strict` and `AURELIA_NODE_IDENTITY_FILE`;
  trust pins live in `<identity>.trust` (override with
  `AURELIA_PEER_TRUST_FILE`). Key rotation = replace the identity file and
  update trust pins out-of-band. HELLO version 2 advertises AUTH2 support;
  v2 nodes refuse v1 peers when auth is on. Identity files hold the secret
  key in plaintext (dev/regtest grade — protect them like wallet files).
- P2P transport TLS (optional, defense in depth on top of AUTH2): serve nodes
  set `AURELIA_P2P_TLS_CERT` + `AURELIA_P2P_TLS_KEY`; outbound clients opt in
  with `AURELIA_P2P_TLS_PIN_SHA256` (expected SHA-256 fingerprint of the peer
  certificate DER) and/or `AURELIA_P2P_TLS_CA` (CA file for chain
  verification). TLS authenticates the endpoint certificate and encrypts the
  traffic; AUTH2 still authenticates the node identity key inside it —
  neither replaces the other. Without these env vars the transport stays
  plaintext (AUTH2 still enforced).
- P2P TLS bootstrap: `AURELIA_P2P_TLS_AUTOPROVISION=1` (serve side) generates
  a self-signed cert/key at the configured paths on first start (regtest/dev
  only). Clients may set `AURELIA_P2P_TLS_PIN_FILE` instead of a static pin:
  the first connection to each host learns its certificate fingerprint into
  that file (pin-TOFU) and later connections verify against it. Production:
  CA-issued certificates + `AURELIA_P2P_TLS_CA` and/or managed pins; never
  autoprovision. Downgrade protection: both HELLO versions are inside the
  AUTH2 signed challenge, so tampering with either version breaks
  verification.
- `GET_ADDR` / `ADDR`: query/response address gossip. A syncing node asks
  its peer for up to 16 known endpoints; new endpoints are learned into the
  persistent peer book (`<storage>.peers`) and dialed (bounded: book cap
  256 entries, at most 16 concurrent outbound dial threads). Gossip is
  never sent unsolicited — except to v3 gossip-capable sync clients, which
absorb them in their recv loops — so request/response clients below v3 are
unaffected. Servers also answer `kGetAddr` queries from any client.
- `BLOCK`: full block serialization.
- `TX`: full transaction serialization.
- `PING` / `PONG`.

CLI MVP commands: `serve <port> [storage]` accepts concurrent peers (one thread
per connection, NodeContext mutex-guarded); `push <host> <port> <blocks>
[storage]` mines regtest blocks and sends them; `fetch <host> <port> <from>
<to> [storage]` downloads a height range from a peer's block storage; `sync
<host> <port> [storage]` downloads all missing blocks up to the peer's hello
height; `headers <host> <port> [storage]` fetches and PoW/linkage-checks headers;
`gettx <host> <port> <txid>` fetches one transaction. Peer threads are
detached with a 64-peer cap and SIGINT/SIGTERM stop flag (non-blocking accept).
Header-first sync, a persistent peer book with periodic re-sync (15s), and
gossip learning via `kGetAddr` query/response exist; relay of blocks/txs
between peers beyond direct sync, eviction policy, and full mesh
management are not implemented yet.

## Fork-aware header sync

Seed/dial sync first probes the peer's block hash at our tip height
(`kGetBlock` by height). If it differs, the chains diverged: the client
binary-searches the highest common ancestor (peer hashes by height vs
local `ancestor_at_height`) and syncs headers+blocks from just above it;
accepting the first post-fork block reorgs the local chain. Without this,
two nodes that each accepted a different branch at similar heights could
never re-converge through seed sync. If the fork point lies below the
local snapshot horizon (ancestors no longer in memory), the sync fails
with an explicit "resync required" error instead of looping.

## Peer ban policy (reviewed F45)

Two independent ban mechanisms, by offense stage:

- **Unauthenticated abuse (pre-AUTH2):** handshake failures count toward a
  temporary IP ban (10 failures -> 300 s) only when the peer actually sent
  bytes; idle connections that close silently never count, so connection
  floods cannot poison a shared IP (localhost/NAT). Garbage that does send
  bytes still accumulates to the threshold. Successful handshakes reset
  the counter.
- **Authenticated misbehavior (post-AUTH2):** exhausting the peer score
  (100 points, -15 per malformed tx / malformed gossip / unknown message)
  bans the source IP for 300 s **and appends the peer's ML-DSA-65 identity
  key to the deny list** (`<trust file>.deny`), which `peer_trust_check`
  enforces in every mode from any IP — an offender cannot evade by
  rotating addresses, and innocent clients behind the same NAT keep their
  identity standing (the IP ban is the blunt fallback for the unauthenticated
  stage where no identity exists yet).

Known residual tradeoff: pre-AUTH2 IP bans still punish other clients
sharing a source IP with a garbage-sending attacker for up to 300 s. This
is accepted for now (no identity exists pre-handshake to ban instead);
the rx-bytes rule keeps idle-flood collateral at zero. Ban durations are
fixed (no strike escalation): repeat-offense escalation was considered
and rejected because it would amplify exactly this shared-IP collateral
without distinguishing offenders behind NAT.

## Still required before production

- AUTH2 ML-DSA-65 authenticated handshake (tofu/strict) is mandatory; the
  legacy PSK path has been removed. An independent discovery loop queries
  peers periodically and learns endpoints (persisted only after a
  successful sync); full mesh management is still pending.
- P2P TLS is opt-in (certificate pinning / CA / pin-TOFU files, plus
  self-signed autoprovision for bootstrap); plaintext remains possible when
  no TLS is configured, so operators should enable TLS before any public
  deployment. Eclipse/Sybil resistance is partially covered by peer
  scoring, per-IP/peer connection caps, bounded outbound dialing with
  per-host and per-first-octet caps, a peer-quality gate, and temporary IP
  bans. Ban accounting counts only handshake failures from peers that
  actually sent bytes — idle connections that close without sending do not
  poison a shared IP; score-exhaustion bans apply only to peers that
  already passed AUTH2.
- Header-first sync exists; retarget-rule validation inside header batches
  beyond target/timestamp/linkage checks is pending.


## Network separation (F50)

Nodes select their network explicitly (`--network mainnet|testnet|regtest`
or `AURELIA_NETWORK`; default regtest for existing scripts, never a silent
mainnet fallback). Each network has its own chain_id, framing magic,
address prefix and genesis hash in `ConsensusParams`. Peers are rejected
in three layers: framing magic, hello chain_id + genesis hash, and the
AUTH2 signed challenge (which binds both genesis hashes). Storage is
stamped with its chain_id and refuses to open under another network.
Listener sockets are dual-stack (IPv6 socket with V6ONLY off, IPv4
fallback); endpoint strings for IPv6 hosts use `[host]:port`. Full
architecture and the proposed testnet values: `docs/NETWORK_SEPARATION.md`,
`docs/PUBLIC_TESTNET_PARAMETERS.md`.


## Compact block relay (F53)

Peers negotiating hello version >= 6 can fetch blocks compactly during
header sync: the server replies with the header, the full coinbase and
8-byte short ids (SHA3-512 of txid, domain-separated) for the remaining
transactions; the receiver reconstructs from its mempool and requests only
the missing indices (`kGetBlockTx`/`kBlockTx`). Any failure falls back to
one full-block fetch. Reconstructed blocks are checked against the
already-validated header hash and then go through the unchanged full
validation — compact form is transport only, never trust. Ambiguous short
ids (duplicated in the block or colliding in the receiver's mempool) are
treated as missing and resolved by index. Pre-v6 peers always receive
full blocks.


## Transaction inventory relay (F54)

During a sync connection to a v6+ peer, after block sync the dialing node
requests the peer's mempool inventory (`kInv` with zero entries), asks for
the transactions it lacks (`kGetData`, bounded per sync), and admits each
through the normal `accept_transaction` validation. Servers also answer
peer announcements (`kInv`) by requesting what they lack (bounded per
connection) and serve `kGetData` from mempool with exactly one response
per requested txid. This pull model fits Aurelia's dial-out sync
architecture: mempools converge at each sync round, which is what makes
compact-block reconstruction effective. Transactions that are not yet
valid against the local tip (e.g. spending outputs not yet synced) are
skipped without penalty and re-announced later. Operational counters are
exposed at RPC `GET /relaystats`.


## Witness fetch (F56)

A v6+ peer can be asked for a Sparse Merkle proof of any outpoint key
(`kWitnessReq`, 32-byte key). It answers with its current SMT root, the
height, and the serialized proof (`kWitness`, bitmap-compressed siblings).
The requester verifies the proof against the carried root; the root's
trust anchor remains whatever snapshot/manifest knowledge the requester
already has — the witness response itself is never trusted.
