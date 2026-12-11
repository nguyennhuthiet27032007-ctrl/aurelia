# SECURITY_ATTACK_SURFACE_MAP.md — Aurelia subsystem attack map (F66)

Every subsystem: entry points (file:function), external inputs, trust
boundary, security invariants, relevant attack groups, private-network
exploitability, current defenses, unverified gaps. Line references are to
branch `f66-completion-campaign` @ `0a058cd` unless noted.

## Flow 1 (consensus path)

`P2P socket → framing decode → AUTH2 → message dispatch → block/tx
validation → expected-target/chainwork → ChainState UTXO+undo → LevelDB
WriteBatch → MMR/SMT accumulators`

## Flow 2 (operator path)

`RPC client → TLS+token → rate limit → read-only handlers → NodeContext
reads` · `Wallet CLI → key load/self-check → sighash sign → mempool →
txbroadcast/push → P2P`

| # | Subsystem | Entry points | External inputs | Trust boundary | Key invariants | Attack groups | Defenses | Unverified gaps |
|---|---|---|---|---|---|---|---|---|
| 1 | Framing/transport `src/net/protocol.cpp:66 decode_message`, `net.cpp recv_message` | TCP bytes | unauthenticated network | socket → parser | length ≤4MiB enforced pre-alloc; magic/version/checksum exact; 60s deadline | malformed, oversized, slow-loris, wrong-magic | exact-length + checksum; deadline; fuzz harness | RPC-head & AUTH2 parsers only recently extracted for fuzz (F66) |
| 2 | AUTH2 identity `net.cpp:860 perform_hello`, `:771 peer_trust_check`, `:698 node_identity_load_or_create` | HELLO/AUTH2 frames, identity/trust files | peer pubkeys/sigs, local files | unauthenticated → authenticated peer | transcript binds chain/versions/nonces/tips/genesis/keys; strict pins honored; deny-list binds in tofu too | replay, MITM, downgrade, Sybil, identity spoof | ML-DSA-65 sigs; nonce-ordered transcript; mutex'd trust writes; per-IP caps | TOFU first-use window (accepted); nonce RNG now libsodium (F64-04) |
| 3 | Sync/relay `main.cpp sync_from_peer`, compact/inventory handlers | headers, compact blocks, kInv/kGetData, witness req | peer-supplied headers/blocks/txs | authenticated peer → local chainstate | every block fully validated before acceptance/persistence; GetData responses capped (10k/conn) | eclipse, fork warfare, inventory abuse, compact collisions | header-first + chainwork; tx_count/merkle checks; serving caps | eclipse by seed control (design limitation, SIM-B01) |
| 4 | Consensus/validation `validation.cpp:338 validate_block`, `:188 validate_transaction_impl`, `chainwork.cpp:45 retarget_target` | deserialized blocks/txs | authenticated peers, local miner | data → validity verdict | target == branch-expected (F64-01); PoW; MTP/future; merkle non-mutated; inputs≥outputs; coinbase ≤ subsidy+fees; maturity | invalid block/tx acceptance, retarget manipulation, timestamp games | full sequential validation (parallel sig pre-verify is verdict-only); __int128 sums | fast-path equivalence fuzz (auditor priority #3) |
| 5 | ChainState/UTXO `kernel/chainstate.cpp:208 accept_block`, `:118 expected_target_for` | validated blocks | internal (post-validation) | verdict → state transition | undo-exact reorg; tie keeps tip; duplicate/unknown-parent rejected; snapshot fallback documented | deep reorg, UTXO corruption, divergence | undo records; branch-relative expected target; F58 rollback on persist fail | anchor-below-snapshot divergence F65-01 (owner decision) |
| 6 | Emission `consensus/subsidy.cpp` | height | internal | schedule → coinbase cap | C(N)=S exact; subsidy=C(h)−C(h−1) ≥0; 100% miner | inflation via coinbase overclaim | __int128 arithmetic; per-block cap check | none known |
| 7 | Mempool `src/mempool/txmempool.cpp` | txs from peers/RPC-broadcast path | authenticated peers, local wallet | tx → relay candidacy | caps 10k/256MiB; no dup inputs; conflict first-seen rejected; exact sig required at admission? (validation at block inclusion re-checks) | flooding, double-spend races, dependency exhaustion | hard caps; conflict records | no fee market (by design); admission-vs-block validation cost asymmetry |
| 8 | Crypto `crypto/signature.cpp:150`, `ml_dsa.cpp`, `slh_dsa.cpp` | pubkeys/sigs/messages | tx inputs, AUTH2, wallet files | bytes → validity | exact sizes; alg bound in commitment+sighash domain; cache pure-function bounded | sig forgery, alg confusion, cache poisoning, malleability | size guards (F53); domain-separated hashes; txid excludes witness | vendored ML-DSA patch review; SLH-DSA params (auditor) |
| 9 | Wallet `wallet/store.cpp:70 parse_wallet_stream`, `:227 load_wallet_encrypted` | wallet files, CLI args | local files (attacker-crafted possible) | file → key material | exact pub+secret sizes; pair self-check; locking/address recompute; alg range | corrupt/crafted wallet, truncation, alg aliasing | F61/F64-02 load validation; owner-only perms (POSIX) | plaintext mode at-rest grade (accepted risk) |
| 10 | Storage `node/blockstorage.cpp:415 append_block_with_undo`, `:687 prune_below`, `atomic_file.cpp` | blocks, snapshots | internal + disk faults | RAM state → durable state | single-WriteBatch atomicity; manifest checksum+version+field cross-check; adopt-or-rebuild accumulators | crash corruption, partial writes, disk-full, prune edges | F58 rollback; write_file_atomic; snapshot caps | header retention below snapshot (F65-01 option 1) |
| 11 | RPC `rpc/server.cpp:572 handle_client` | HTTP requests | network clients (TLS/token) | unauthenticated → read-only data | observer-only; token constant-time; rate buckets; handler cap 64; header deadline | auth bypass, flood, slow-loris, info disclosure | TLS-required default; 401/429/ban; digits-only routes | proxy deployments (operator layer, by design) |
| 12 | Miner/CLI tools `main.cpp cmd_push/cmd_demo/mine`, `mining/miner.cpp` | CLI args, local wallet/storage | operator | tooling → chain submissions | miner sets expected target; timestamps sane (F66-A001 fix) | timestamp compounding (found), wrong-target emission by custom miners | enforcement at acceptance (F64-01) makes tool bugs non-consensus-critical | demo/push still operator tools, not production miners |

## Cross-subsystem interaction risks (priority for combined scenarios)

1. **Sync × reorg × mempool:** reconnecting node adopts heavier fork while
   its mempool holds spends valid only on the old branch — mempool restore
   logic (F54) re-admits what still validates. Covered by campaign
   convergence checks + unit `test_mempool_reorg_restore`.
2. **Prune × retarget:** snapshot seeding removes anchor → difficulty
   verification degrades to fallback → divergent acceptance (F65-01).
   *The* sharpest known interaction edge.
3. **RPC flood × P2P reconnect:** same NodeContext mutex serializes reads;
   handler threads are capped — resource contention is bounded, verified
   live in HI-R01/HI-X01.
4. **Wallet load × signing:** load-time self-check (F64-02) prevents
   "loads but can't spend" — interaction between file parser and signer.
5. **AUTH2 valid identity × invalid data:** identity grants transport,
   never validity — all crafted-block modes rejected post-AUTH2 (live).
6. **Timestamp tooling × consensus future-bound:** F66-A001 — honest
   tooling produced consensus-invalid blocks at scale.
