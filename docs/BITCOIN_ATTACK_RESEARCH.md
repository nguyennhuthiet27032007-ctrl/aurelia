# BITCOIN_ATTACK_RESEARCH.md — Bitcoin-class attacks mapped to Aurelia (F66 research)

Purpose: analyze how classic Bitcoin/PoW attack classes would manifest
against Aurelia's actual design, grounded in code (file:function), not in
generic blockchain folklore. Test evidence from the running F66 campaign /
HIGHINTENSITY worker / simulator is cross-referenced; internal testing is
**not** an independent audit.

Aurelia design facts that drive most conclusions: SHA3-512 PoW on a 512-bit
target; AUR-DIFF-1 retarget every 2016 blocks now consensus-enforced
(F64-01); chainwork selection `work=(2^512−1)/target`, ties keep first tip;
ML-DSA-65 signatures (Ed25519 legacy regtest-only); AUTH2 identity is a
*node* key distinct from mining keys; txid excludes witness
(`AUR-TXID-v1` over no-witness serialization); mempool first-seen conflict
policy, no fee market/RBF; header-first sync from seed peers with periodic
re-sync; LevelDB single-WriteBatch persistence.

## 1. Consensus & mining

### 51% attack
- **Mechanism:** majority hashrate rewrites history / censors / double-spends
  with higher chainwork.
- **Preconditions:** >50% of *effective* hashrate sustained; on Aurelia's
  future testnet this is trivially cheap (low pow_limit target ~2^16 tries
  for the PROPOSED testnet params) — true of every young PoW testnet.
- **Assumption broken:** honest-majority chainwork growth.
- **Detection:** deep reorgs, height rewrites are observable by any synced
  observer (campaign convergence digests would show tip replacement).
- **Impact bounds:** reorg depth bounded by attacker work advantage; cannot
  forge signatures or mint beyond emission (coinbase ≤ subsidy+fees enforced
  per block) — double-spends of *own* coins only.
- **Defenses in Aurelia:** chainwork selection + expected-target enforcement
  (attacker cannot inflate per-block work beyond retarget schedule);
  checkpoint hashes for testnet (proposed, owner-pending).
- **Verdict:** design-inherent to PoW, not separately fixable in code;
  testnet must be treated as disposable. Simulator: SIM-A01 (branch warfare
  at small scale) demonstrates mechanics, not majority economics.

### Double-spend
- **Mechanism:** spend same coin on two competing branches; merchant/evaluator
  on the losing branch is defrauded.
- **Preconditions:** victim accepts tx on one branch before reorg; attacker
  mines competing branch containing conflicting spend.
- **Aurelia status:** mempool first-seen rejection + branch-local UTXO
  validation make both branches internally valid (by design); safety is
  purely confirmation-depth economics. Campaign evidence: HI-T01 conflicting
  broadcasts from identical pre-spend copies — losing tx never enters
  canonical chain on any honest node (convergence digests equal).
- **Verdict:** protocol-correct behavior; applications must wait for depth.

### Selfish mining
- **Mechanism:** withhold blocks to waste honest work, gain disproportionate
  reward share at <50% hashrate (threshold ~25–33% with propagation advantage).
- **Aurelia applicability:** propagation advantage is weaker/stronger?
  Aurelia relay = header-first sync + compact blocks + inventory gossip;
  a withholder that releases strategically can still orphan honest blocks.
  **Not simulated at scale** (needs controlled hashrate shares); recorded as
  NEEDS ANALYSIS/AUDIT. The relevant defense is fast, uniform propagation —
  measured indirectly (sync copies converge in seconds at chain heights
  500+ during campaign).

### Block withholding / chain reorganization / deep reorg
- Withheld private branch released later must out-work public chain —
  same chainwork bound as 51%. Deep reorgs across retarget boundaries are
  exercised in unit tests (`test_reorg_across_boundary`, F65) and
  campaign fork races; UTXO state after reorg is undo-exact (digests match
  branch replay).

### Timestamp manipulation
- Bounds: block ts must exceed parent-chain MTP and ≤ now+7200
  (`validate_block`). Miners can nudge timestamps within the window to
  influence retargets (observed-time manipulation is bounded by the
  [span/4, span·4] clamp in AUR-DIFF-1) — classic, bounded. Evidence:
  crafted badts_past/badts_future rejected live (campaign + HI-C01);
  boundary retarget with crafted timestamps covered in F65 tests.
- **Aurelia-specific incident (F66-A001):** the *honest* push tool's own
  timestamps compounded quadratically and bricked growth — a tooling bug
  that *looked* like timestamp attack effects. Fixed on branch
  (`0a058cd`), campaign binary intentionally frozen.

### Difficulty manipulation
- Pre-F64-01: miners could ignore retarget entirely (target ≤ pow_limit
  only). Post-F64: expected target enforced branch-relative.
- Remaining surface: timestamp nudging within bounds (above) and the
  pruned-anchor fallback divergence (**F65-01**, owner decision pending:
  retain headers / fail closed / resync rule). Simulator SIM-A02 re-pins
  the divergence on a 5th node.

### Block propagation advantage / mining centralization
- Single-binary CPU miner (`src/mining/miner.cpp`, nonce SHA3-512 search);
  no pool protocol. Centralization risk is hashrate-market driven, out of
  protocol scope; testnet hashrate concentration is expected and documented
  as accepted for disposable testnets.

### Consensus divergence between versions
- F64-01 is a strict validity tightening: new-valid ⊆ old-valid.
  Sequential upgrade safe iff history is reference-miner-produced
  (F65 live cross-version smoke PASS both directions). Mixed-version
  networks split only if deviating blocks are produced — by software that
  ignores retarget, which the reference miner never does.

## 2. P2P network

- **Eclipse:** node fed only by attacker seeds follows attacker chain
  (header-first sync trusts chainwork among *seen* chains). Aurelia
  mitigations: per-IP connection caps, peer scoring, identity deny-list,
  seed diversity is operator responsibility. Simulator SIM-B01
  demonstrates eclipse of a 5th node in bounded topology and its recovery
  on honest reseed — **design limitation, not absolute resistance**.
- **Sybil:** identities are free (self-generated ML-DSA keys, TOFU-pinned);
  Sybil cost = IP/connection resources, bounded by per-IP caps + scoring.
  No proof-of-work for identity — by design; do not claim Sybil-proof.
- **Peer discovery manipulation:** gossip/inventory can poison peer book
  with attacker endpoints; persisted peer book (`<storage>.peers`) is
  treated as hints, sync validates everything received.
- **Partition:** demonstrated live in main campaign (kill/restart heal)
  and simulator combined scenario; convergence after heal is the criterion.
- **Flooding/exhaustion:** 4 MiB message cap enforced pre-allocation,
  60s recv deadline, 10k GetData responses/connection cap (F59),
  per-IP caps. HI-P01 storm + campaign raw attackers (1000+ actions)
  produced no node deaths/findings.
- **Replay/handshake manipulation:** AUTH2 transcript binds chain_id,
  versions, nonces, tips, genesis hashes, pubkeys; replayed signatures
  rejected (campaign + HI-P02 ×3 live). Downgrade: version is inside the
  signed transcript; pre-v2 peers rejected outright.
- **Peer reputation manipulation:** scoring is per-connection + identity
  deny-list (`.deny`) survives TOFU; framed garbage burns the *connection*,
  authenticated misbehavior bans the *identity*. Residual: pre-AUTH2 IP
  bans can punish shared-IP bystanders (documented since F44).

## 3. Transaction & mempool

- **Double-spend races:** first-seen mempool conflict rejection; branch
  spends validated against branch UTXO. Live: HI-T01.
- **Malleability:** txid = domain-hash of no-witness serialization —
  signature changes cannot alter txid (SegWit-class property by design).
  ML-DSA signatures are not malleable-accepted: exact-size verify, any
  byte flip fails verification.
- **Flooding:** mempool caps (10,000 tx / 256 MiB), duplicate-input checks,
  per-tx size ≤1 MiB, block weight ≤4 MiB. No fee market → flooding cost
  is signature-verification CPU; bounded by caps + sig cache + parallel
  verification. Simulator HI-T01 duplicate broadcasts accepted at transport
  (rc=0) but canonical chain unaffected.
- **Replacement conflicts:** no RBF — first-seen wins permanently in mempool.
- **Dependency chains:** same-block chained spends work via overlay view
  (F54); cross-block chains limited by coinbase maturity (100) for coinbase
  outputs. Dependency *exhaustion* (deep chains) bounded by block weight.
- **UTXO contention:** two txs spending one coin: second rejected at
  mempool admission *and* at block validation on any branch.
- **Replay across chains:** tx.chain_id checked against network params +
  address prefix separation + genesis-bound AUTH2 relay context.
- **Serialization inconsistencies:** decoder rejects non-canonical varints,
  lying length fields, mutated merkle trees (F57 adversarial tests +
  fuzz harness).

## 4. Wallet & cryptography

- **Private-key compromise:** plaintext-at-rest files are the weakest link
  (regtest wallet + node identity, dev-grade). F66 hardening: owner-only
  POSIX perms (F64-03), load-time secret-size + sign/verify self-check
  (F64-02). Production needs OS key protection (accepted risk F64-07).
- **Weak entropy:** ML-DSA keygen via vendored ref + libsodium randombytes;
  HELLO nonce moved to libsodium CSPRNG (F64-04). Seeded-keygen patch is an
  auditor priority item (deterministic seeds must never be predictable in
  production paths — wallet creation uses OS randomness).
- **Signature verification bugs:** exact sizes everywhere, cache keyed over
  full tuple with size pre-guard; parallel pre-verification equivalence
  covered by tests (F52 design + F64 review).
- **Algorithm confusion:** locking script binds alg id; input alg must match
  script alg; legacy Ed25519 rejected where params disallow (mainnet/
  testnet); wallet alg overflow aliasing fixed (F64-02).
- **Side channels:** constant-time token/MAC compares; ML-DSA timing is
  backend-dependent (vendored ref — NEEDS INDEPENDENT AUDIT for hardened
  constant-time claims; not asserted here).
- **Backup/restore:** file-copy semantics; restore refuses overwrite; wallet
  backup is plain copy (protect the copy!). Corrupt backups fail load loudly.
- **Wallet file corruption:** truncated pubkey (F61), truncated secret /
  wrong pair / alg overflow (F64-02) all rejected at load, never at spend.

## 5. Storage & operations

- **Crash consistency:** single WriteBatch append/snapshot/prune (atomic),
  write_file_atomic for accumulators (tmp→fsync→bak→rename→dir-fsync),
  F58 RAM/disk rollback on persist failure. Fault-injection campaigns
  F58 (12/12) + F66 kill-9 events + HI-S01 corrupt copies (all copy nodes
  recovered: alive after boot on truncated MMR/SMT / flipped manifest).
- **Index/undo consistency:** undo records per block; reorg disconnect via
  undo; canonical index updated in the same batch as the block (no stale
  branch pointer after crash).
- **Snapshot corruption:** checksum-then-version dispatch; manifest fields
  cross-checked vs live state; accumulator adopt-or-rebuild by leaf-set
  equality (never trust-on-checksum alone).
- **Pruning edge cases:** F65-01 anchor divergence (retarget anchor below
  snapshot) is the sharpest known edge — owner decision pending.
- **Disk exhaustion:** snapshot write is guarded (no prune on failed
  snapshot); ENOSPC surfaces as append failure → F58 rollback path keeps
  RAM/disk consistent (node stalls visibly instead of corrupting).
- **Restart/resync:** header-first sync revalidates everything; storage
  replay accepts the identical historical sequence (F65 test).

## 6. RPC & application surface

- **Auth bypass:** none found — token required on every request when set,
  length-gated constant-time compare, 401 paths verified live (HI-R01:
  missing/wrong/oversized → 401, correct → 200).
- **Rate limiting:** per-class token buckets, 429 + 60s IP ban after
  violations, 64-handler cap (503), live flood test in HI-R01.
- **Oversized/malformed:** header cap + 10s deadline; garbage raw requests
  get 405/400 without handler impact; slow-loris bounded.
- **Information disclosure:** observer-only by design (height/tip/utxos/
  issued/mempool are public chain data); no key material reachable;
  explorer interpolations are hex/numeric only.
- **Wallet operation abuse:** no wallet RPC exists (by design);
  password entry via hidden prompt, never argv in scripts.
- **State inconsistency:** RPC reads under node mutex; no mutation surface.

## Cross-subsystem attack flows (where interaction bugs hide)

1. **P2P → parser → AUTH2 → validation → consensus → chainstate → UTXO →
   storage:** a peer that passes AUTH2 with a valid identity can still only
   inject *data*; every block goes through expected-target + full
   validation before touching UTXO/storage. Tested live (crafted modes).
2. **RPC → auth → (read-only state):** RPC cannot reach wallet/signing at
   all — interaction surface is DoS-only (bounded by caps).
3. **Miner tools → timestamp computation → consensus acceptance:**
   F66-A001 lived exactly here (tooling bug, consensus correct).
4. **Sync → reorg → mempool restore → accumulator rebuild:** exercised by
   campaign (reorgs during grow cycles + convergence digests).
5. **Snapshot/prune → anchor availability → difficulty verification:**
   F65-01 divergence lives here — the sharpest known interaction edge.
