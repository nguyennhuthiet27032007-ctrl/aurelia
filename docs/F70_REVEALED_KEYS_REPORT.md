# F70_REVEALED_KEYS_REPORT.md — omit the public key once it is on-chain

Branch `f70-revealed-keys`, base `1489bce` (F69). F69 left one named
capacity item undone: every *first* spend from a key carries the
1,952 B ML-DSA-65 public key in witness, and so did every later spend
from the same key — the locking script only stores a 32 B commitment,
so validation had no way to know the key without the witness repeating
it. F70 makes the already-public key reusable.

## 1. Mechanism

A branch-local **revealed-key index** maps locking-script commitment →
public key, built deterministically from spends already on that branch:

- A spend may omit `public_key` from witness iff the commitment was
  revealed by an earlier input on the same branch (earlier block, or
  earlier in the same block/tx — the latter is self-contained and any
  validator reaches the same verdict from the block alone).
- Verification is unchanged in strength: the resolved key must match
  the coin's commitment, and the signature must verify under it. The
  sighash never depended on the witness pubkey, so omission changes
  nothing an attacker could gain; a wrong key bound to a commitment in
  the index fails the commitment check (unit-tested).
- First spends still carry the pubkey (that's the reveal). Aggregate
  spends omit the signer pubkey too once revealed.

State handling (the part that must not diverge — the F65-01 lesson):

- `ChainState` maintains the index at the tip, updated on the
  straight-line fast path from the validated block's working set.
- Reorg path reconstructs the parent branch's index from its block
  history (`revealed_at`), and the winning branch's post-block index
  replaces the tip's; losing branches leave it untouched.
- `rollback_to_hash` rebuilds the index for the rollback target.
- Mempool acceptance (incl. orphan widening, which also folds in
  mempool parents' reveals) validates against the tip index.
- UTXO snapshots are now format **v3**: the index is stored with the
  UTXO set (map order = deterministic bytes, covered by the snapshot
  checksum), so a snapshot-seeded node validates omitted spends
  exactly like a full-history node. v2 snapshots still load, with an
  empty index (documented limitation: such a node then requires
  pubkeys for keys revealed before its snapshot — spends that include
  the pubkey remain valid everywhere, so this only forfeits the saving,
  never validity of fully-witnessed spends; omitted spends in blocks
  written after a v2 snapshot exist only if a peer produced them using
  a v3-era index, which pre-genesis does not occur).
- Restart without snapshot rebuilds the index naturally by replaying
  blocks through the fast path.

## 2. Measured (this host, Release `build/f68-test`, bench this build)

| Metric | Before F70 | After F70 |
|---|---|---|
| Repeat 1-input spend serialized | 5.370 B | **3.416 B** (−36%) |
| Repeat 1-input spend weight | 5.667 WU | **3.713 WU** (−34%) |
| Block capacity @16 MiWU (repeat spends) | 2.960 tx | **4.518 tx** (+53%) |
| 20-input agg consolidation | 6.225 B / 8.802 WU | unchanged (already 1 pubkey; now omittable too → −1.952 B more when revealed) |

Bench line: `revealed-key (F70): first_accept=1 omit_validate=1
pubkey_empty=1 | omit ser=3416 weight=3713 txs/block@16MiWU=4518`.

## 3. Comparison vs major coins (updated rows)

- **Bitcoin**: P2PKH spends carry the pubkey (33/65 B) on *every*
  spend; there is no omission mechanism. Aurelia F70 repeat spends
  carry sig-only witness — the saving is proportionally far larger
  for ML-DSA (1.952 B of 5.266 B witness) than ECDSA ever needed.
- **Ethereum**: account model never carries a pubkey per tx (address
  derived from signature); its per-tx cost is the 65 B signature.
  Aurelia remains at 3.309 B signature per input — the PQ tax F69/F70
  mitigate but do not erase.
- **Solana**: Ed25519 signatures per tx, no per-input keys at all;
  account-model advantage unchanged.
- Capacity ceiling now: ~4.518 repeat spends/block ÷ 480 s ≈ **9,4 tx/s**
  (first-spend-heavy flow lower; aggregate-heavy flow higher). Still
  Bitcoin-class per block, still far behind ETH/SOL throughput, now
  with the smallest witness the protocol can express for ML-DSA:
  one signature (+ pubkey only on first-ever spend from a key).

## 4. Evidence

- Suite **11.973 checks / 0 failures**, incl. new `test_f70_revealed_keys`:
  reveal→omit accept chain, wrong-key index rejection, no-index
  rejection, intra-tx reveal, aggregate omission, fork determinism
  (omitted spend invalid before reveal on that branch, valid after),
  snapshot v3 round-trip of the index.
- Live multi-node `integration_smoke.sh` PASS on the new binary
  (its wallet send exercises the revealed-aware signing path).
- Existing snapshot/manifest/prune/rollback suites all pass on v3.

## 5. Limits / next candidates

- Index memory: 32 B + 1.952 B per distinct key ever revealed
  (~2 KB/key; 1M keys ≈ 2 GB worst-case if unbounded — at current
  scale irrelevant; a hash-only variant is impossible since verify
  needs the key). Snapshot carries it explicitly.
- v2 snapshot compatibility caveat (§1) — pre-genesis only.
- Next candidates unchanged from F69 §5: IBLT/Graphene relay, GPU
  miner (no GPU host here), plus independent audit and the still
  owner-gated genesis/testnet decisions.
