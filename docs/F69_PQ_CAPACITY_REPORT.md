# F69_PQ_CAPACITY_REPORT.md — attacking the measured PQ capacity gap

Date basis: branch `f69-pq-capacity`, base `1ef770c` (F68 iter6).
Question F69 set itself: F68 measured Aurelia's single largest protocol
deficit as transaction capacity — a 1-input ML-DSA-65 spend carries a
3,309 B signature + 1,952 B public key, so at the old 4 MiB serialized
block cap only ~780 spends fit per block (~30–40× fewer than an ECDSA
chain at the same cap), and the miner loop paid a fresh EVP context +
216-byte re-serialization per hash. F69 attacks all three costs.
Everything below is either measured on this host with this build
(labelled), a protocol fact about other chains (labelled), or code
analysis. No live network exists; no genesis was frozen or changed
(genesis-hash pin tests pass unchanged — weight/agg rules are not part
of the genesis block).

## 1. What changed (all pre-genesis; no running network migrates)

### 1.1 Aggregate same-key multi-input signature (`kSigHashAggregate`, 0x02)
A spend whose inputs all belong to one key is authorized by **one**
signature from input 0's key over an aggregate digest:

```
SHA3-512("AUR-SIGHASH-AGG-v1" || tx_no_witness ||
         u32(input_count) ||
         for each input: u64(spent_value) || compact_size(script) || script)
```

Inputs 1.. carry empty witness. Validation requires: ≥2 inputs; all
spent coins byte-identical locking scripts; identical algorithm
(fresh-only on mainnet rules apply); the signature verifies once
against the digest; plus all existing sum/maturity/output rules.
Wallet payments built by `build_signed_payment` use it automatically
whenever coin selection picks >1 coin (the common consolidation case
and any payment funded from several UTXOs).

Security notes (why one lattice signature can safely attest N inputs):
- The digest commits to the **entire** no-witness transaction (every
  outpoint, output, chain_id, lock_time), the input count, and each
  spent coin's value+script — the signature cannot be transplanted to
  a subset/superset coin set, different outputs, or another chain.
- It cannot authorize spending an extra coin: any added input changes
  the digest (count + its value/script are in the preimage).
- txid excludes witness (unchanged), so the aggregate signature is not
  a malleability vector: altering it invalidates the spend.
- Mixed-key sets cannot use the aggregate path (byte-identical script
  requirement); AGG markers on non-first inputs of ordinary spends are
  rejected. The parallel pre-verifier skips aggregate txs; the
  sequential path verifies the single signature in tx order.
- No major chain's base rules offer single-signature same-key
  multi-input authorization (Bitcoin requires one witness signature
  per input even for key-path Taproot spends; account chains have no
  inputs). For a lattice signature scheme — where MuSig-style key
  aggregation does not apply — this is the available analogue, and it
  is *stronger* than per-input signing in one respect: the signer sees
  and signs the whole spend atomically at signing time.

### 1.2 Witness-discounted block weight (SegWit formula, PQ-sized ceiling)
Block space is now priced as `weight(tx) = 4*stripped + witness`
(stripped = txid preimage; witness = signatures + public keys), with
the ceiling raised to 16 MiWU (`max_block_weight`). Rationale carried
over from SegWit and stronger here: witness bytes are excluded from
txid/merkle by design and never enter the UTXO set, while base bytes
do (outpoints/outputs). Invariant preserved: `serialized ≤ weight`,
so a weight-valid block always fits the relay cap (raised to
16 MiB + 1 MiB framing slack, `kMaxNetPayload`). Fee rates in the
mempool/fee-estimate are now denominated per weight-KB, matching the
space actually consumed.

### 1.3 Fast PoW search (`PowSearcher` + `Sha3512Prefix`)
The header hash input is `domain || header[0..204) || nonce || tx_count`.
SHA3-512's rate is 72 B, so the first 216 bytes (domain+prefix) are
constant across attempts; `PowSearcher` absorbs them once per thread
and each attempt hashes only the 12-byte suffix through an OpenSSL
context copy (`EVP_MD_CTX_copy_ex`) — one Keccak permutation instead
of three plus a fresh context and a 216-byte allocation. Found nonces
are re-verified with the canonical `BlockHeader::hash()` before a
block is published, so the fast path cannot emit an invalid block.

## 2. Measured results (this host, Release build `build/f68-test`, bench `aurelia_bench`)

Host may be shared with the still-running F66 campaign; treat rates as
lower bounds under load. Same-build, same-host comparisons only.

| Metric | Before F69 | After F69 | Factor |
|---|---|---|---|
| Miner inner loop, canonical `BlockHeader::hash()` | 585k H/s/core (1,71 µs) | — | — |
| Miner inner loop, `PowSearcher` | — | **3,30M H/s/core (0,30 µs)** | **5,6×** |
| One-shot SHA3-512 (216 B, bench) | 741–893k H/s | unchanged (reference) | — |
| 20-input consolidation, serialized | 106.260 B | **6.225 B** | **17× smaller** |
| 20-input consolidation, weight | 108.837 WU | **8.802 WU** | **12× smaller** |
| 20-input consolidation, sign time | 8,58 ms | **0,76 ms** | **11×** |
| 20-input consolidation, validate | 4,91 ms | **0,14 ms** | **35×** |
| Typical 1-input spend txs/block capacity | 781 (4 MiB raw bytes) | **2.960 (16 MiWU)** | **3,8×** |

At the scenario assumption used since F68 (65 W/core), mining
efficiency rises from ~13,7k to ~50,8k H/s/W. This is still orders of
magnitude below SHA-256 ASICs (~10⁶ H/J class) — a different algorithm
and hardware market; F69 closes a *software* gap, not the ASIC gap.

Correctness evidence: unit equivalence of `PowSearcher` vs canonical
hash verdicts (500 nonces at a ~1/16-hit target, all agree),
216-byte-prefix split equality, aggregate tamper/transplant/mixed-key
rejections, weight-limit block rejection between serialized and weight
totals, full suite **11.524 checks / 0 failures**, and the multi-node
`integration_smoke.sh` live run **PASS** on the new binary.

## 3. Updated comparison vs major coins (protocol facts for others; measured for Aurelia)

| Dimension | Bitcoin | Ethereum (PoS) | Solana | **Aurelia (F69)** |
|---|---|---|---|---|
| Block/slot time | 600 s | 12 s slots | ~0,4 s slots | 480 s |
| Typical simple-spend capacity/block | ~2.000–3.000 tx (4M WU, ~140 vB/tx classes) | ~150–300 tx/block (30M gas limit, 21k gas/transfer) | thousands tx/slot claimed by design (parallel Sealevel) | **~2.960 spends/block at 16 MiWU** (1-input ML-DSA); consolidations ~12× denser per weight |
| Capacity ceiling tx/s (weights arithmetic) | ~3–5 tx/s sustained L1 | ~15–25 tx/s simple transfers | observed real-world throughput ~1–3k TPS non-vote (varies) | **~6,2 tx/s** at full-weight blocks; higher for aggregate-heavy flow |
| Signature per input/spend | 1 ECDSA/Schnorr sig per input | 1 ECDSA per tx | 1 Ed25519 per tx (many instructions/account) | **1 ML-DSA-65 sig per same-key input *set*** |
| Signature size | ~64–72 B | ~65 B | ~64 B | 3.309 B (signer only, once per agg set) |
| Post-quantum signing live in protocol | no | no | no | **yes (ML-DSA-65 primary)** |
| Difficulty adjustment | 2016-block retarget | n/a | n/a (PoS + stake) | ASERT per-block (F68) |
| Finality | probabilistic | economic (~13 min) | optimistic/recency (~seconds class) | probabilistic (chainwork) |

Honest reading: F69 moves Aurelia from "30–40× behind Bitcoin on
tx/block at equal cap" to roughly **Bitcoin-class tx/block count**
(2.960 vs ~2–3k) — but at up to 4× the worst-case serialized bytes per
block, and Bitcoin-class is still ~5 tx/s. Against Ethereum/Solana
throughput Aurelia remains orders behind; its differentiators stay
what F68 established (active PQ signatures, AUTH2 peer identity,
accumulator-witnessed state, ASERT) plus now single-signature
multi-input spends. Storage/bandwidth cost of 16 MiWU worst-case
blocks (~1 TB/yr if every block were maximally full) is the explicit
price of the higher ceiling; compact-block relay (F53) keeps
propagation at 8 B/tx when mempools are warm.

## 4. What F69 did not change / still behind

- **Repeated-key pubkey cost:** every *first* spend from a key still
  carries the 1.952 B public key. A revealed-key cache (omit pubkey
  when the commitment was revealed earlier in history) could remove
  most of that, but it is stateful (reorg/snapshot interplay) and was
  deliberately not bundled into this round.
- **GPU miner:** NOT TESTED — no GPU path exists or was measured here.
- **Security budget in dollars, ecosystem, audit:** unchanged from
  F68 §3 — the honest weak dimensions.
- **Hard limits respected:** no mainnet, no public-testnet
  announcement, no genesis freeze (parameters remain owner-gated),
  no GPG key, no force-push, campaign artifacts untouched.

## 5. Next candidates (not started)

1. Revealed-pubkey omission with a reorg-safe index (next capacity step).
2. Graphene/IBLT block relay beyond BIP152-class compact blocks for
   low-mempool-hit receivers.
3. GPU PoW miner (OpenCL) once a GPU host is available for measurement.
