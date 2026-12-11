# AURELIA_THREAT_MODEL.md — Consolidated threat model (F66)

Supersedes scattered statements in `doc/THREAT_MODEL.md` (kept as the
short-form spec) with the F64–F66 evidence base. **Aurelia has not been
independently audited.** Internal campaign results are evidence, not proof
of absence of vulnerabilities.

## Assets

1. Consensus integrity (no invalid block/tx accepted; one canonical chain
   per chainwork rule among honest nodes).
2. UTXO set correctness (no creation/destruction outside emission+fees).
3. Wallet keys (spending authority) and node identity keys (AUTH2).
4. Node availability (sync, relay, RPC responsiveness).
5. Durable state (LevelDB + accumulators survive crashes consistently).

## Adversaries

| Actor | Capabilities | Out of scope |
|---|---|---|
| Remote unauthenticated peer | TCP to serve/RPC ports; framing/HELLO garbage | — |
| Authenticated malicious peer | Valid AUTH2 identity (own key, TOFU-pinned); crafted blocks/txs/inventory at full rate | owning victims' keys |
| Malicious miner (minority→majority) | arbitrary block production within PoW; timestamp/target choices within rules | forging signatures |
| Local attacker (shared host) | read files per OS perms; supply crafted wallet/backup files | root/admin on operator machine |
| RPC client | HTTP(S) requests per auth level | valid token unless leaked |
| Supply-chain attacker | build inputs (deps/toolchain) | — (release signing pending owner key) |

## Trust boundaries

1. **Socket → framing:** everything is hostile until magic/version/length/
   checksum pass.
2. **Unauthenticated → AUTH2-authenticated:** identity proven, *data* still
   untrusted (validity is separate). TOFU first-use is the one deliberate
   trust leap; strict mode + out-of-band pins close it for known peers.
3. **Authenticated peer → validation:** transport identity never implies
   block/tx validity (live-proven with crafted modes).
4. **Validation → ChainState → storage:** only fully-valid blocks mutate
   UTXO; persistence is atomic per block; RAM rolls back on write failure.
5. **File → wallet key:** load-time exact-size + pair self-check (F64-02)
   before any signing use.
6. **RPC → chain state:** read-only under mutex; no path to signing.

## Security invariants (auditor: try to break these)

I1. No block with `target != expected(branch,height)` is accepted (F64-01;
    pruned-anchor fallback is the documented exception needing owner
    decision, F65-01).
I2. No tx spends a coin twice on one branch; coinbase ≤ subsidy+fees per
    block; total issued ≤ schedule.
I3. Honest nodes never *persist* a block that fails validation (replay is
    validation-identical).
I4. AUTH2 replay across sessions fails (transcript binds fresh nonces).
I5. Wallet load rejects any file whose secret cannot sign for its public
    key (size + pair check).
I6. Corrupt accumulator/manifest on disk degrades to rebuild-or-refuse,
    never to silent wrong-state acceptance (adopt only on leaf-set match).
I7. RPC never mutates chain state and never reveals key material.
I8. Mempool never exceeds configured caps; invalid txs never relay as valid.

## Assumptions (challenge these)

SHA3 / ML-DSA-65 / SLH-DSA / libsodium / OpenSSL primitive correctness;
LevelDB WriteBatch atomicity on a single host; system clock sanity within
future-bound tolerance; seed-peer diversity is an *operator* responsibility
(eclipse bound); testnet hashrate is economically meaningless (majority
attacks are trivially cheap there — by design for a disposable testnet);
vendored ML-DSA reference + seeded-keygen patch correctness (auditor item).

## Known limitations / accepted risks (owner-acknowledged candidates)

F65-01 snapshot-anchor divergence · TOFU bootstrap window · plaintext
identity/wallet at rest (dev grade, owner-only perms) · P2P plaintext
default (AUTH2 enforced, TLS opt-in) · RPC public exposure needs operator
reverse proxy · canonical height index advisory after pruning · no fee
market / RBF in mempool · CPU-only reference miner.

## Evidence pointers

Internal review: `docs/SECURITY_AUDIT_F64.md`. Upgrade safety:
`docs/CONSENSUS_UPGRADE_REVIEW_F65.md`. Live campaigns:
`docs/F66_FINAL_CAMPAIGN_REPORT.md`, `docs/F66_HIGH_INTENSITY_REPORT.md` (and
their `artifacts/adversarial/` evidence). Historical fixes:
`docs/SECURITY_REVIEW.md`, `audit/14-historical-fixes.md`.
