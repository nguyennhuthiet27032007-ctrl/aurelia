# THREAT_MODEL_F67.md — Threat model delta (F67)

Base model: `docs/AURELIA_THREAT_MODEL.md` (assets, adversaries, six trust
boundaries, invariants I1–I8, assumptions). This file records only what
F67 changed in the model. **Aurelia has not been independently audited.**

## New/updated threats confirmed or sharpened by F67 evidence

1. **Pruned-anchor divergence (F65-01, confirmed TESTED-FAIL).**
   Boundary: snapshot/prune → difficulty verification. A snapshot-seeded
   node whose retarget anchor is below its snapshot horizon accepts a
   different boundary block than a full node — permanent divergence from
   that boundary until resync from genesis/headers. Threat: *honest*
   nodes partition by prune state, no attacker needed. Mitigation options
   A–E in `docs/CONSENSUS_SECURITY_F67.md` §1 — OWNER DECISION REQUIRED.
2. **Miner-tooling timestamp poisoning (F66-A001, confirmed, fixed on
   branch).** Boundary: operator tooling → consensus acceptance. Honest
   tools produced consensus-invalid blocks at scale and stalled the chain;
   defenses held (consensus rejected), availability did not. Threat class:
   *self-inflicted* chain halt via tooling bugs — testnet operator docs
   must treat miner-tool timestamps as safety-critical.
3. **Seed-only eclipse (confirmed demonstrable, SIM-B01/B04).**
   Boundary: seed/book trust → chain view. A node with only attacker
   seeds follows the attacker's heavier-seen chain; recovery requires an
   honest seed path (reseed or peer-book diversity). Design limitation,
   bounded-topology evidence only.
4. **Snapshot import trust (sharpened).** With the F67 manifest gate,
   tampered/corrupt sidecars are detected at startup; a wholly forged but
   internally consistent storage set remains indistinguishable from honest
   local storage without replay (option D) — operator procedure, documented.

## Updated invariant status

I1 (expected target): holds except the pruned-anchor fallback case (F65-01).
I6 (accumulator integrity): strengthened by F67 startup manifest gate.
New candidate invariant for auditors: **I9 — nodes with different prune
horizons must not diverge at retarget boundaries** (currently VIOLATED by
design fallback; this is precisely the F65-01 decision).

## Adversary model unchanged otherwise

AUTH2 transport identity still never implies data validity (live-proven);
majority/selfish economics remain model-based (F67-04 simplified γ=0
strategy unprofitable at tested shares; optimal strategy NOT VERIFIED).
