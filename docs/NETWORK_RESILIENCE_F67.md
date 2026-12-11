# NETWORK_RESILIENCE_F67.md — Eclipse/Sybil/peer-lifecycle evidence (F67-05)

Labels: VERIFIED (executed test) / TESTED-PASS / PARTIALLY VERIFIED /
NOT TESTED / NEEDS INDEPENDENT AUDIT / OWNER DECISION REQUIRED.
No absolute Sybil/eclipse resistance is claimed anywhere in this document.

## Topology & trust assumptions (explicit)

- Serve nodes learn peers from (a) `AURELIA_SEED_PEERS` env and (b) the
  persisted peer book (`<storage>.peers`, written after successful syncs).
  Startup spawns a sync thread per seed and periodic re-syncs
  (`main.cpp` seed threads ~line 1007). There is no DHT/walk the web
  discovery: **peer view = seeds + book + gossip-learned peers**.
- AUTH2 identities are self-generated ML-DSA-65 keys, TOFU-pinned on first
  use (or strict pre-pin). Identity ≠ mining key; ip-based caps and
  connection scoring bound unauthenticated pressure; identity deny-list
  (`.deny`) bans authenticated misbehaviour persistently.
- Consequence (design): a node whose seed+book view contains *only*
  attacker endpoints will follow the attacker's chain if it is the
  heaviest chain it can see. This is the eclipse threat model; defense is
  seed/book diversity (operator responsibility), not protocol magic.

## Evidence

### Eclipse demonstrable + healable (TESTED-PASS for both halves)
- SIM-B01 (simulator-1): victim seeded only by attacker fork (entry 645)
  adopted attacker tip ≠ canonical (641) — eclipse achieved in bounded
  topology. Honest reseed heal: victim converged to canonical (646) ✓.
- SIM-E01 (combined): same adoption under concurrent garbage/crafted
  pressure, then heal ✓.
- SIM-B04 (long eclipse attempt, simulator-4): victim adopted attacker
  fork (699); heal precondition (canonical outgrows fork) never became
  true within the window because honest growth is throttled by the
  F66-A001 poisoned timestamps (canonical stuck at 696, grow `mine rc=1`
  repeating). Victim correctly refused the *lighter* canonical chain
  (chainwork rule) — behavior verified correct; scenario classified
  PARTIALLY TESTED (precondition unmet due to F66-A001), not a node defect.

### Dual-seed / honest-seed-present resistance (TESTED-PASS)
- SIM-A02 dual-seed rerun (simulator-2): observer seeing both withheld
  branch (663) and canonical (666) stayed canonical — chainwork selection
  works when an honest view exists. Seed-only adoption (simulator-1 A02
  first run) is the same phenomenon as eclipse, not selfish capture.

### Peer persistence recovery (TESTED-PASS)
- SIM-B03: victim learned honest peer via seed, restarted with **no seed
  env** — reconnected via persisted peer book and caught up to canonical
  (digests equal). Recovery without configured seeds works; conversely a
  poisoned book is the persistence-side eclipse vector (mitigation =
  seed diversity + chainwork).

### Partition & reconnect (TESTED-PASS, campaign live)
- Main campaign phase p2p: hard-kill/partition events with heal restarts;
  48 convergence checks OK through the kill window; B/C/D repeatedly
  resynced after restarts (restart counters include heal restarts).
- Reconnect storms (campaign raw churn + HI-P01): nodes stayed responsive;
  one sync-copy timeout from the storm-loaded node C (HI-P01 log) with
  A/B/D digests identical throughout — availability degraded transiently
  under bounded flood, no divergence, no restart required by the node itself.

### Handshake/identity abuse (TESTED-PASS)
- Malformed AUTH2 pubkey/sig (wrong alg, bad sizes, trailing bytes) —
  rejected at parse (exact-size gates, F66 fuzz extraction covered parsers).
- Replay: captured AUTH2 signatures rejected in fresh sessions (campaign +
  HI-P02 ×3 + simulator): transcript binds nonces/tips/genesis/keys.
- Wrong-genesis/wrong-magic hellos rejected pre-AUTH2 (framing/genesis gates).

## Limits (explicit)

- Eclipse resistance = f(seed/book diversity): **NOT TESTED** against a
  determined attacker controlling the victim's network path (ISP-level);
  private-topology results do not transfer automatically.
- Sybil: identities are free; cost is IPs/connections. Bounded tests only;
  large-scale Sybil economics NOT TESTED.
- Peer scoring internals under sustained multi-source abuse: PARTIALLY
  VERIFIED (bounded bursts only).
- Long-term eclipse (days, with canonical growth throttled by F66-A001):
  PARTIALLY TESTED (B04 precondition failure recorded above).

## Owner/auditor items

- Publish seed fingerprints + run strict mode for public seeds (owner infra).
- Header retention below snapshot (F65-01 option B) also hardens eclipse
  recovery (header-first resync across pruned ranges) — same owner decision.
