# F86_SELF_DEFENSE_REPORT.md — attack resistance, safe self-upgrade, repair-proof repair

Branch `main`, on top of the v1.0.0-rc1 prep + F85. Suite
**15.226 checks / 0 failures** locally; CI on `main` after push; the
v1.0.0-rc1 tag is placed on this tree once CI is green.

## Principle

Self-repair must never become the vulnerability: every automatic
repair path is **verify-before-trust and fail-closed**, and every
degradation mode lands on the already-audited reference path
(sequential validation, full replay, previous snapshot). Nothing
repairs by guessing.

## 1. Startup self-repair (manifest)

Previously a snapshot-manifest mismatch (stale sidecar after a crash,
or a swapped snapshot) refused startup outright. Now, with block
bodies retained, startup **discards the snapshot and replays full
history** (warning logged), landing on exactly the replayed state;
with pruned bodies it still fails closed, because no safe replay
exists. The F67-01 protections are preserved in effect — a forged or
stale snapshot is never fed into the chain — but the node heals
instead of bricking. Existing F67 test updated to the new contract
(both tampered-height and unparseable-manifest cases now reopen via
replay at the same tip).

## 2. Doctor repair is reload-verified

`diagnose_storage --repair` writes the snapshot from replay, then
**reloads it and requires byte-level state equality** (UTXO set,
revealed index, key images, tip) before reporting success. On
mismatch it reports failure and the previous snapshot remains the
loader's fallback. Repair never touches block bodies.

## 3. Attack resistance (peer-facing)

Already present and kept: per-IP connection caps (8), global peer
cap (64), 300 s bans after 10 handshake failures, peer scoring with
ban + identity ban on exhaustion, recv deadlines, mempool caps and
fee-under-load policy. F86 closes the remaining gaps found in rescan:

- **Invalid-block spam** now counts toward the IP ban strikes
  (previously disconnect-only, i.e. free reconnect loops).
- **Exception firewalls**: serve peer threads, outbound dial loops
  and poolserve miner threads wrap their bodies in
  `catch (std::exception)` / `catch (...)` that logs, scores the
  peer and drops the connection — untrusted traffic can no longer
  terminate the process via an escaping exception (the F84
  `length_error` crash class).
- Mempool janitor (F85) continuously evicts entries that stopped
  validating (spent inputs/key images), bounding stale-state abuse.

## 4. Safe self-upgrade (`scripts/self_upgrade.sh`)

Explicit-invocation only (never unattended): requires
`AURELIA_SELF_UPGRADE=YES` **and** `--yes`; verifies
`SHA256SUMS.txt` (and GPG signature when a release key is
configured) *before* touching anything; refuses downgrades by
version comparison (`aurelia version`, also newly exposed); backs up
the current binary + runtime DLL; swaps atomically; smoke-tests the
new binary (`version` + `info 1`); on any failure **rolls back
byte-identically**. Storage/data directories are never touched.
Locally verified: corrupt-checksum refusal (binary untouched),
happy-path swap, and broken-candidate rollback restoring the exact
previous hash.

## 5. Evidence

- `test_f86_manifest_self_repair`: snapshot + manifest written,
  manifest bytes corrupted → reopening a `NodeContext` succeeds via
  self-repair replay at the identical tip.
- Updated F67 manifest tests: tampered-height (checksum recomputed)
  and unparseable manifests now reopen healthy via replay.
- Doctor forge/repair and reload-verify covered by F85 tests.
- Live: `aurelia version` → `aurelia 1.0.0-rc1`; self-upgrade
  refusal/swap/rollback exercised against the built `dist/`.
- Full suite 15.226 checks green; CI green on `main` before tagging.

## Addendum — 5-pass source scan (post-rc1)

A five-lens rescan (consensus/crypto correctness, memory/UB, error
handling, concurrency, serialization symmetry) plus 10 consecutive
full-suite runs found and fixed:

1. `key_images_at` on snapshot-seeded nodes could walk header-only
   entries to genesis and drop the snapshot key-image base during
   reorg reconstruction — now stops at the snapshot horizon.
2. Mempool janitor pass had no exception firewall (an escaping
   exception would terminate the node) — now contained, logged,
   retried next cycle. Same wrap applied to the `doctor` CLI path.
3. Remaining candidates were assessed fail-closed (unchecked
   OpenSSL scalar ops can only make proofs/signatures reject, never
   accept) and needed no change.

Verification: 10/10 suite runs green pre-fix (15.226 checks each),
3/3 green after fixes. Released as v1.0.0-rc2 (rc1 tag remains on
dc09987; no history was rewritten).
