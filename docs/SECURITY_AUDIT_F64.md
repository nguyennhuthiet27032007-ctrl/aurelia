# SECURITY_AUDIT_F64.md — Internal adversarial review register (F64)

**Status: INTERNAL REVIEW FINDINGS.** This register records the F64
pre-audit adversarial review of the Aurelia source at `c1b471c` + F62/F63
scripts. It is **not** an independent audit report, and nothing here claims
Aurelia has been independently audited. Code fixes for F64-01..04 live on
branch `f64-security-remediation` (stacked on `f62-external-validation`,
PR #2 → f62 branch); they are deliberately **not** folded into PR #1
(F62/F63) pending separate review, per F64 §8.

Severity scale: Critical (remote consensus break / fund theft / RCE) ·
High (consensus-rule bypass with network-wide effect) · Medium (local
integrity/availability with user impact) · Low (hardening/robustness) ·
Informational.

Classification: CONFIRMED (reproduced) · POTENTIAL (grounded, not reproduced) ·
FALSE POSITIVE (hypothesis disproven by inspection/test) · FIXED ·
VERIFIED (fix re-tested) · ACCEPTED RISK (known, owner acceptance needed).

---

## F64-01 — Difficulty retarget was miner policy, not a consensus rule

- **Component:** consensus / chainstate (`src/mining/miner.cpp`,
  `src/kernel/chainstate.cpp`, `src/consensus/validation.cpp`)
- **Severity:** High
- **Classification:** CONFIRMED → FIXED → VERIFIED (local; CI on branch)
- **Description:** `next_target_for_height()` (the AUR-DIFF-1 retarget) was
  used only by the miner when *creating* blocks. No acceptance path compared
  a received block's `header.target` against the branch-expected value:
  `validate_block` checked only `target <= pow_limit` and PoW-vs-target, and
  `ChainState` credited chainwork for whatever target the miner chose.
- **Exploit conditions:** any miner, at any height — no special position.
- **Impact:** difficulty adjustment never actually engaged network-wide. A
  miner could mine every block at `pow_limit` forever: blocks arrive as fast
  as that fixed difficulty allows (emission is height-based, so wall-clock
  emission accelerates if miners defect), and the 2016-block retarget — the
  core PoW security parameter — is voluntary. Bounds (why not Critical):
  chainwork per block at `pow_limit` is the minimum possible, so a defecting
  miner cannot overtake a strictly-more-work honest chain per hash; the bug
  removes the difficulty *adjustment*, it does not mint work for free.
- **Reproducibility:** deterministic. Pre-fix, a crafted same-parent block with
  target `max/4` (regtest) was accepted and reorged the tip — the old
  `test_reorg` explicitly encoded this. Boundary case: parent-target block
  carried across a retarget height was likewise accepted.
- **Evidence:** pre-fix grep: `next_target_for_height` referenced only in
  `miner.cpp`; post-fix regression `test_expected_target_enforcement`
  (non-boundary deviation rejected; boundary parent-target rejected;
  correct retarget accepted).
- **Root cause:** retarget implemented in block *production* only; the
  acceptance path never mirrored it.
- **Patch:** `ChainState::expected_target_for(parent, height)` in
  `chainstate.cpp` (branch-relative walk; parent-target fallback when the
  anchor is unindexed after pruning/snapshot, mirroring the miner), enforced
  in `accept_block` before both the fast path and the reorg path:
  `"block target does not match expected difficulty target"`.
  `doc/CONSENSUS.md` validity rule 4 added. Tests that encoded the old
  behavior (`test_deep_reorg`, `test_reorg`, `test_mempool_reorg_restore`)
  were reworked to assert correct consensus behavior (reorg via genuinely
  longer valid chains), not deleted.
- **Regression test:** `test_expected_target_enforcement` + reworked tests;
  full suite local: `checks=3548 failures=0`.
- **Verification:** VERIFIED — local unit suite plus Linux CI run
  48693169800 (both jobs, incl. ASan/UBSan + libFuzzer + TSan) at `3da2175`.

## F64-02 — Wallet load accepted truncated/mismatched secret keys and overflowing algorithm ids

- **Component:** wallet (`src/wallet/store.cpp`, `src/crypto/signature.*`)
- **Severity:** Medium
- **Classification:** CONFIRMED → FIXED → VERIFIED (local)
- **Description:** F61 added exact public-key-size validation at load, but
  the secret key size was never checked, pub/secret pairing was never
  verified, and the `alg=` value was cast from `stoul` to `uint16_t`
  without range check (65538 aliases `kMlDsa65`).
- **Exploit conditions:** corrupt/tampered wallet file (disk damage, faulty
  copy, malicious file handed to a user). Not remotely triggerable.
- **Impact:** wallet loads and `wallet info` succeeds (fields derive from
  the public key), then signing fails at spend time — user discovers an
  apparently-valid wallet cannot spend. For ML-DSA the failure surfaces
  only inside `sign_transaction_input`. No funds move; integrity/UX failure
  with real user-cost potential on a public testnet.
- **Reproducibility:** deterministic with crafted files (regression tests).
- **Root cause:** F61 fixed the pubkey half of the validation only.
- **Patch:** exact secret-key size per algorithm (new
  `signature_secret_key_size`), `alg` range check ≤65535, and a
  sign/verify self-check at load (fixed probe message) binding secret↔pub.
- **Regression test:** extended `test_wallet_store` — truncated secret,
  wrong-pair secret, `alg=65538` all rejected at load.
- **Verification:** VERIFIED locally (`checks=3548`).

## F64-03 — Secret-bearing files created with umask-default permissions on POSIX

- **Component:** wallet store, node identity (`src/wallet/store.cpp`,
  `src/net/net.cpp`)
- **Severity:** Low
- **Classification:** CONFIRMED → FIXED → VERIFIED (code-level; POSIX effect
  exercised in Linux CI environment for wallet path via unit tests)
- **Description:** `save_wallet`/`save_wallet_encrypted` and
  `node_identity_load_or_create` wrote secret material with
  `ofstream` defaults (typically 0644) — readable by any local user.
- **Exploit conditions:** multi-user host; attacker with a low-privilege
  local account.
- **Impact:** plaintext wallet = key theft; identity file = node impersonation
  capability (AUTH2 signatures) until pins rotate.
- **Patch:** owner-only permissions (0600) applied after write on POSIX
  (`std::filesystem::permissions`, mirroring `atomic_file.cpp` pattern);
  Windows ACL inheritance documented. Plaintext *content* grade unchanged —
  see ACCEPTED RISK F64-08.
- **Regression test:** existing wallet round-trip tests pass; permission
  effect is platform-specific and asserted by code path, not unit-counted.
- **Verification:** FIXED; VERIFIED locally for build/tests (POSIX chmod
  path compiled out on Windows — CI Linux job covers compilation).

## F64-04 — HELLO nonce drawn from std::random_device (platform-variable quality)

- **Component:** P2P handshake (`src/main.cpp` `make_hello`)
- **Severity:** Low
- **Classification:** POTENTIAL → FIXED (hardening; not demonstrated exploitable)
- **Description:** AUTH2 replay resistance ultimately rests on both nonces
  being fresh/unpredictable. The local nonce used `std::random_device`,
  whose quality historically varied by stdlib (deterministic seeds on some
  old MinGW builds). The peer's fresh nonce still dominates, so no concrete
  replay was reproduced — hence POTENTIAL, not CONFIRMED.
- **Patch:** nonce from libsodium CSPRNG (`randombytes_buf` after
  `ensure_crypto_init()`), removing stdlib-platform dependence.
- **Regression test:** build + full suite (behavioral identity preserved).
- **Verification:** FIXED (hardening); no regression test can assert RNG
  quality — recorded honestly as such.

## F64-05 — Parser/state-transition fuzz coverage gaps

- **Component:** fuzz harnesses (`fuzz/`)
- **Severity:** Informational
- **Classification:** POTENTIAL (coverage gap; no bug demonstrated)
- **Description:** The libFuzzer/standalone harnesses cover tx/block/SMT/
  manifest/compact/inventory/protocol decoders well. Not fuzzed: the
  file-based wallet parser (`parse_wallet_stream`, istream-based, now
  hardened by F64-02 tests), AUTH2 pubkey/signature message parsing (inline
  in `perform_hello`), RPC request parsing, and the `accept_block` state
  transition itself. No seed corpus is checked into the repo (CI starts
  from an empty corpus dir).
- **Impact:** unknown-unknowns in exactly the parsers a remote peer or a
  malicious wallet file reaches. Mitigations today: exact-size checks,
  try/catch around `SerializeError`, bounded reads (60s deadline, 4 MiB cap).
- **Recommendation (for auditor/owner):** refactor wallet/AUTH2 parsers to
  Bytes-based functions and add them to the harness; check in a seed corpus;
  add a differential `validate_block` fast-path/full-path fuzzer.
- **Verification:** N/A — documented gap. Local standalone smoke after F64
  changes: 200,000 mutation iterations, no crash (parsers unchanged paths).

## F64-06 — Hypotheses checked and cleared (FALSE POSITIVE)

Reviewed with code inspection and existing/new tests; **no issue found**:

- Retarget arithmetic overflow/underflow (`BigUInt::mul_small` __int128
  carry, clamp bounds, span=0 guard) and division-by-zero (zero divisor
  throws; all callers guard) — `chainwork.cpp`, `biguint.cpp`.
- Emission/supply: `__int128` cumulative formula, `C(N)=S` exact,
  subsidy = difference of cumulatives (never negative) — `subsidy.cpp`.
- Signature cache poisoning: key = SHA3-512 over (alg, pubkey, message,
  signature) with length-prefixing; exact-size pre-guard; bounded 8192
  clear-wholesale — `signature.cpp`.
- ML-DSA/SLH-DSA wrappers: exact size checks before backend calls, context
  domain separation — `ml_dsa.cpp`, `slh_dsa.cpp`.
- AUTH2 transcript completeness: domain, chain_id, both versions, both
  nonces, both tips, both genesis hashes, both identity keys — canonical
  nonce-ordered so both sides compute identically — `net.cpp`.
- Framing: magic/version/length/checksum all enforced; payload alloc
  bounded by 4 MiB cap before read; 60s overall recv deadline — `protocol.cpp`,
  `net.cpp`.
- RPC auth bypass: length-gated constant-time compare (`sodium_memcmp`),
  per-class rate buckets → 429, 50-violation ban, 64-handler cap, header
  deadline, digits-only height route — `rpc/server.cpp`.
- Storage atomicity: single WriteBatch for append/snapshot/prune; F58
  RAM/disk rollback on persist failure; manifest checksum verified before
  version dispatch; MMR/SMT adopt-or-rebuild — `blockstorage.cpp`,
  `context.cpp`, `snapshot_manifest.cpp`.
- Genesis/network identity confusion: unknown chain_id/network names
  rejected (never fall back to mainnet); storage stamped per-network.
  (Regression from F63 also re-verified here: `ops/seed-node.env.example`
  is now tracked — see AUDITOR_HANDOFF_F62 F63 note.)

## F64-07 — ACCEPTED RISK candidates (owner acceptance required, not fixed in F64)

| Risk | Posture today | Needed from owner |
|---|---|---|
| TOFU first-connect trust (AUTH2 bootstrap) | `tofu` default; `strict` + out-of-band pins for seeds | Publish seed fingerprints; prefer strict for public seeds |
| Plaintext identity/wallet at rest (dev grade) | Owner-only perms (F64-03); content still plaintext for regtest wallet/identity | OS key protection / encrypted identity before mainnet |
| P2P plaintext by default | AUTH2 always enforced; TLS opt-in pinning available | Decide TLS-required deployment profile for testnet seeds |
| RPC public exposure | TLS+token+rate-limit in node; no reverse-proxy/allowlist in repo | Operator reverse-proxy for public explorer/RPC |
| Canonical height index is advisory (append-order) | Fork-aware semantics documented; prune-aware walks exist | Auditor focus area (checklist item) |
| Sybil/eclipse resistance | Per-IP caps, scoring, peer book, gossip — bounded claims only | Do not market absolute resistance; monitor seed diversity |

## F64-08 — Plaintext regtest wallet mode (by design)

`wallet new` writes plaintext secret hex, explicitly documented regtest-only.
F64-02/F64-03 reduce accidental misuse (load validation, perms) but the mode
itself remains — **ACCEPTED RISK** for dev networks; testnet operators must
use `newenc` (runbook already says so).

---

## Verification summary (F64)

- Local Windows build (release preset): OK.
- Unit suite: **checks=3548 failures=0** (was 3508 at F61; F64 adds
  `test_expected_target_enforcement` and expands wallet/reorg tests).
- Standalone mutation fuzz smoke: 200,000 iterations, no crash.
- Linux CI (libFuzzer 120s + ASan/UBSan + TSan): branch
  `f64-security-remediation` run **48693169800 SUCCESS both jobs**
  (linux-release incl. unit/integration/reproducible-cmp and the F63 ops
  regression step; linux-fuzz-tsan incl. ASan/UBSan unit, libFuzzer,
  TSan unit) at commit `3da2175`.
