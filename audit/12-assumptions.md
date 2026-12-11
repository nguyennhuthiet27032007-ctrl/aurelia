# 12 — Security assumptions

Canonical: `docs/AUDITOR_HANDOFF_F62.md` §4 (8 assumptions: SHA3 preimage
resistance, ML-DSA-65 correctness incl. the vendored patch, libsodium/
OpenSSL primitive correctness, LevelDB WriteBatch atomicity on a single
host, system-clock sanity for timestamp rules, TOFU bootstrap weakness,
plaintext identity file protected by OS permissions, no economic security
assumed at testnet hashrate).

Auditor task: challenge each assumption explicitly in your report — either
confirm it is load-bearing-and-justified, or list it as a finding/condition.
Assumptions are claims to be tested, not conclusions.
