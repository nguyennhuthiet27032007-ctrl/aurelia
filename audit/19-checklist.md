# 19 — Auditor checklist

Mandatory items (from `docs/AUDITOR_HANDOFF_F62.md` §5, all still required):

1. Consensus edge cases & retarget boundary (incl. F64-01 enforcement paths).
2. Chainwork & chain selection (ties, reorg, work arithmetic).
3. Deep reorg & validate_block fast-path equivalence (F53 overlay/fast path).
4. AUTH2 transcript binding & TOFU bootstrap.
5. ML-DSA verification & signature cache.
6. Wallet serialization & key validation (F64-02 self-check included).
7. Trust/identity concurrency (F61 mutexes).
8. Snapshot/pruning/MMR/SMT crash consistency (F57/F58 campaigns).
9. P2P parser fuzzing (extend runtime + corpus beyond CI defaults).
10. RPC authentication & resource limits.

Plus F64 additions: expected-target fallback on pruned chains; wallet
alg-overflow/truncation corpus; identity file permissions; HELLO nonce RNG;
checked-in fuzz seed corpus absence (F64-05). Use
`audit/FINDING_TEMPLATE.md` per issue; severity per `SECURITY.md`.
