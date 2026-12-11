# 13 — Known limitations

Maintained list: `docs/SECURITY_AUDIT_F64.md` F64-07 (accepted-risk
candidates) + F64-08, and `docs/SECURITY_REVIEW.md` §3.

Headlines (do not re-report as novel findings without new evidence):
TOFU bootstrap window · plaintext identity/wallet at rest (dev grade) ·
P2P plaintext default (AUTH2 still enforced) · RPC needs operator
reverse-proxy for public exposure · canonical height index advisory after
pruning · no IPv6 peerbook entries beyond dual-stack listener · no DNS
seeds · no independent second consensus implementation yet (Python model
only) · no production CA/GPG key yet · fuzz coverage gaps (F64-05).
