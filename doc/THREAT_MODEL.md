# Threat Model

Status: **Draft**

## Assets

- UTXO ownership and signing keys.
- Consensus validity and total supply.
- Node availability and sync correctness.
- Wallet backup/recovery confidentiality.

## Threats and current posture

| Threat | Current mitigation | Residual risk |
|---|---|---|
| Invalid block accepted | full `validate_block` + tests | needs independent audit |
| Double spend | UTXO view + mempool conflict checks | production DB/undo not implemented |
| Signature forgery | libsodium Ed25519 for regtest; PQ pending | no ML-DSA backend yet |
| Malformed serialization | bounds-checked Reader + fuzz smoke | needs coverage-guided fuzz corpus |
| Coinbase over-issue | subsidy+fee cap | tested |
| Difficulty manipulation | integer retarget + clamps | parameters unbenchmarked |
| Reorg abuse | chainwork selection + per-index UTXO | memory-heavy MVP |
| P2P DoS | not implemented | must be designed before networking |
| Quantum signature break | algorithm registry + PQ plan | Ed25519 legacy still exists in regtest |

## Rules

- No admin key, no premine, no arbitrary freeze.
- Every node must verify independently; explorers/RPC are not consensus.
- Security claims must distinguish implemented, tested, and audited states.
