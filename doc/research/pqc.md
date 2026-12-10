# PQC Research Notes

Status: **Draft**

## Standards

- FIPS 203: ML-KEM for key establishment (not transaction signatures).
- FIPS 204: ML-DSA for signatures; ML-DSA-65 is the Aurelia primary candidate.
- FIPS 205: SLH-DSA hash-based backup candidate.

## Integration constraints

- ML-DSA-65 signature size ~3.3 KiB makes blocks and IBD larger; capacity planning required.
- Verification cost must be benchmarked on low-end CPUs.
- Side-channel resistance depends on the backend; self-written crypto is forbidden.
- Address and transaction formats must be algorithm-tagged from genesis.

## Open questions

- liboqs vs OpenSSL/provider vs other vetted backend on Windows/Linux/macOS.
- Deterministic test vectors and cross-implementation verification.
- Whether SLH-DSA is worth carrying as a second mandatory option or only a migration target.
