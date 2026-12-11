# F75_GPU_V2_REPORT.md — GPU kernel variants measured; Linux OpenCL port

Branch `f75-gpu-v2`, base `67491c7` (F74). Three kernel representations
now ship in `src/mining/gpu_miner.cpp`, selected per-driver at first
use with build + canonical self-check gating each:

1. `[reg32]` — 32-bit split-lane kernel: each Keccak lane carried as an
   explicit (lo,hi) `uint` pair, rounds unrolled by macro.
2. `[reg]` — 64-bit register-resident kernel: 25 named scalar lanes.
3. `[array]` — the F71 private-array kernel (fallback).

## Measured (RTX 2050 this host, `aurelia_bench`, 50M-attempt scans)

| Kernel | Rate |
|---|---|
| `[array]` (F71) | 265,1 MH/s |
| `[reg]` 64-bit scalars | 264,8–287,2 MH/s (grid sweep 8k–128k work-items: 251–289, flat) |
| `[reg32]` split-lane | **293,7 MH/s** |

Finding, stated plainly: all three representations land in the same
~265–295 MH/s band. The driver compiler already register-allocates
the array kernel; occupancy/grid tuning is flat (±7% run variance);
the limiter is raw 64-bit integer-op throughput of the consumer GPU
(~4.700 INT64 ops/attempt at ~1,3×10¹² ops/s effective). The split
kernel's first version failed self-check (padding byte placed in the
wrong lane half) and the fallback chain caught it — that machinery
working as designed is part of the evidence. `reg32` is kept first
in candidate order as measured-fastest here, with `reg`/`array` as
automatic fallbacks on drivers where it might fare worse; the choice
is per-process and re-verified against the canonical hash.

What did *not* change: canonical re-verification of found nonces,
CPU fallback, `AURELIA_GPU=0`, `AURELIA_GPU_GRID` tuning knob.

## Linux port

The OpenCL loader abstraction is now platform-split under one
interface: `LoadLibraryA/GetProcAddress` on Windows,
`dlopen("libOpenCL.so.1")/dlsym` on Linux (linking `${CMAKE_DL_LIBS}`
only there). Same kernels, same self-checks, same fallback to CPU
when no ICD/device exists. The Linux build is verified by CI
compile (there is no GPU in CI, so runtime behavior there is the
tested fallback path); Windows runtime behavior is measured above.

## Evidence

- Suite **12.014 checks / 0 failures** (F71 GPU agreement tests run
  against whichever kernel wins selection — here `[reg32]`).
- Live `integration_smoke.sh` PASS.
- Bench lines quoted above from this build on this host.

## Limits / next candidates

- Cross-peer parallel download (F74 §5) — remaining sync item.
- IBLT escalation/bidirectional reconciliation.
- Datacenter GPUs (INT64 at full rate) would shift the ranking;
  candidate order is measured-first here, fixed in source.
- Unchanged owner-gated items: audit, genesis freeze, testnet
  parameters, GPG, merges.
