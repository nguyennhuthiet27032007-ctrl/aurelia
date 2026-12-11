# F71_GPU_MINER_REPORT.md — GPU PoW mining (OpenCL), measured on RTX 2050

Branch `f71-gpu-miner`, base `7d5353f` (F70). The owner pointed out
this host has a GPU (F68/F69 docs said "GPU NOT TESTED — no GPU path
exists"). Verified: **NVIDIA GeForce RTX 2050** (compute capability
8.6, 16 SMs, 4 GiB), driver-provided OpenCL runtime. There is no CUDA
toolkit on this machine, so the implementation is OpenCL C compiled
by the driver at first use — no SDK, no link-time dependency.

## 1. Mechanism

- `src/mining/gpu_miner.{h,cpp}` runtime-loads `OpenCL.dll`
  (Windows) and declares the small OpenCL subset it uses itself.
  Non-Windows builds compile a stub (`gpu_miner_available() == false`);
  `AURELIA_GPU=0` disables probing everywhere.
- The SHA3-512 header-hash input is `domain(12) || header(216)`. The
  first 216 bytes are template-constant, so the host absorbs them once
  (3 Keccak blocks) into a 25-lane state. The kernel copies that state
  per work-item, absorbs the final block (nonce || tx_count || SHA3
  padding) and runs **one** Keccak-f1600 permutation per attempt, then
  compares the squeezed digest against the target big-endian with
  early exit.
- `mine_block` gains one GPU worker thread claiming 16M-nonce chunks
  from the same atomic counter as the CPU workers (disjoint ranges),
  aborting between ~8.4M-attempt batches when another worker finds a
  solution. A found nonce is **always re-verified with the canonical
  `BlockHeader::hash()`** before publication, so the GPU path can
  never emit an invalid block — divergence would only lose work.
- Self-checks at first use: host Keccak vs OpenSSL SHA3-512 on six
  message shapes; device search must return a nonce that also meets
  the target under the canonical CPU hash. Any failure → GPU path
  silently disabled, CPU mining proceeds.

## 2. Measured (this host, RTX 2050, bench `aurelia_bench` this build)

| Miner path | Rate |
|---|---|
| CPU canonical `BlockHeader::hash()` loop | 658k H/s/core |
| CPU `PowSearcher` (F69, 1 core) | 3,37M H/s |
| CPU whole machine (16 threads × PowSearcher, F69 arithmetic) | ~54M H/s class |
| **GPU OpenCL (RTX 2050, 1 perm/attempt)** | **265,1 MH/s** |

265 MH/s is ~79× one CPU core and ~5× the whole CPU package, at a
~115 W-class laptop GPU power envelope (~2,3 MH/s/W vs ~52k H/s/W for
the F68 65 W/core CPU scenario — assumption-labelled). At mainnet
initial difficulty (2³² expected hashes) expected time-to-block:
~20 min/core CPU (F68 measured ~80 min at the older rate) →
**~16 s on this one GPU** (arithmetic expectation, not a mined
mainnet block — no such network exists).

The kernel keeps its Keccak state in a private array, which likely
spills to local memory on some lanes; a register-resident rewrite is
future work. The measured number is what it is, with that caveat.

## 3. Comparison vs major coins (mining hardware rows)

- **Bitcoin**: SHA-256 ASICs reached industrial scale a decade ago
  (current machines are TH/s-class each — market facts, not measured
  here). GPU mining for BTC has been obsolete since ~2013. Aurelia's
  SHA3-512 has no commercial ASIC today, so GPU/CPU mining is the
  accessible tier *at launch* — the same window BTC passed through in
  2010–2013. Nothing here claims permanent ASIC resistance; if SHA3
  ASICs appear, that window closes like every other PoW chain's did.
- **Ethereum**: GPU mining (Ethash) was the accessible tier until the
  Merge (2022); RTX-class cards did ~50–100 MH/s on Ethash — different
  algorithm, context only.
- **Solana**: no PoW; validation is stake-based on datacenter CPUs.
- **Aurelia (F71)**: CPU `PowSearcher` 3,4 MH/s/core, GPU 265 MH/s on
  a laptop card, ASIC: none exists. Honest position: mining is
  broadly accessible pre-launch, which suits a testnet/genesis
  distribution story; it is not a moat.

## 4. Evidence

- `aurelia_bench`: GPU line above (50M attempts, all-zero target =
  full scan, found=0 as expected).
- Suite **11.979 checks / 0 failures**; new `test_f71_gpu_miner`
  checks (skipped where no GPU exists, incl. CI): found nonce verifies
  canonically, unreachable target scans clean, abort flag honored,
  sub-range solutions verify.
- Live `integration_smoke.sh` PASS with the GPU-enabled binary
  (CLI miners exercised the GPU worker path).
- Host Keccak and device self-checks run at first GPU use; failure
  falls back to CPU silently.

## 5. Limits / next candidates

- Windows-only today (OpenCL runtime loading via Win32); a Linux
  build would load `libOpenCL.so.1` the same way — small port, not
  done here. CI (Linux) compiles the stub and uses CPU mining.
- Kernel optimization (register-resident state, tuned grid/batch) —
  measured headroom unknown, current rate already dominates CPU.
- Pool protocol (Stratum-style job sharing) for small GPU miners:
  not implemented; solo `mine_block` chunking is what exists.
- Unchanged owner-gated items: genesis freeze, testnet parameters,
  GPG key, independent audit, merges.
