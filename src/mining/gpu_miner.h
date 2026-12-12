#pragma once

#include <atomic>
#include <cstdint>

#include "primitives/block.h"

namespace aurelia {

// F71 GPU PoW search over an OpenCL GPU (runtime-loaded; no SDK or
// link-time dependency). The header prefix (domain + header up to the
// nonce) is absorbed once on the host into a Keccak state; each GPU
// attempt then costs a single Keccak-f1600 permutation (final block
// only). Availability is probed once per process and cached; on hosts
// without a usable GPU (or non-Windows builds) every entry point is a
// no-op fallback and the CPU search path is used unchanged.
// Set AURELIA_GPU=0 to disable probing entirely.
bool gpu_miner_available();

// Display name of the selected device ("" when unavailable).
const char* gpu_miner_device_name();

// Scans [begin, begin+count) for a nonce whose canonical header hash
// meets tmpl.target. Returns true and stores the nonce on success;
// aborts between batches when *abort_flag becomes true.
bool gpu_search_range(const BlockHeader& tmpl, uint64_t begin, uint64_t count,
                      const std::atomic<bool>* abort_flag, uint64_t* found_nonce);

// F81: same scan, but the canonical hash is compared against an
// explicit target (e.g. the pool share target) instead of
// tmpl.target. The hashed prefix still comes from tmpl verbatim, so
// found nonces remain valid for the original header.
bool gpu_search_range_for_target(const BlockHeader& tmpl, const Target& compare_target,
                                 uint64_t begin, uint64_t count,
                                 const std::atomic<bool>* abort_flag,
                                 uint64_t* found_nonce);

} // namespace aurelia
