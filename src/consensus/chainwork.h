#pragma once

#include <cstdint>
#include <vector>

#include "consensus/biguint.h"
#include "consensus/params.h"

namespace aurelia {

BigUInt target_to_biguint(const Target& target);
Target biguint_to_target(const BigUInt& value);
BigUInt work_for_target(const Target& target);
Target clamp_target(const ConsensusParams& params, const BigUInt& value);

// Deterministic integer retarget (AUR-DIFF-1). observed is clamped to
// [span/4, span*4] before applying target *= observed / span.
Target retarget_target(const ConsensusParams& params, const Target& anchor_target,
                       uint64_t anchor_time, uint64_t tip_time);

// F68 PROTOTYPE (not used by any consensus path): ASERT-style exponential
// anchor adjustment. Computes the target that makes the expected elapsed
// time from the anchor match reality with half-life `halflife_blocks`:
//   exponent_bits = (expected_elapsed - actual_elapsed) / halflife_time
//   target_new    = anchor_target * 2^(-exponent_bits)   (clamped)
Target asert_next_target(const ConsensusParams& params, const Target& anchor_target,
                         uint64_t anchor_time, uint64_t anchor_height, uint64_t tip_time,
                         uint64_t tip_height, uint32_t halflife_blocks);

uint64_t median_time_past(const std::vector<uint64_t>& times, size_t count);

} // namespace aurelia
