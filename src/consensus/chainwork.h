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

uint64_t median_time_past(const std::vector<uint64_t>& times, size_t count);

} // namespace aurelia
