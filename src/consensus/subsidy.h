#pragma once

#include <cstdint>

#include "consensus/params.h"

namespace aurelia {

// Continuous quadratic emission schedule. All arithmetic is integer-only.
// C(h) = floor(S * h * (2N - h + 1) / (N * (N + 1))) for 0 <= h <= N, else S.
uint64_t cumulative_issuance(const ConsensusParams& params, uint64_t height);
uint64_t subsidy_at_height(const ConsensusParams& params, uint64_t height);
uint64_t total_issued_after(const ConsensusParams& params, uint64_t height);

} // namespace aurelia
