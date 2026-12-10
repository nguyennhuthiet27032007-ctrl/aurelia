#include "consensus/subsidy.h"

#include <algorithm>

namespace aurelia {

uint64_t cumulative_issuance(const ConsensusParams& params, uint64_t height) {
    const unsigned __int128 S = params.total_supply_units;
    const unsigned __int128 N = params.emission_blocks;
    if (height == 0) return 0;
    if (height >= static_cast<uint64_t>(N)) return params.total_supply_units;

    const unsigned __int128 h = height;
    const unsigned __int128 numerator = S * h * (2 * N - h + 1);
    const unsigned __int128 denominator = N * (N + 1);
    return static_cast<uint64_t>(numerator / denominator);
}

uint64_t subsidy_at_height(const ConsensusParams& params, uint64_t height) {
    if (height == 0 || height > params.emission_blocks) return 0;
    return cumulative_issuance(params, height) - cumulative_issuance(params, height - 1);
}

uint64_t total_issued_after(const ConsensusParams& params, uint64_t height) {
    return cumulative_issuance(params, std::min<uint64_t>(height, params.emission_blocks));
}

} // namespace aurelia
