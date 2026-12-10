#include "consensus/chainwork.h"

#include <algorithm>

namespace aurelia {

BigUInt target_to_biguint(const Target& target) {
    return BigUInt::from_bytes_be(target.data(), target.size());
}

Target biguint_to_target(const BigUInt& value) {
    Target t{};
    Bytes bytes = value.to_bytes_be(t.size());
    if (bytes.size() > t.size()) {
        // Saturate rather than wrap if arithmetic ever exceeds 512 bits.
        t.fill(0xff);
        return t;
    }
    std::copy(bytes.begin(), bytes.end(), t.end() - static_cast<std::ptrdiff_t>(bytes.size()));
    return t;
}

BigUInt work_for_target(const Target& target) {
    BigUInt t = target_to_biguint(target);
    if (t.is_zero()) return BigUInt{};
    BigUInt max = target_to_biguint(max_target());
    return max / t;
}

Target clamp_target(const ConsensusParams& params, const BigUInt& value) {
    if (value.is_zero()) {
        Target t{};
        t.back() = 1;
        return t;
    }
    BigUInt pow_limit = target_to_biguint(params.pow_limit);
    if (value > pow_limit) return params.pow_limit;
    if (!target_is_zero(params.min_target)) {
        BigUInt min_t = target_to_biguint(params.min_target);
        if (value < min_t) return params.min_target;
    }
    return biguint_to_target(value);
}

Target retarget_target(const ConsensusParams& params, const Target& anchor_target,
                       uint64_t anchor_time, uint64_t tip_time) {
    const uint64_t span = static_cast<uint64_t>(params.difficulty_interval_blocks) *
                          params.block_interval_seconds;
    if (span == 0) return anchor_target;

    uint64_t observed = tip_time > anchor_time ? tip_time - anchor_time : 0;
    const uint64_t min_observed = std::max<uint64_t>(1, span / 4);
    const uint64_t max_observed = span * 4;
    observed = std::clamp<uint64_t>(observed, min_observed, max_observed);

    BigUInt anchor = target_to_biguint(anchor_target);
    BigUInt next = anchor.mul_small(observed) / BigUInt(span);
    return clamp_target(params, next);
}

uint64_t median_time_past(const std::vector<uint64_t>& times, size_t count) {
    if (times.empty()) return 0;
    size_t n = std::min(count, times.size());
    std::vector<uint64_t> window(times.end() - static_cast<std::ptrdiff_t>(n), times.end());
    std::sort(window.begin(), window.end());
    return window[window.size() / 2];
}

} // namespace aurelia
