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

namespace {
// 2^(k/8) * 10000 rounded, k=0..7 (prototype fractional-bit factors).
constexpr uint64_t kPow2Eighth10000[8] = {10000, 10905, 11892, 12968, 14142, 15422, 16818, 18340};

BigUInt shift_left_pow2(BigUInt v, int bits) {
    for (int i = 0; i < bits; ++i) v = v.mul_small(2);
    return v;
}
BigUInt shift_right_pow2(BigUInt v, int bits) {
    for (int i = 0; i < bits; ++i) v = v / BigUInt(2);
    return v;
}
} // namespace

Target asert_next_target(const ConsensusParams& params, const Target& anchor_target,
                         uint64_t anchor_time, uint64_t anchor_height, uint64_t tip_time,
                         uint64_t tip_height, uint32_t halflife_blocks) {
    if (params.block_interval_seconds == 0 || halflife_blocks == 0 ||
        tip_height <= anchor_height) {
        return clamp_target(params, target_to_biguint(anchor_target));
    }
    const __int128 expected = static_cast<__int128>(tip_height - anchor_height) *
                              static_cast<__int128>(params.block_interval_seconds);
    const __int128 actual =
        tip_time > anchor_time ? static_cast<__int128>(tip_time - anchor_time) : 0;
    const __int128 halflife_time =
        static_cast<__int128>(halflife_blocks) * static_cast<__int128>(params.block_interval_seconds);
    __int128 e8_wide = (expected - actual) * 8 / halflife_time;
    if (e8_wide > 512) e8_wide = 512;
    if (e8_wide < -512) e8_wide = -512;
    const long long e8 = static_cast<long long>(e8_wide); // exponent in 1/8 bits, clamped +-64 bits

    BigUInt result = target_to_biguint(anchor_target);
    if (e8 > 0) { // chain ran fast: harder (smaller target)
        const int whole = static_cast<int>(e8 / 8);
        const int frac = static_cast<int>(e8 % 8);
        result = shift_right_pow2(result, whole);
        if (frac) result = result.mul_small(10000) / BigUInt(kPow2Eighth10000[frac]);
    } else if (e8 < 0) { // chain ran slow: easier (larger target)
        const long long ae = -e8;
        const int whole = static_cast<int>(ae / 8);
        const int frac = static_cast<int>(ae % 8);
        if (frac) result = result.mul_small(kPow2Eighth10000[frac]) / BigUInt(10000);
        result = shift_left_pow2(result, whole);
    }
    return clamp_target(params, result);
}

uint64_t median_time_past(const std::vector<uint64_t>& times, size_t count) {
    if (times.empty()) return 0;
    size_t n = std::min(count, times.size());
    std::vector<uint64_t> window(times.end() - static_cast<std::ptrdiff_t>(n), times.end());
    std::sort(window.begin(), window.end());
    return window[window.size() / 2];
}

} // namespace aurelia
