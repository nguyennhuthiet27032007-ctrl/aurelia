#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>

namespace aurelia {

// F79 adaptive sync sizing from measured round-trip time. On loopback /
// LAN (RTT ~0) extra in-flight requests buy nothing and only buffer
// memory; on WAN links the window/worker count should cover the
// bandwidth-delay product. Pure functions so unit tests can pin them.

inline size_t adaptive_pipeline_window(double rtt_ms) {
    if (!(rtt_ms > 0.0)) return 8;
    long w = std::lround(rtt_ms / 10.0) * 4; // 50ms -> 20, 10ms -> 4, 1ms -> 2 (clamped)
    if (w < 2) w = 2;
    if (w > 32) w = 32;
    return static_cast<size_t>(w);
}

inline size_t adaptive_worker_count(double rtt_ms, uint64_t batch_heights) {
    if (batch_heights <= 64) return 1;
    if (!(rtt_ms > 0.0)) return 4;
    long w = std::lround(rtt_ms / 10.0); // 50ms -> 5, 100ms -> 8 (cap), 5ms -> 1
    if (w < 1) w = 1;
    if (w > 8) w = 8;
    return static_cast<size_t>(w);
}

} // namespace aurelia
