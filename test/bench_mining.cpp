// F68 benchmark: measured CPU costs on this host (same-build comparisons
// only — see docs/F68_BENCHMARKS.md for conditions and limits).
//   - SHA3-512 header-hash rate (miner inner loop, single thread)
//   - ML-DSA-65 / SLH-DSA / Ed25519 sign+verify latency
// This is a measurement tool, not a test: it prints numbers and exits 0.
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "crypto/hash.h"
#include "crypto/ml_dsa.h"
#include "crypto/signature.h"
#include "crypto/slh_dsa.h"
#include "primitives/block.h"

using namespace aurelia;

static double seconds_since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

int main() {
    ensure_crypto_init();
    // SHA3-512 rate over a 216-byte header-shaped buffer (miner loop).
    {
        Bytes buf(216);
        for (size_t i = 0; i < buf.size(); ++i) buf[i] = static_cast<uint8_t>(i * 31);
        Hash512 h{};
        const int iters = 200000;
        auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < iters; ++i) {
            buf[8] = static_cast<uint8_t>(i);
            buf[9] = static_cast<uint8_t>(i >> 8);
            buf[10] = static_cast<uint8_t>(i >> 16);
            h = sha3_512(buf);
        }
        double s = seconds_since(t0);
        std::printf("sha3_512 rate: %.0f hashes/s (%.2f us/hash, last=%02x)\n",
                    iters / s, s * 1e6 / iters, h[0]);
    }
    const Bytes msg = {'a', 'u', 'r', 'e', 'l', 'i', 'a', '-', 'b', 'e', 'n', 'c', 'h'};
    auto bench_sig = [&](const char* name, SignatureAlgorithm alg, int sign_iters, int verify_iters) {
        auto kp = signature_generate_keypair(alg);
        if (!kp) {
            std::printf("%s: keygen unavailable/failed\n", name);
            return;
        }
        Bytes sig;
        auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < sign_iters; ++i) signature_sign(alg, kp->secret_key, msg, sig);
        double sign_s = seconds_since(t0);
        bool ok = signature_verify(alg, kp->public_key, msg, sig);
        // Verify with a FRESH signature per iteration (distinct message) so
        // the signature_verify cache cannot short-circuit the measurement.
        double verify_s = 0.0;
        for (int i = 0; i < verify_iters; ++i) {
            Bytes m2 = msg;
            m2.push_back(static_cast<uint8_t>(i));
            m2.push_back(static_cast<uint8_t>(i >> 8));
            Bytes s2;
            signature_sign(alg, kp->secret_key, m2, s2);
            auto tv = std::chrono::steady_clock::now();
            signature_verify(alg, kp->public_key, m2, s2);
            verify_s += seconds_since(tv);
        }
        std::printf("%s: sign %.1f us/op (%d iters), verify %.1f us/op (%d iters), sig %zu B, pk %zu B, verify_ok=%d\n",
                    name, sign_s * 1e6 / sign_iters, sign_iters,
                    verify_s * 1e6 / verify_iters, verify_iters,
                    sig.size(), kp->public_key.size(), ok ? 1 : 0);
    };
    bench_sig("ed25519-legacy", SignatureAlgorithm::kEd25519Legacy, 2000, 2000);
    bench_sig("ml-dsa-65", SignatureAlgorithm::kMlDsa65, 200, 200);
    bench_sig("slh-dsa-128s", SignatureAlgorithm::kSlhDsa, 20, 20);
    return 0;
}
