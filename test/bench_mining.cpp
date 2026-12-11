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
#include "kernel/chainstate.h"
#include "mining/miner.h"
#include "primitives/block.h"
#include "script/script.h"
#include "wallet/wallet.h"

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
    // Block acceptance throughput (regtest, max target): empty blocks,
    // one 100-transaction ML-DSA block, then 1-tx blocks. Coinbase
    // maturity (100) drives the ordering: mine 205 empties first so
    // coinbases 1..100 are mature for the big block at height 206.
    {
        const ConsensusParams& rp = regtest_params();
        auto wk = create_wallet_key(SignatureAlgorithm::kMlDsa65);
        auto wk2 = create_wallet_key(SignatureAlgorithm::kMlDsa65);
        ChainState chain(rp);
        std::string err;
        if (wk && wk2 && chain.initialize(err)) {
            auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < 205; ++i) {
                Block b = create_block(rp, chain, wk->locking_script, {},
                                       chain.tip().header.timestamp + rp.block_interval_seconds);
                chain.accept_block(b, 0, err);
            }
            double s_empty = seconds_since(t0);
            std::printf("accept empty blocks: %.0f blocks/s (205 blocks in %.2fs)\n",
                        205 / s_empty, s_empty);
            auto make_spend = [&](uint32_t h) {
                const Block* cb = chain.ancestor_at_height(h);
                if (!cb) return Transaction{};
                Coin coin{cb->transactions[0].outputs[0].value,
                          cb->transactions[0].outputs[0].locking_script, h, true};
                Transaction tx;
                tx.version = 1;
                tx.chain_id = rp.chain_id;
                TxInput in;
                in.previous = OutPoint{cb->transactions[0].txid(), 0};
                tx.inputs.push_back(in);
                TxOutput o;
                o.value = coin.value - 1000;
                o.locking_script = wk2->locking_script;
                tx.outputs.push_back(o);
                sign_transaction_input(rp, tx, 0, coin, wk->keypair);
                return tx;
            };
            std::vector<Transaction> many;
            for (uint32_t h = 1; h <= 100; ++h) many.push_back(make_spend(h));
            Block big = create_block(rp, chain, wk->locking_script, many,
                                     chain.tip().header.timestamp + rp.block_interval_seconds);
            t0 = std::chrono::steady_clock::now();
            std::string aerr;
            const bool ok = chain.accept_block(big, 0, aerr);
            double s_big = seconds_since(t0);
            std::printf("accept 100tx(ML-DSA) block: ok=%d %.1f tx/s (%.3fs, %zu txs) %s\n",
                        ok ? 1 : 0, ok ? many.size() / s_big : 0.0, s_big, many.size(),
                        ok ? "" : aerr.c_str());
            std::vector<Transaction> spends;
            for (uint32_t h = 101; h <= 200; ++h) spends.push_back(make_spend(h));
            t0 = std::chrono::steady_clock::now();
            int accepted = 0;
            for (auto& tx : spends) {
                Block b = create_block(rp, chain, wk->locking_script, {tx},
                                       chain.tip().header.timestamp + rp.block_interval_seconds);
                std::string aerr2;
                if (chain.accept_block(b, 0, aerr2)) ++accepted;
            }
            double s_tx = seconds_since(t0);
            std::printf("accept 1tx(ML-DSA) blocks: %d accepted, %.0f blocks/s (%.2fs for %zu)\n",
                        accepted, accepted / s_tx, s_tx, spends.size());
        }
    }
    return 0;
}
