// F68 benchmark: measured CPU costs on this host (same-build comparisons
// only — see docs/F68_BENCHMARKS.md for conditions and limits).
//   - SHA3-512 header-hash rate (miner inner loop, single thread)
//   - ML-DSA-65 / SLH-DSA / Ed25519 sign+verify latency
// This is a measurement tool, not a test: it prints numbers and exits 0.
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "consensus/validation.h"
#include "crypto/hash.h"
#include "crypto/ml_dsa.h"
#include "crypto/signature.h"
#include "crypto/slh_dsa.h"
#include "kernel/chainstate.h"
#include "mining/gpu_miner.h"
#include "net/iblt.h"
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
    // F69 PoW rates, same host/build: canonical BlockHeader::hash() loop
    // (serialize + fresh EVP ctx per hash, the pre-F69 miner inner loop)
    // vs PowSearcher (prefix absorbed once, suffix-only per attempt).
    {
        BlockHeader h;
        h.version = kBlockVersion1;
        h.previous_hash.fill(0x11);
        h.merkle_root.fill(0x22);
        h.timestamp = 1735689600ULL;
        h.target = max_target();
        h.tx_count = 1;
        const int iters = 200000;
        auto t0 = std::chrono::steady_clock::now();
        volatile uint8_t sink = 0;
        for (int i = 0; i < iters; ++i) {
            h.nonce = static_cast<uint64_t>(i);
            sink ^= h.hash()[0];
        }
        double s_canon = seconds_since(t0);
        std::printf("pow canonical BlockHeader::hash(): %.0f hashes/s (%.2f us/hash)\n",
                    iters / s_canon, s_canon * 1e6 / iters);
        PowSearcher ps(h);
        t0 = std::chrono::steady_clock::now();
        uint64_t hits = 0;
        for (int i = 0; i < iters; ++i) {
            if (ps.try_nonce(static_cast<uint64_t>(i))) ++hits;
        }
        double s_fast = seconds_since(t0);
        std::printf("pow PowSearcher (F69): %.0f hashes/s (%.2f us/hash, hits=%llu)\n",
                    iters / s_fast, s_fast * 1e6 / iters,
                    static_cast<unsigned long long>(hits));
    }
    // F71 GPU PoW rate: unreachable (all-zero) target forces a full scan.
    if (gpu_miner_available()) {
        BlockHeader gh;
        gh.version = kBlockVersion1;
        gh.previous_hash.fill(0x11);
        gh.merkle_root.fill(0x22);
        gh.timestamp = 1735689600ULL;
        gh.target.fill(0x00);
        gh.tx_count = 1;
        const uint64_t attempts = 50000000ull;
        uint64_t found_nonce = 0;
        auto t0 = std::chrono::steady_clock::now();
        const bool found = gpu_search_range(gh, 0, attempts, nullptr, &found_nonce);
        double s = seconds_since(t0);
        std::printf("pow GPU OpenCL (%s): %.0f hashes/s (%.1f MH/s) over %llu attempts, found=%d\n",
                    gpu_miner_device_name(), attempts / s, attempts / s / 1e6,
                    static_cast<unsigned long long>(attempts), found ? 1 : 0);
    } else {
        std::printf("pow GPU OpenCL: unavailable on this host\n");
    }
    // F73 IBLT sketch vs inventory bytes (simulated mempool sets with
    // deterministic ids; decode success measured, not assumed).
    {
        auto mkid = [](uint64_t s) {
            Hash256 id;
            uint64_t x = s;
            for (int i = 0; i < 4; ++i) {
                x += 0x9e3779b97f4a7c15ULL;
                uint64_t z = x;
                z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
                z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
                z ^= z >> 31;
                std::memcpy(id.data() + i * 8, &z, 8);
            }
            return id;
        };
        const size_t n_resp = 10000;
        std::vector<Hash256> resp;
        for (uint64_t i = 0; i < n_resp; ++i) resp.push_back(mkid(i));
        const double fracs[] = {0.0, 0.001, 0.01, 0.1, 0.5};
        for (double frac : fracs) {
            const size_t diff = static_cast<size_t>(n_resp * frac);
            std::vector<Hash256> req;
            for (uint64_t i = 0; i + diff < n_resp; ++i) req.push_back(mkid(i));
            for (uint64_t i = 0; i < diff; ++i) req.push_back(mkid(900000 + i));
            // F76: simulate the wire policy — first attempt at heuristic
            // sizing, one escalated retry (iblt_next_cells) on failure.
            size_t cells = iblt_cells_for(n_resp, req.size());
            size_t sketch_bytes = 0;
            size_t recovered = 0;
            bool ok = false;
            int attempts = 0;
            auto t0 = std::chrono::steady_clock::now();
            for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
                IbltSketch sk = iblt_build(resp, cells);
                sketch_bytes += cells * 42 + 8;
                ++attempts;
                iblt_subtract(sk, req);
                std::vector<Hash256> rec;
                ok = iblt_decode(sk, rec);
                recovered = rec.size();
                if (!ok) {
                    const size_t nx = iblt_next_cells(cells, req.size());
                    if (!nx) break;
                    cells = nx;
                }
            }
            const double ms = seconds_since(t0) * 1e3;
            const size_t inv_capped = 32 * std::min(n_resp, size_t{2000}); // current wire cap
            const size_t inv_full = 32 * n_resp;
            std::printf("iblt N=%zu diff=%zu (%.1f%%): cells=%zu sketch=%zuB attempts=%d decode=%d recovered=%zu inv_capped=%zuB inv_full=%zuB (%.2f ms)\n",
                        n_resp, diff, frac * 100.0, cells, sketch_bytes, attempts, ok ? 1 : 0,
                        recovered, inv_capped, inv_full, ms);
        }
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
            // F69 aggregate consolidation bench: 20 mature coinbases ->
            // one output, signed once (agg) vs per-input (twin).
            {
                Transaction agg;
                agg.version = 1;
                agg.chain_id = rp.chain_id;
                std::vector<Coin> coins;
                uint64_t total = 0;
                for (uint32_t h = 1; h <= 20; ++h) {
                    const Block* cb = chain.ancestor_at_height(h);
                    Coin coin{cb->transactions[0].outputs[0].value,
                              cb->transactions[0].outputs[0].locking_script, h, true};
                    coins.push_back(coin);
                    total += coin.value;
                    TxInput in;
                    in.previous = OutPoint{cb->transactions[0].txid(), 0};
                    agg.inputs.push_back(in);
                }
                TxOutput out;
                out.value = total - 1000;
                out.locking_script = wk2->locking_script;
                agg.outputs.push_back(out);
                auto ta = std::chrono::steady_clock::now();
                const bool ok1 = sign_transaction_aggregate(rp, agg, coins, wk->keypair);
                const double sign_agg_ms = seconds_since(ta) * 1e3;
                Transaction twin = agg;
                for (auto& in : twin.inputs) {
                    in.signature.clear();
                    in.public_key.clear();
                    in.sig_algorithm = SignatureAlgorithm::kNone;
                    in.sig_hash_type = kSigHashAll;
                }
                ta = std::chrono::steady_clock::now();
                bool ok2 = true;
                for (size_t i = 0; i < coins.size(); ++i) {
                    ok2 = sign_transaction_input(rp, twin, i, coins[i], wk->keypair) && ok2;
                }
                const double sign_twin_ms = seconds_since(ta) * 1e3;
                std::string verr;
                ta = std::chrono::steady_clock::now();
                const bool v1 = validate_transaction(rp, agg, chain.utxo(), chain.height() + 1, verr);
                const double val_agg_ms = seconds_since(ta) * 1e3;
                ta = std::chrono::steady_clock::now();
                const bool v2 = validate_transaction(rp, twin, chain.utxo(), chain.height() + 1, verr);
                const double val_twin_ms = seconds_since(ta) * 1e3;
                std::printf("agg20: sign agg=%.2fms twin=%.2fms ok=%d/%d | validate agg=%.2fms twin=%.2fms ok=%d/%d %s\n",
                            sign_agg_ms, sign_twin_ms, ok1 ? 1 : 0, ok2 ? 1 : 0,
                            val_agg_ms, val_twin_ms, v1 ? 1 : 0, v2 ? 1 : 0, verr.c_str());
                std::printf("agg20 sizes: agg ser=%zu weight=%zu | twin ser=%zu weight=%zu\n",
                            agg.serialized_size(), agg.weight(), twin.serialized_size(),
                            twin.weight());
                // Capacity arithmetic for a typical 1-input ML-DSA spend.
                Transaction one;
                one.version = 1;
                one.chain_id = rp.chain_id;
                TxInput in0;
                in0.previous = OutPoint{chain.ancestor_at_height(1)->transactions[0].txid(), 0};
                one.inputs.push_back(in0);
                TxOutput o1;
                o1.value = coins[0].value - 1000;
                o1.locking_script = wk2->locking_script;
                one.outputs.push_back(o1);
                sign_transaction_input(rp, one, 0, coins[0], wk->keypair);
                std::printf("capacity 1-input spend: ser=%zu weight=%zu | txs/block old(4MiB bytes)=%zu new(16MiWU)=%zu\n",
                            one.serialized_size(), one.weight(),
                            (4u * 1024 * 1024) / one.serialized_size(),
                            (16u * 1024 * 1024) / one.weight());
                // F70 end-to-end on a fresh regtest chain: first spend
                // reveals wk's key, second spend omits the pubkey.
                {
                    ChainState rc(rp);
                    std::string rerr;
                    if (rc.initialize(rerr)) {
                        for (int i = 0; i < 205; ++i) {
                            Block b = create_block(
                                rp, rc, wk->locking_script, {},
                                rc.tip().header.timestamp + rp.block_interval_seconds);
                            rc.accept_block(b, 0, rerr);
                        }
                        auto coin_at = [&](uint32_t h) {
                            const Block* cb = rc.ancestor_at_height(h);
                            return Coin{cb->transactions[0].outputs[0].value,
                                        cb->transactions[0].outputs[0].locking_script, h, true};
                        };
                        auto spend_at = [&](uint32_t h) {
                            const Block* cb = rc.ancestor_at_height(h);
                            Transaction tx;
                            tx.version = 1;
                            tx.chain_id = rp.chain_id;
                            TxInput in;
                            in.previous = OutPoint{cb->transactions[0].txid(), 0};
                            tx.inputs.push_back(in);
                            TxOutput o;
                            o.value = coin_at(h).value - 1000;
                            o.locking_script = wk2->locking_script;
                            tx.outputs.push_back(o);
                            return tx;
                        };
                        Transaction s1 = spend_at(1);
                        sign_transaction_input(rp, s1, 0, coin_at(1), wk->keypair);
                        Block b1 = create_block(rp, rc, wk->locking_script, {s1},
                                                rc.tip().header.timestamp +
                                                    rp.block_interval_seconds);
                        const bool ok1 = rc.accept_block(b1, 0, rerr);
                        Transaction s2 = spend_at(2);
                        sign_transaction_input(rp, s2, 0, coin_at(2), wk->keypair,
                                               &rc.revealed_keys());
                        const bool v2 = validate_transaction(rp, s2, rc.utxo(), rc.height() + 1,
                                                             rerr, &rc.revealed_keys());
                        std::printf("revealed-key (F70): first_accept=%d omit_validate=%d pubkey_empty=%d | omit ser=%zu weight=%zu txs/block@16MiWU=%zu | normal ser=%zu weight=%zu\n",
                                    ok1 ? 1 : 0, v2 ? 1 : 0,
                                    s2.inputs[0].public_key.empty() ? 1 : 0,
                                    s2.serialized_size(), s2.weight(),
                                    (16u * 1024 * 1024) / s2.weight(), s1.serialized_size(),
                                    s1.weight());
                    }
                }
            }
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
