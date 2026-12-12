#include "mining/miner.h"
#include "script/script.h"

#include <atomic>
#include <climits>
#include <mutex>
#include <thread>

#include "consensus/chainwork.h"
#include "consensus/subsidy.h"
#include "crypto/hash.h"
#include "mining/gpu_miner.h"
#include "primitives/merkle.h"

namespace aurelia {

Transaction make_coinbase(const ConsensusParams& params, uint32_t height,
                          const Bytes& locking_script, uint64_t value) {
    Transaction tx;
    tx.version = kTxVersion1;
    tx.chain_id = params.chain_id;
    TxInput in;
    in.previous = OutPoint::coinbase();
    in.sequence = height;
    in.sig_algorithm = SignatureAlgorithm::kNone;
    in.sig_hash_type = 0;
    tx.inputs.push_back(in);
    TxOutput out;
    out.value = value;
    out.locking_script = locking_script;
    tx.outputs.push_back(out);
    tx.lock_time = 0;
    return tx;
}

Target next_target_for_height(const ConsensusParams& params, const ChainState& chain,
                              uint32_t height) {
    // F68: single source of truth — the miner asks ChainState for the exact
    // target acceptance will demand for the next tip block (ASERT anchor
    // stamps), so miner and verifier can never disagree by construction.
    (void)params;
    (void)height;
    return chain.expected_target_for_height(chain.height() + 1);
}

static uint64_t fees_for_txs(const CoinsView& view, const std::vector<Transaction>& txs) {
    CoinsView simulated = view;
    unsigned __int128 fees = 0;
    for (const auto& tx : txs) {
        unsigned __int128 in_sum = 0;
        unsigned __int128 out_sum = 0;
        // F83: confidential txs pay no plaintext fee; counting their
        // zeroed CT output values would invent phantom fees here and
        // produce blocks consensus rejects (validate_block skips CT fees).
        bool ct_tx = false;
        for (const auto& in : tx.inputs) {
            const Coin* coin = simulated.get(in.previous);
            if (coin) {
                in_sum += coin->value;
                ct_tx = ct_tx || (!coin->locking_script.empty() &&
                                  (coin->locking_script[0] == kScriptVersionConfidential ||
                                   coin->locking_script[0] == kScriptVersionRingCT));
            }
        }
        for (const auto& out : tx.outputs) {
            out_sum += out.value;
            ct_tx = ct_tx || (!out.locking_script.empty() &&
                              (out.locking_script[0] == kScriptVersionConfidential ||
                               out.locking_script[0] == kScriptVersionRingCT));
        }
        if (ct_tx) {
            fees += tx.ct_fee; // F84 explicit CT fee
        } else if (in_sum > out_sum) {
            fees += in_sum - out_sum;
        }
        Hash256 txid = tx.txid();
        for (const auto& in : tx.inputs) simulated.spend(in.previous);
        for (size_t i = 0; i < tx.outputs.size(); ++i) {
            Coin coin;
            coin.value = tx.outputs[i].value;
            coin.locking_script = tx.outputs[i].locking_script;
            coin.height = 0;
            coin.coinbase = false;
            simulated.add(OutPoint{txid, static_cast<uint32_t>(i)}, coin);
        }
    }
    if (fees > UINT64_MAX) return UINT64_MAX;
    return static_cast<uint64_t>(fees);
}

Block create_block(const ConsensusParams& params, const ChainState& chain,
                   const Bytes& coinbase_locking_script, const std::vector<Transaction>& txs,
                   uint64_t timestamp) {
    Block block;
    uint32_t height = chain.height() + 1;
    block.header.version = kBlockVersion1;
    block.header.previous_hash = chain.tip_hash();
    block.header.timestamp = timestamp;
    block.header.target = next_target_for_height(params, chain, height);
    block.header.nonce = 0;

    uint64_t fees = fees_for_txs(chain.utxo(), txs);
    uint64_t subsidy = subsidy_at_height(params, height);
    uint64_t coinbase_value = subsidy;
    if (UINT64_MAX - coinbase_value > fees) coinbase_value += fees;
    else coinbase_value = UINT64_MAX;

    block.transactions.push_back(make_coinbase(params, height, coinbase_locking_script, coinbase_value));
    block.transactions.insert(block.transactions.end(), txs.begin(), txs.end());
    block.header.tx_count = static_cast<uint32_t>(block.transactions.size());

    std::vector<Hash256> txids;
    txids.reserve(block.transactions.size());
    for (const auto& tx : block.transactions) txids.push_back(tx.txid());
    block.header.merkle_root = merkle_root(txids);
    return block;
}

struct PowSearcher::Impl {
    Sha3512Prefix hasher;
};

PowSearcher::~PowSearcher() = default;

PowSearcher::PowSearcher(const BlockHeader& tmpl)
    : header_(tmpl), impl_(std::make_unique<Impl>()) {
    // Canonical header hash input: "AUR-BLOCK-v1" || serialize(header),
    // nonce (u64 LE) at serialized offset 204, tx_count (u32 LE) after it.
    const Bytes ser = tmpl.serialize();
    constexpr size_t kNonceOffset = 4 + 64 + 64 + 8 + 64; // 204
    Bytes prefix;
    const char* domain = "AUR-BLOCK-v1";
    prefix.insert(prefix.end(), domain, domain + 12);
    prefix.insert(prefix.end(), ser.begin(), ser.begin() + kNonceOffset);
    impl_->hasher.reset(prefix.data(), prefix.size());
}

Target share_target_for(const Target& block_target) {
    Target t{};
    for (size_t i = 0; i + 2 < t.size(); ++i) t[i] = block_target[i + 2];
    return t; // t[62], t[63] stay zero
}

bool meets_share_target(const Hash512& hash, const Target& block_target) {
    return compare_target_hash(hash, share_target_for(block_target)) <= 0;
}

bool PowSearcher::try_nonce_with_target(uint64_t nonce, const Target& target) {
    uint8_t suffix[12];
    for (int i = 0; i < 8; ++i) suffix[i] = static_cast<uint8_t>(nonce >> (8 * i));
    const uint32_t tc = header_.tx_count;
    for (int i = 0; i < 4; ++i) suffix[8 + i] = static_cast<uint8_t>(tc >> (8 * i));
    const Hash512 digest = impl_->hasher.digest_with_suffix(suffix, sizeof(suffix));
    return hash_meets_target(digest, target);
}

bool PowSearcher::try_nonce(uint64_t nonce) {
    return try_nonce_with_target(nonce, header_.target);
}

bool mine_block(const ConsensusParams& params, ChainState& chain,
                const Bytes& coinbase_locking_script, const std::vector<Transaction>& txs,
                uint64_t timestamp, uint64_t start_nonce, uint64_t max_tries, Block& out,
                std::string& err) {
    Block block = create_block(params, chain, coinbase_locking_script, txs, timestamp);
    if (max_tries == 0) {
        err = "failed to find nonce within max_tries";
        return false;
    }
    // Parallel nonce search over the same [start_nonce, start_nonce+max_tries)
    // range: workers claim 64-nonce chunks, so total tries never exceed
    // max_tries and any found nonce is a valid PoW solution for this template.
    const unsigned workers = std::max(1u, std::thread::hardware_concurrency());
    std::atomic<uint64_t> next_offset{0};
    std::atomic<bool> found{false};
    std::mutex out_mutex;
    auto worker = [&]() {
        // F69: per-thread fast searcher (prefix absorbed once); a found
        // nonce is re-verified with the canonical BlockHeader::hash()
        // before the block is published, so the fast path can never emit
        // a block the canonical path would reject.
        PowSearcher searcher(block.header);
        while (!found.load(std::memory_order_relaxed)) {
            const uint64_t base = next_offset.fetch_add(64, std::memory_order_relaxed);
            if (base >= max_tries) return;
            const uint64_t span = std::min<uint64_t>(64, max_tries - base);
            for (uint64_t i = 0; i < span; ++i) {
                const uint64_t nonce = start_nonce + base + i;
                if (searcher.try_nonce(nonce)) {
                    Block local = block;
                    local.header.nonce = nonce;
                    if (!hash_meets_target(local.header.hash(), local.header.target)) {
                        continue; // unreachable unless the fast path diverges
                    }
                    std::lock_guard<std::mutex> lock(out_mutex);
                    if (!found.exchange(true)) out = local;
                    return;
                }
                if (found.load(std::memory_order_relaxed)) return;
            }
        }
    };
    std::vector<std::thread> threads;
    threads.reserve(workers + 1);
    for (unsigned t = 0; t < workers; ++t) threads.emplace_back(worker);
    // F71: one GPU worker claiming large nonce chunks through the same
    // atomic counter (ranges stay disjoint from CPU chunks). Probed once
    // per process; silently absent on hosts without a usable GPU.
    if (gpu_miner_available()) {
        threads.emplace_back([&]() {
            constexpr uint64_t kGpuChunk = 1ull << 24;
            while (!found.load(std::memory_order_relaxed)) {
                const uint64_t base = next_offset.fetch_add(kGpuChunk, std::memory_order_relaxed);
                if (base >= max_tries) return;
                const uint64_t span = std::min(kGpuChunk, max_tries - base);
                uint64_t nonce = 0;
                if (gpu_search_range(block.header, start_nonce + base, span, &found, &nonce)) {
                    Block local = block;
                    local.header.nonce = nonce;
                    if (!hash_meets_target(local.header.hash(), local.header.target)) {
                        continue; // unreachable unless the GPU path diverges
                    }
                    std::lock_guard<std::mutex> lock(out_mutex);
                    if (!found.exchange(true)) out = local;
                    return;
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    if (found.load(std::memory_order_relaxed)) return true;
    err = "failed to find nonce within max_tries";
    return false;
}

} // namespace aurelia
