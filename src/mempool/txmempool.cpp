#include "mempool/txmempool.h"

#include <algorithm>

namespace aurelia {

bool TxMempool::add(const Transaction& tx, std::string& err) {
    purge_expired(std::chrono::steady_clock::now() - std::chrono::hours(1));
    if (tx.is_coinbase()) {
        err = "coinbase transactions are not accepted to mempool";
        return false;
    }
    // Basic sanity even for direct callers that skip NodeContext validation:
    // no null/duplicate inputs (the spent_ map would silently overwrite the
    // conflict record for a repeated input).
    {
        std::set<OutPoint> seen;
        for (const auto& in : tx.inputs) {
            if (in.previous.is_null()) {
                err = "mempool transaction has null input";
                return false;
            }
            if (!seen.insert(in.previous).second) {
                err = "mempool transaction has duplicate inputs";
                return false;
            }
        }
    }
    Hash256 txid = tx.txid();
    if (txs_.find(txid) != txs_.end()) {
        err = "transaction already in mempool";
        return false;
    }
    size_t bytes = tx_bytes(tx);
    if (bytes > kMaxMempoolBytes || txs_.size() >= kMaxMempoolTransactions ||
        bytes > kMaxMempoolBytes - total_bytes_) {
        err = "mempool is full";
        return false;
    }
    for (const auto& in : tx.inputs) {
        auto it = spent_.find(in.previous);
        if (it != spent_.end()) {
            err = "mempool conflict: input already spent";
            return false;
        }
    }
    for (const auto& in : tx.inputs) spent_[in.previous] = txid;
    txs_.emplace(txid, tx);
    added_at_[txid] = std::chrono::steady_clock::now();
    total_bytes_ += bytes;
    return true;
}

size_t TxMempool::purge_expired(std::chrono::steady_clock::time_point cutoff) {
    std::vector<Hash256> expired;
    for (const auto& [txid, added_at] : added_at_) {
        if (added_at < cutoff) expired.push_back(txid);
    }
    size_t removed = 0;
    for (const auto& txid : expired) {
        if (remove(txid)) ++removed;
    }
    std::vector<Hash256> orphan_expired;
    for (const auto& [txid, added_at] : orphan_added_at_) {
        if (added_at < cutoff) orphan_expired.push_back(txid);
    }
    for (const auto& txid : orphan_expired) {
        if (remove_orphan(txid)) ++removed;
    }
    return removed;
}

bool TxMempool::add_orphan(const Transaction& tx, std::string& err) {
    purge_expired(std::chrono::steady_clock::now() - std::chrono::hours(1));
    if (tx.is_coinbase()) {
        err = "coinbase transactions are not accepted to mempool";
        return false;
    }
    const Hash256 txid = tx.txid();
    if (txs_.find(txid) != txs_.end() || tx_orphans_.find(txid) != tx_orphans_.end()) {
        err = "transaction already in mempool";
        return false;
    }
    const size_t bytes = tx_bytes(tx);
    // Bounded eviction: drop oldest orphans until the new one fits.
    while (!tx_orphans_.empty() &&
           (tx_orphans_.size() >= kMaxOrphanTransactions || bytes > kMaxOrphanBytes - orphan_bytes_)) {
        auto oldest = tx_orphans_.begin();
        std::chrono::steady_clock::time_point oldest_at = orphan_added_at_.count((*oldest).first)
            ? orphan_added_at_[(*oldest).first]
            : std::chrono::steady_clock::time_point::max();
        for (const auto& [id, at] : orphan_added_at_) {
            if (at < oldest_at) {
                oldest_at = at;
                oldest = tx_orphans_.find(id);
            }
        }
        if (oldest == tx_orphans_.end() || !remove_orphan(oldest->first)) break;
    }
    if (tx_orphans_.size() >= kMaxOrphanTransactions || bytes > kMaxOrphanBytes - orphan_bytes_) {
        err = "orphan pool is full";
        return false;
    }
    tx_orphans_.emplace(txid, tx);
    orphan_added_at_[txid] = std::chrono::steady_clock::now();
    orphan_bytes_ += bytes;
    return true;
}

bool TxMempool::remove_orphan(const Hash256& txid) {
    auto it = tx_orphans_.find(txid);
    if (it == tx_orphans_.end()) return false;
    const size_t bytes = tx_bytes(it->second);
    orphan_bytes_ = bytes <= orphan_bytes_ ? orphan_bytes_ - bytes : 0;
    orphan_added_at_.erase(it->first);
    tx_orphans_.erase(it);
    return true;
}

std::vector<Transaction> TxMempool::orphans() const {
    std::vector<Transaction> out;
    out.reserve(tx_orphans_.size());
    for (const auto& [id, tx] : tx_orphans_) {
        (void)id;
        out.push_back(tx);
    }
    return out;
}

bool TxMempool::remove(const Hash256& txid) {
    auto it = txs_.find(txid);
    if (it == txs_.end()) return false;
    size_t bytes = tx_bytes(it->second);
    total_bytes_ = bytes <= total_bytes_ ? total_bytes_ - bytes : 0;
    for (const auto& in : it->second.inputs) spent_.erase(in.previous);
    added_at_.erase(it->first);
    txs_.erase(it);
    return true;
}

const Transaction* TxMempool::get(const Hash256& txid) const {
    auto it = txs_.find(txid);
    return it == txs_.end() ? nullptr : &it->second;
}

std::vector<Hash256> TxMempool::txids() const {
    std::vector<Hash256> out;
    out.reserve(txs_.size());
    for (const auto& [id, tx] : txs_) out.push_back(id);
    return out;
}

std::vector<Transaction> TxMempool::transactions() const {
    std::vector<Transaction> out;
    out.reserve(txs_.size());
    for (const auto& [id, tx] : txs_) out.push_back(tx);
    return out;
}

std::vector<Transaction> TxMempool::select_for_block(const CoinsView& view, size_t max_count) const {
    std::vector<Transaction> out;
    CoinsView simulated = view;
    std::set<OutPoint> used;
    std::set<Hash256> chosen;
    // F68: multi-pass selection so chained spends are package-mined in the
    // same block regardless of txid map order (single pass could skip a
    // child whose txid sorts before its parent's).
    bool progressed = true;
    while (progressed && out.size() < max_count) {
        progressed = false;
        for (const auto& [id, tx] : txs_) {
            if (out.size() >= max_count) break;
            if (chosen.count(id)) continue;
            bool ok = true;
            for (const auto& in : tx.inputs) {
                if (used.count(in.previous) || !simulated.contains(in.previous)) {
                    ok = false;
                    break;
                }
            }
            if (!ok) continue;
            for (const auto& in : tx.inputs) used.insert(in.previous);
            // Apply without signature re-check; caller must validate before acceptance.
            const Hash256 txid = tx.txid();
            for (const auto& in : tx.inputs) simulated.spend(in.previous);
            for (size_t i = 0; i < tx.outputs.size(); ++i) {
                Coin coin;
                coin.value = tx.outputs[i].value;
                coin.locking_script = tx.outputs[i].locking_script;
                coin.height = 0;
                coin.coinbase = false;
                simulated.add(OutPoint{txid, static_cast<uint32_t>(i)}, coin);
            }
            chosen.insert(id);
            out.push_back(tx);
            progressed = true;
        }
    }
    return out;
}

std::optional<Hash256> TxMempool::find_conflict(const Transaction& tx) const {
    std::optional<Hash256> found;
    for (const auto& in : tx.inputs) {
        auto it = spent_.find(in.previous);
        if (it == spent_.end()) continue;
        if (!found) {
            found = it->second;
        } else if (*found != it->second) {
            return std::nullopt; // conflicts span multiple mempool txs
        }
    }
    return found;
}

bool TxMempool::fee_admissible(const Transaction& tx, const CoinsView& view,
                               size_t total_bytes, std::string& err) const {
    if (total_bytes <= kFeeLoadBytes) return true;
    unsigned __int128 in_sum = 0;
    for (const auto& in : tx.inputs) {
        const Coin* coin = view.get(in.previous);
        if (!coin) return true; // unpriceable here; validation proper rejects it elsewhere
        in_sum += coin->value;
    }
    unsigned __int128 out_sum = 0;
    for (const auto& out : tx.outputs) out_sum += out.value;
    if (out_sum > in_sum) return true; // invalid tx; validation proper rejects it elsewhere
    const unsigned __int128 fee = in_sum - out_sum;
    // F69: fee rates are per weight-KB (block space is priced in weight).
    const size_t w = tx.weight();
    const unsigned __int128 per_kb = w ? fee * 1024 / w : fee;
    if (per_kb < kMinFeePerKbUnderLoad) {
        err = "fee too low under mempool load";
        return false;
    }
    return true;
}

uint64_t TxMempool::estimate_fee_per_kb(const CoinsView& view, size_t target_blocks,
                                        size_t block_budget_bytes) const {
    if (target_blocks == 0 || block_budget_bytes == 0) return 0;
    std::vector<std::pair<uint64_t, size_t>> priced; // (fee_per_kb, serialized size)
    priced.reserve(txs_.size());
    for (const auto& [txid, tx] : txs_) {
        (void)txid;
        unsigned __int128 in_sum = 0;
        bool complete = true;
        for (const auto& in : tx.inputs) {
            const Coin* coin = view.get(in.previous);
            if (!coin) {
                complete = false;
                break;
            }
            in_sum += coin->value;
        }
        if (!complete) continue;
        unsigned __int128 out_sum = 0;
        for (const auto& out : tx.outputs) out_sum += out.value;
        if (out_sum > in_sum) continue;
        const size_t bytes = tx.weight();
        if (!bytes) continue;
        const uint64_t per_kb = static_cast<uint64_t>((in_sum - out_sum) * 1024 / bytes);
        priced.push_back({per_kb, bytes});
    }
    if (priced.empty()) return 0;
    std::sort(priced.begin(), priced.end(),
              [](const auto& a, const auto& b) { return a.first > b.first; });
    const size_t budget = target_blocks * block_budget_bytes;
    size_t accumulated = 0;
    uint64_t estimate = priced.back().first;
    for (const auto& [rate, bytes] : priced) {
        accumulated += bytes;
        estimate = rate;
        if (accumulated >= budget) break;
    }
    return estimate;
}

TxMempool::FeeStats TxMempool::fee_stats(const CoinsView& view) const {
    FeeStats stats;
    std::vector<uint64_t> rates;
    rates.reserve(txs_.size());
    for (const auto& [txid, tx] : txs_) {
        (void)txid;
        unsigned __int128 in_sum = 0;
        bool complete = true;
        for (const auto& in : tx.inputs) {
            const Coin* coin = view.get(in.previous);
            if (!coin) {
                complete = false;
                break;
            }
            in_sum += coin->value;
        }
        if (!complete) {
            ++stats.skipped_missing_inputs;
            continue;
        }
        unsigned __int128 out_sum = 0;
        for (const auto& out : tx.outputs) out_sum += out.value;
        if (out_sum > in_sum) {
            ++stats.skipped_missing_inputs; // cannot arise post-admission validation; count defensively
            continue;
        }
        const unsigned __int128 fee = in_sum - out_sum;
        stats.total_fees += fee;
        const size_t bytes = tx.weight();
        const uint64_t per_kb =
            bytes ? static_cast<uint64_t>(fee * 1024 / bytes) : 0;
        rates.push_back(per_kb);
        ++stats.count;
    }
    if (!rates.empty()) {
        std::sort(rates.begin(), rates.end());
        stats.min_fee_per_kb = rates.front();
        stats.median_fee_per_kb = rates[rates.size() / 2];
        stats.max_fee_per_kb = rates.back();
    }
    return stats;
}

void TxMempool::clear() {
    txs_.clear();
    spent_.clear();
    added_at_.clear();
    total_bytes_ = 0;
    tx_orphans_.clear();
    orphan_added_at_.clear();
    orphan_bytes_ = 0;
}

} // namespace aurelia
