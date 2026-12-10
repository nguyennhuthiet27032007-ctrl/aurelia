#include "mempool/txmempool.h"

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
    return removed;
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
    for (const auto& [id, tx] : txs_) {
        if (out.size() >= max_count) break;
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
        out.push_back(tx);
    }
    return out;
}

void TxMempool::clear() {
    txs_.clear();
    spent_.clear();
    added_at_.clear();
    total_bytes_ = 0;
}

} // namespace aurelia
