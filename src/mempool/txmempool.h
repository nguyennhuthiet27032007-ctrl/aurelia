#pragma once

#include <chrono>
#include <map>
#include <set>
#include <vector>

#include "coins/coins.h"
#include "primitives/transaction.h"

namespace aurelia {

// Hard bounds so an untrusted peer cannot grow the mempool without limit.
// These are policy limits, not consensus rules.
inline constexpr size_t kMaxMempoolTransactions = 10000;
inline constexpr size_t kMaxMempoolBytes = 256u * 1024u * 1024u; // 256 MiB

class TxMempool {
public:
    bool add(const Transaction& tx, std::string& err);
    bool remove(const Hash256& txid);
    // Removes entries admitted before `cutoff`; returns how many were removed.
    // Called automatically by add() with a 1-hour age limit.
    size_t purge_expired(std::chrono::steady_clock::time_point cutoff);
    const Transaction* get(const Hash256& txid) const;
    std::vector<Transaction> transactions() const;
    // Txids only (no transaction copies) for inventory announcements.
    std::vector<Hash256> txids() const;
    std::vector<Transaction> select_for_block(const CoinsView& view, size_t max_count) const;
    void clear();
    size_t size() const { return txs_.size(); }
    bool empty() const { return txs_.empty(); }

private:
    static size_t tx_bytes(const Transaction& tx) { return tx.serialize_full().size(); }

    std::map<Hash256, Transaction> txs_;
    std::map<OutPoint, Hash256> spent_;
    std::map<Hash256, std::chrono::steady_clock::time_point> added_at_;
    size_t total_bytes_ = 0;
};

} // namespace aurelia
