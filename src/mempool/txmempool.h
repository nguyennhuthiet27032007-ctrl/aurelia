#pragma once

#include <chrono>
#include <map>
#include <optional>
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
    // Fee-rate summary over currently admitted transactions, valued
    // against the supplied UTXO view (F68). Transactions whose inputs are
    // not all present in the view are counted as skipped, not priced.
    struct FeeStats {
        size_t count = 0;
        size_t skipped_missing_inputs = 0;
        unsigned __int128 total_fees = 0;
        uint64_t min_fee_per_kb = 0;
        uint64_t median_fee_per_kb = 0;
        uint64_t max_fee_per_kb = 0;
    };
    FeeStats fee_stats(const CoinsView& view) const;
    // F68 fee estimation: fee-per-KB rate at which `target_blocks` worth
    // of higher-paying mempool transactions (priced against `view`) would
    // fill `block_budget_bytes` each. Returns 0 for an empty/unpriceable
    // mempool. Policy/observability only.
    uint64_t estimate_fee_per_kb(const CoinsView& view, size_t target_blocks,
                                 size_t block_budget_bytes) const;
    size_t total_bytes() const { return total_bytes_; }
    // F68 anti-flood policy (NOT consensus): when the mempool is nearly
    // full, only transactions paying at least kMinFeePerKbUnderLoad
    // (atomic units per KB) are admitted. Below the load threshold every
    // otherwise-valid transaction is admissible (fee == 0 included), so
    // low-value use on an idle network is unaffected.
    static constexpr size_t kFeeLoadBytes = (kMaxMempoolBytes / 10) * 9;
    static constexpr uint64_t kMinFeePerKbUnderLoad = 10000;
    bool fee_admissible(const Transaction& tx, const CoinsView& view,
                        size_t total_bytes, std::string& err) const;
    // F68 RBF-lite: if every conflicting input belongs to one mempool
    // transaction, return its txid (single-conflict replacement case).
    // Nullopt when there is no conflict or conflicts span multiple txs.
    std::optional<Hash256> find_conflict(const Transaction& tx) const;
    bool add(const Transaction& tx, std::string& err);
    // F68 orphan pool: valid transactions whose inputs are not yet in the
    // chain UTXO set (e.g. chained spends whose parent is mempool-only).
    // Bounded (count + bytes + 1h expiry); promotion to the main pool
    // happens in NodeContext when parents confirm.
    static constexpr size_t kMaxOrphanTransactions = 1000;
    static constexpr size_t kMaxOrphanBytes = 64u * 1024 * 1024;
    bool add_orphan(const Transaction& tx, std::string& err);
    bool remove_orphan(const Hash256& txid);
    std::vector<Transaction> orphans() const;
    size_t orphan_count() const { return tx_orphans_.size(); }
    size_t orphan_bytes() const { return orphan_bytes_; }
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
    std::map<Hash256, Transaction> tx_orphans_;
    std::map<Hash256, std::chrono::steady_clock::time_point> orphan_added_at_;
    size_t orphan_bytes_ = 0;
};

} // namespace aurelia
