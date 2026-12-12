#include "mempool/txmempool.h"

#include "consensus/validation.h"
#include "crypto/ring.h"

#include <algorithm>

namespace aurelia {

namespace {
// F83: confidential txs (script v3) carry no plaintext fee; mempool
// policy treats their fee as 0 instead of deriving phantom fees from
// the zeroed plaintext values of CT coins/outputs.
bool script_is_ct(const Bytes& script) {
    return !script.empty() && (script[0] == 0x03 || script[0] == 0x04); // v3 CT / v4 ring-CT
}
} // namespace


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
    // F72 ancestor-feerate package selection (replaces the F68 multi-pass
    // map-order walk). Each round picks the remaining tx whose package
    // (itself + unselected mempool ancestors) has the highest
    // fee-per-weight, and appends the whole package parent-first. This
    // is the CPFP mechanism: a low-fee parent is pulled in by its
    // high-fee child. Scoring uses at most 128 nearest ancestors per tx
    // (append uses the full closure), bounding deep-chain cost.
    // Signature validity is NOT re-checked here; block validation remains
    // authoritative, exactly as before.
    struct Info {
        unsigned __int128 fee = 0;
        unsigned __int128 pkg_fee = 0;
        size_t weight = 1;
        size_t pkg_weight = 1;
        std::vector<Hash256> parents;    // direct mempool parents, deduped
        std::vector<Hash256> scored_anc; // <=128 nearest ancestors
        bool blocked = false;            // unresolvable input / overspend / blocked ancestor
    };
    constexpr size_t kMaxScoredAncestors = 128;
    std::map<Hash256, Info> info;
    for (const auto& [id, tx] : txs_) {
        Info ni;
        ni.weight = tx.weight() ? tx.weight() : 1;
        unsigned __int128 in_sum = 0;
        unsigned __int128 out_sum = 0;
        bool ok = true;
        std::set<Hash256> parents;
        for (const auto& in : tx.inputs) {
            auto pit = txs_.find(in.previous.txid);
            if (pit != txs_.end()) {
                parents.insert(in.previous.txid);
                if (in.previous.index < pit->second.outputs.size()) {
                    in_sum += pit->second.outputs[in.previous.index].value;
                } else {
                    ok = false;
                }
            } else if (const Coin* c = view.get(in.previous)) {
                in_sum += c->value;
            } else {
                ok = false;
            }
        }
        for (const auto& out : tx.outputs) out_sum += out.value;
        bool ct_tx = false;
        for (const auto& out : tx.outputs) ct_tx = ct_tx || script_is_ct(out.locking_script);
        if (!ct_tx) {
            for (const auto& in : tx.inputs) {
                auto pit0 = txs_.find(in.previous.txid);
                if (pit0 != txs_.end()) {
                    if (in.previous.index < pit0->second.outputs.size()) {
                        ct_tx = script_is_ct(
                            pit0->second.outputs[in.previous.index].locking_script);
                    }
                } else if (const Coin* c = view.get(in.previous)) {
                    ct_tx = script_is_ct(c->locking_script);
                }
                if (ct_tx) break;
            }
        }
        ni.blocked = ct_tx ? !ok : (!ok || out_sum > in_sum);
        ni.fee = ni.blocked ? 0 : (ct_tx ? tx.ct_fee : (in_sum - out_sum));
        ni.parents.assign(parents.begin(), parents.end());
        info.emplace(id, std::move(ni));
    }
    // Kahn topo order; blocked propagation and scored-ancestor lists
    // (parents processed before children).
    std::map<Hash256, size_t> indeg;
    std::map<Hash256, std::vector<Hash256>> children;
    for (const auto& [id, ni] : info) {
        indeg[id] = ni.parents.size();
        for (const Hash256& p : ni.parents) children[p].push_back(id);
    }
    std::set<Hash256> ready;
    for (const auto& [id, d] : indeg) {
        if (d == 0) ready.insert(id);
    }
    while (!ready.empty()) {
        const Hash256 cur = *ready.begin();
        ready.erase(ready.begin());
        Info& ni = info[cur];
        {
            std::set<Hash256> seen;
            std::vector<Hash256> anc;
            for (const Hash256& p : ni.parents) {
                if (anc.size() >= kMaxScoredAncestors) break;
                if (seen.insert(p).second) anc.push_back(p);
                for (const Hash256& a : info[p].scored_anc) {
                    if (anc.size() >= kMaxScoredAncestors) break;
                    if (seen.insert(a).second) anc.push_back(a);
                }
            }
            ni.scored_anc = std::move(anc);
        }
        if (!ni.blocked) {
            for (const Hash256& p : ni.parents) {
                if (info[p].blocked) {
                    ni.blocked = true;
                    break;
                }
            }
        }
        ni.pkg_fee = ni.fee;
        ni.pkg_weight = ni.weight;
        for (const Hash256& a : ni.scored_anc) {
            ni.pkg_fee += info[a].fee;
            ni.pkg_weight += info[a].weight;
        }
        for (const Hash256& ch : children[cur]) {
            if (--indeg[ch] == 0) ready.insert(ch);
        }
    }
    for (auto& [id, ni] : info) {
        if (indeg[id] > 0) ni.blocked = true; // in/behind a dependency cycle
    }
    auto better = [&](const Hash256& a, const Hash256& b) {
        const Info& A = info.at(a);
        const Info& B = info.at(b);
        const unsigned __int128 lhs = A.pkg_fee * B.pkg_weight;
        const unsigned __int128 rhs = B.pkg_fee * A.pkg_weight;
        if (lhs != rhs) return lhs > rhs;
        if (A.pkg_fee != B.pkg_fee) return A.pkg_fee > B.pkg_fee;
        return a < b;
    };
    std::vector<Transaction> out;
    std::set<Hash256> selected;
    std::set<Hash256> remaining;
    for (const auto& [id, ni] : info) {
        if (!ni.blocked) remaining.insert(id);
    }
    while (out.size() < max_count && !remaining.empty()) {
        Hash256 best;
        bool have = false;
        for (const Hash256& id : remaining) {
            if (!have || better(id, best)) {
                best = id;
                have = true;
            }
        }
        // Full ancestor closure of `best`, parents first (iterative DFS).
        std::vector<Hash256> pkg;
        {
            std::set<Hash256> seen;
            std::vector<std::pair<Hash256, bool>> stack;
            stack.emplace_back(best, false);
            while (!stack.empty()) {
                auto [cur, expanded] = stack.back();
                stack.pop_back();
                if (selected.count(cur)) continue;
                if (expanded) {
                    pkg.push_back(cur);
                    continue;
                }
                if (!seen.insert(cur).second) continue;
                stack.emplace_back(cur, true);
                for (const Hash256& p : info[cur].parents) {
                    if (!selected.count(p)) stack.emplace_back(p, false);
                }
            }
        }
        bool pkg_blocked = false;
        for (const Hash256& x : pkg) {
            if (info[x].blocked) {
                pkg_blocked = true;
                break;
            }
        }
        // Packages are atomic: never split one (a child without its
        // parent would not validate), and never mine a blocked package.
        if (pkg_blocked || out.size() + pkg.size() > max_count) {
            remaining.erase(best);
            continue;
        }
        const std::set<Hash256> pkgset(pkg.begin(), pkg.end());
        for (const Hash256& id : pkg) {
            out.push_back(txs_.at(id));
            selected.insert(id);
            remaining.erase(id);
        }
        for (const Hash256& id : remaining) {
            Info& ni = info[id];
            for (const Hash256& a : ni.scored_anc) {
                if (pkgset.count(a)) {
                    ni.pkg_fee -= info[a].fee;
                    ni.pkg_weight -= info[a].weight;
                }
            }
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

size_t TxMempool::revalidate(const ConsensusParams& params, const CoinsView& tip_view,
                               uint32_t spend_height, const RevealedKeys* revealed,
                               const std::set<Bytes>* spent_key_images) {
    CoinsView simulated = tip_view;
    std::set<Bytes> running_images =
        spent_key_images ? *spent_key_images : std::set<Bytes>{};
    std::set<Hash256> remaining;
    for (const auto& [id, tx] : txs_) remaining.insert(id);
    size_t evicted = 0;
    // Multi-pass: a chained child may be visited before its parent in
    // map order; retry until a full pass makes no progress, then evict
    // whatever is left (its inputs can never validate this round).
    bool progress = true;
    while (progress && !remaining.empty()) {
        progress = false;
        for (auto it = remaining.begin(); it != remaining.end();) {
            const Transaction* txp = get(*it);
            if (!txp) {
                it = remaining.erase(it);
                continue;
            }
            Transaction tx = *txp;
            std::string err;
            std::set<Bytes> tx_images;
            if (!validate_transaction(params, tx, simulated, spend_height, err, revealed,
                                      &running_images)) {
                ++it;
                continue;
            }
            for (const auto& in : tx.inputs) {
                if (in.sig_hash_type != kSigHashRing) continue;
                RingProofInfo proof;
                if (parse_ring_proof(in.signature, proof)) {
                    running_images.insert(proof.key_image);
                }
            }
            apply_transaction(simulated, tx, spend_height);
            it = remaining.erase(it);
            progress = true;
        }
    }
    for (const auto& txid : remaining) {
        if (remove(txid)) ++evicted;
    }
    return evicted;
}

bool TxMempool::fee_admissible(const Transaction& tx, const CoinsView& view,
                               size_t total_bytes, std::string& err) const {
    const bool load_rule = total_bytes > kFeeLoadBytes;
    if (!load_rule && base_fee_per_kb_ == 0) return true;
    // F84: confidential txs price by their explicit ct_fee.
    for (const auto& out : tx.outputs) {
        if (script_is_ct(out.locking_script)) {
            const size_t w = tx.weight();
            const unsigned __int128 per_kb =
                w ? static_cast<unsigned __int128>(tx.ct_fee) * 1024 / w : tx.ct_fee;
            if (base_fee_per_kb_ > 0 && per_kb < base_fee_per_kb_) {
                err = "fee below current base fee";
                return false;
            }
            if (load_rule && per_kb < kMinFeePerKbUnderLoad) {
                err = "fee too low under mempool load";
                return false;
            }
            return true;
        }
    }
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
    // F72 dynamic base fee floor (policy only).
    if (base_fee_per_kb_ > 0 && per_kb < base_fee_per_kb_) {
        err = "fee below current base fee";
        return false;
    }
    if (load_rule && per_kb < kMinFeePerKbUnderLoad) {
        err = "fee too low under mempool load";
        return false;
    }
    return true;
}

void TxMempool::on_block_connected(size_t weight_used, size_t weight_max) {
    if (weight_max == 0) return;
    const size_t target = weight_max / 2;
    if (weight_used > target) {
        if (base_fee_per_kb_ == 0) {
            base_fee_per_kb_ = kMinFeePerKbUnderLoad; // seed on first sustained fullness
            return;
        }
        const size_t over = weight_used - target;
        uint64_t delta =
            static_cast<uint64_t>((unsigned __int128)base_fee_per_kb_ * over / target / 8);
        const uint64_t cap = base_fee_per_kb_ / 8 + 1; // max +12.5% per block
        if (delta == 0) delta = 1;
        if (delta > cap) delta = cap;
        base_fee_per_kb_ += delta;
    } else if (weight_used < target && base_fee_per_kb_ > 0) {
        const size_t under = target - weight_used;
        uint64_t delta =
            static_cast<uint64_t>((unsigned __int128)base_fee_per_kb_ * under / target / 8);
        const uint64_t cap = base_fee_per_kb_ / 8 + 1; // max -12.5% per block
        if (delta == 0) delta = 1;
        if (delta > cap) delta = cap;
        base_fee_per_kb_ = delta >= base_fee_per_kb_ ? 0 : base_fee_per_kb_ - delta;
    }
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
    if (priced.empty()) return base_fee_per_kb_; // F72: estimator never below base fee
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
    return estimate < base_fee_per_kb_ ? base_fee_per_kb_ : estimate;
}

TxMempool::FeeStats TxMempool::fee_stats(const CoinsView& view) const {
    FeeStats stats;
    stats.base_fee_per_kb = base_fee_per_kb_;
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
