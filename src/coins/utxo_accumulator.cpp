#include "coins/utxo_accumulator.h"

#include <algorithm>
#include <cstring>

namespace aurelia {

namespace {

Hash512 mmr_combine(const Hash512& left, const Hash512& right) {
    Writer w;
    w.bytes("AUR-MMR-NODE-v1", 15);
    w.bytes(left);
    w.bytes(right);
    return sha3_512(w.take());
}

// Segment hash over leaves[lo, hi) by recursive pairing. Sizes are powers of
// two at every recursion level because MMR peaks cover aligned segments.
Hash512 sibling_hash(const std::vector<Hash512>& leaves,
                     const std::map<std::pair<uint32_t, uint64_t>, Hash512>& nodes, size_t lo,
                     size_t hi);

Hash512 segment_hash(const std::vector<Hash512>& leaves, size_t lo, size_t hi) {
    if (hi - lo == 1) return leaves[lo];
    const size_t mid = lo + (hi - lo) / 2;
    return mmr_combine(segment_hash(leaves, lo, mid), segment_hash(leaves, mid, hi));
}

Hash512 sibling_hash(const std::vector<Hash512>& leaves,
                     const std::map<std::pair<uint32_t, uint64_t>, Hash512>& nodes, size_t lo,
                     size_t hi) {
    uint32_t level = 0;
    while ((size_t{1} << level) < hi - lo) ++level;
    const auto it = nodes.find({level, static_cast<uint64_t>(lo)});
    if (it != nodes.end()) return it->second;
    return segment_hash(leaves, lo, hi);
}

} // namespace

void UtxoAccumulator::Mmr::append(Hash512 leaf) {
    const uint64_t leaf_offset = leaves.size();
    leaves.push_back(leaf);
    index_by_leaf[std::string(leaf.begin(), leaf.end())] = static_cast<uint32_t>(leaf_offset);
    Hash512 cur = leaf;
    uint32_t level = 0;
    uint64_t cur_offset = leaf_offset;
    while (!peaks.empty() && peaks.back().level == level) {
        Hash512 left = peaks.back().hash;
        peaks.pop_back();
        cur_offset -= size_t{1} << level; // merged segment starts at the left peak
        cur = mmr_combine(left, cur);
        ++level;
        nodes[{level, cur_offset}] = cur;
    }
    peaks.push_back(Peak{cur, level});
}

Hash512 UtxoAccumulator::Mmr::root(const char* domain) const {
    Writer w;
    w.bytes(domain, std::strlen(domain));
    w.u64(static_cast<uint64_t>(leaves.size()));
    w.compact_size(peaks.size());
    for (const auto& p : peaks) w.bytes(p.hash);
    return sha3_512(w.take());
}

bool UtxoAccumulator::Mmr::proof_for_leaf(uint32_t leaf_index, const Hash512& leaf_hash,
                                          Proof& out) const {
    if (leaf_index >= leaves.size() || leaves[leaf_index] != leaf_hash) return false;
    // Locate the peak covering this leaf: peaks are in descending size
    // order, their leaf ranges partition [0, size) from the left.
    size_t seg_start = 0;
    uint32_t peak_idx = 0;
    size_t seg_lo = 0, seg_hi = 0;
    for (const auto& p : peaks) {
        const size_t seg_size = size_t{1} << p.level;
        if (leaf_index >= seg_start && leaf_index < seg_start + seg_size) {
            seg_lo = seg_start;
            seg_hi = seg_start + seg_size;
            break;
        }
        seg_start += seg_size;
        ++peak_idx;
    }
    if (peak_idx >= peaks.size()) return false;
    out.leaf_index = leaf_index;
    out.leaf_hash = leaf_hash;
    out.total_leaves = leaves.size();
    out.peaks.clear();
    for (const auto& p : peaks) out.peaks.push_back(p.hash);
    out.peak_index = peak_idx;
    out.path.clear();
    // Siblings bottom-up: path[level] is the level-`level` subtree next to
    // the leaf's segment, fetched O(1) from the internal-node store built
    // during appends (falling back to segment recomputation if absent).
    {
        size_t lo = seg_lo, hi = seg_hi;
        size_t idx = leaf_index;
        std::vector<Hash512> top_down;
        while (hi - lo > 1) {
            const size_t mid = lo + (hi - lo) / 2;
            if (idx < mid) {
                top_down.push_back(sibling_hash(leaves, nodes, mid, hi));
                hi = mid;
            } else {
                top_down.push_back(sibling_hash(leaves, nodes, lo, mid));
                lo = mid;
            }
        }
        std::reverse(top_down.begin(), top_down.end());
        out.path = std::move(top_down);
    }
    return true;
}

void UtxoAccumulator::Mmr::truncate(size_t leaf_count) {
    nodes.clear();
    index_by_leaf.clear();
    leaves.resize(leaf_count);
    // Rebuild peaks from scratch over the retained leaves (simple and
    // obviously correct; rollback is rare compared to appends).
    peaks.clear();
    std::vector<Hash512> kept = leaves;
    leaves.clear();
    for (const auto& h : kept) append(h);
}

Hash512 UtxoAccumulator::utxo_leaf_hash(const OutPoint& op, const Coin& coin) {
    Writer w;
    w.bytes("AUR-UTXO-MMR-v1", 15);
    w.bytes(op.txid);
    w.u32(op.index);
    w.u64(coin.value);
    w.compact_size(coin.locking_script.size());
    w.bytes(coin.locking_script);
    w.u32(coin.height);
    w.u8(coin.coinbase ? 1 : 0);
    return sha3_512(w.take());
}

Hash512 UtxoAccumulator::spent_leaf_hash(const OutPoint& op) {
    Writer w;
    w.bytes("AUR-SPENT-MMR-v1", 16);
    w.bytes(op.txid);
    w.u32(op.index);
    return sha3_512(w.take());
}

void UtxoAccumulator::append_utxo(const OutPoint& op, const Coin& coin) {
    utxo_.append(utxo_leaf_hash(op, coin));
}

void UtxoAccumulator::append_spent(const OutPoint& op) {
    spent_.append(spent_leaf_hash(op));
}

Hash512 UtxoAccumulator::utxo_root() const { return utxo_.root("AUR-UTXO-ROOT-v1"); }
Hash512 UtxoAccumulator::spent_root() const { return spent_.root("AUR-SPENT-ROOT-v1"); }

bool UtxoAccumulator::proof_for_utxo(const OutPoint& op, const Coin& coin, Proof& out) const {
    const Hash512 leaf = utxo_leaf_hash(op, coin);
    const auto it = utxo_.index_by_leaf.find(std::string(leaf.begin(), leaf.end()));
    if (it == utxo_.index_by_leaf.end()) return false;
    return utxo_.proof_for_leaf(it->second, leaf, out);
}

bool UtxoAccumulator::proof_for_spent(const OutPoint& op, Proof& out) const {
    const Hash512 leaf = spent_leaf_hash(op);
    const auto it = spent_.index_by_leaf.find(std::string(leaf.begin(), leaf.end()));
    if (it == spent_.index_by_leaf.end()) return false;
    return spent_.proof_for_leaf(it->second, leaf, out);
}

bool UtxoAccumulator::verify_membership(const Hash512& root, const Proof& proof,
                                        bool spent_family) {
    if (proof.peak_index >= proof.peaks.size()) return false;
    Hash512 cur = proof.leaf_hash;
    const uint32_t idx = proof.leaf_index;
    for (size_t level = 0; level < proof.path.size(); ++level) {
        const bool leaf_is_left = ((idx >> level) & 1u) == 0;
        cur = leaf_is_left ? mmr_combine(cur, proof.path[level])
                           : mmr_combine(proof.path[level], cur);
    }
    if (cur != proof.peaks[proof.peak_index]) return false;
    Writer w;
    const char* domain = spent_family ? "AUR-SPENT-ROOT-v1" : "AUR-UTXO-ROOT-v1";
    w.bytes(domain, std::strlen(domain));
    w.u64(proof.total_leaves);
    w.compact_size(proof.peaks.size());
    for (const auto& peak : proof.peaks) w.bytes(peak);
    return sha3_512(w.take()) == root;
}

void UtxoAccumulator::rebuild(const CoinsView& utxo) {
    utxo_ = Mmr{};
    spent_ = Mmr{};
    checkpoints_.clear();
    for (const auto& [op, coin] : utxo.coins()) append_utxo(op, coin);
}

void UtxoAccumulator::checkpoint(uint64_t height) {
    SavedState s;
    s.utxo_peaks = utxo_.peaks;
    s.spent_peaks = spent_.peaks;
    s.utxo_leaves = utxo_.leaves.size();
    s.spent_leaves = spent_.leaves.size();
    checkpoints_[height] = std::move(s);
}

bool UtxoAccumulator::rollback_to_height(uint64_t height) {
    const auto it = checkpoints_.find(height);
    if (it == checkpoints_.end()) return false;
    utxo_.truncate(it->second.utxo_leaves);
    spent_.truncate(it->second.spent_leaves);
    checkpoints_.erase(std::next(it), checkpoints_.end());
    return true;
}

} // namespace aurelia
