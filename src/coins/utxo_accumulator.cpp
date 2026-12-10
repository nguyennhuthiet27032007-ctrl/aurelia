#include "coins/utxo_accumulator.h"

#include <algorithm>
#include <cstring>
#include <openssl/evp.h>
#include <filesystem>
#include <fstream>

namespace aurelia {

namespace {

Hash512 mmr_combine(const Hash512& left, const Hash512& right) {
    alignas(8) unsigned char buf[15 + 64 + 64];
    std::memcpy(buf, "AUR-MMR-NODE-v1", 15);
    std::memcpy(buf + 15, left.data(), 64);
    std::memcpy(buf + 79, right.data(), 64);
    Hash512 out{};
    size_t got = 0;
    if (EVP_Q_digest(nullptr, "SHA3-512", nullptr, buf, sizeof(buf), out.data(), &got) != 1 ||
        got != out.size()) {
        std::abort();
    }
    return out;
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
                     const std::unordered_map<uint64_t, Hash512>& nodes, size_t lo, size_t hi) {
    uint32_t level = 0;
    while ((size_t{1} << level) < hi - lo) ++level;
    const uint64_t key = (static_cast<uint64_t>(level) << 56) | static_cast<uint64_t>(lo);
    const auto it = nodes.find(key);
    if (it != nodes.end()) return it->second;
    return segment_hash(leaves, lo, hi);
}

} // namespace

void UtxoAccumulator::Mmr::append(Hash512 leaf) {
    const uint64_t leaf_offset = leaves.size();
    leaves.push_back(leaf);
    index_by_leaf[leaf] = static_cast<uint32_t>(leaf_offset);
    Hash512 cur = leaf;
    uint32_t level = 0;
    uint64_t cur_offset = leaf_offset;
    while (!peaks.empty() && peaks.back().level == level) {
        Hash512 left = peaks.back().hash;
        peaks.pop_back();
        cur_offset -= size_t{1} << level; // merged segment starts at the left peak
        cur = mmr_combine(left, cur);
        ++level;
        nodes[(static_cast<uint64_t>(level) << 56) | cur_offset] = cur;
    }
    peaks.push_back(Peak{cur, level});
}

void UtxoAccumulator::Mmr::bulk_load(std::vector<Hash512> leaves_in) {
    leaves = std::move(leaves_in);
    peaks.clear();
    nodes.clear();
    index_by_leaf.clear();
    index_by_leaf.reserve(leaves.size() * 2);
    for (size_t i = 0; i < leaves.size(); ++i) {
        index_by_leaf[leaves[i]] = static_cast<uint32_t>(i);
    }
    // Recursive segment builder: registers every internal node once.
    struct Builder {
        const std::vector<Hash512>& leaves;
        std::unordered_map<uint64_t, Hash512>& nodes;
        Hash512 build(size_t lo, size_t hi, uint32_t level) {
            if (hi - lo == 1) return leaves[lo];
            const size_t mid = lo + (hi - lo) / 2;
            const Hash512 left = build(lo, mid, level - 1);
            const Hash512 right = build(mid, hi, level - 1);
            Hash512 combined = mmr_combine(left, right);
            nodes[(static_cast<uint64_t>(level) << 56) | static_cast<uint64_t>(lo)] = combined;
            return combined;
        }
    };
    Builder builder{leaves, nodes};
    size_t offset = 0;
    size_t remaining = leaves.size();
    while (remaining > 0) {
        uint32_t level = 0;
        while ((size_t{1} << (level + 1)) <= remaining) ++level;
        const size_t seg = size_t{1} << level;
        peaks.push_back(Peak{builder.build(offset, offset + seg, level), level});
        offset += seg;
        remaining -= seg;
    }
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
    leaves.resize(leaf_count);
    std::vector<Hash512> kept = leaves;
    bulk_load(std::move(kept));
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
    const auto it = utxo_.index_by_leaf.find(leaf);
    if (it == utxo_.index_by_leaf.end()) return false;
    return utxo_.proof_for_leaf(it->second, leaf, out);
}

bool UtxoAccumulator::proof_for_spent(const OutPoint& op, Proof& out) const {
    const Hash512 leaf = spent_leaf_hash(op);
    const auto it = spent_.index_by_leaf.find(leaf);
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
    std::vector<Hash512> leaves;
    leaves.reserve(utxo.size());
    for (const auto& [op, coin] : utxo.coins()) leaves.push_back(utxo_leaf_hash(op, coin));
    utxo_ = Mmr{};
    utxo_.bulk_load(std::move(leaves));
    spent_ = Mmr{};
    spent_complete_ = false; // spent history is not derivable from the live set
    checkpoints_.clear();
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


bool UtxoAccumulator::matches_utxo_set(const CoinsView& utxo) const {
    if (utxo_.leaves.size() != utxo.size()) return false;
    std::vector<Hash512> expected;
    expected.reserve(utxo.size());
    for (const auto& [op, coin] : utxo.coins()) expected.push_back(utxo_leaf_hash(op, coin));
    std::vector<Hash512> actual = utxo_.leaves;
    std::sort(expected.begin(), expected.end());
    std::sort(actual.begin(), actual.end());
    return expected == actual;
}

void UtxoAccumulator::write_peaks(Writer& w, const std::vector<Mmr::Peak>& peaks) {
    w.u32(static_cast<uint32_t>(peaks.size()));
    for (const auto& p : peaks) {
        w.bytes(p.hash);
        w.u32(p.level);
    }
}

bool UtxoAccumulator::read_peaks(Reader& r, std::vector<Mmr::Peak>& peaks, std::string& err) {
    const uint32_t count = r.u32();
    if (count > 100000) {
        err = "accumulator peak count unreasonable";
        return false;
    }
    peaks.clear();
    for (uint32_t i = 0; i < count; ++i) {
        Mmr::Peak p;
        if (!r.bytes_into(p.hash)) {
            err = "truncated accumulator peaks";
            return false;
        }
        p.level = r.u32();
        peaks.push_back(p);
    }
    return true;
}

Bytes UtxoAccumulator::serialize() const {
    Writer w;
    w.bytes("AURMMR1", 7);
    w.u8(0);
    w.u64(1);
    w.u64(static_cast<uint64_t>(utxo_.leaves.size()));
    w.u64(static_cast<uint64_t>(spent_.leaves.size()));
    w.u8(spent_complete_ ? 1 : 0);
    for (const auto& h : utxo_.leaves) w.bytes(h);
    for (const auto& h : spent_.leaves) w.bytes(h);
    write_peaks(w, utxo_.peaks);
    write_peaks(w, spent_.peaks);
    Bytes body = w.take();
    const Hash256 sum = sha3_256(body);
    body.insert(body.end(), sum.begin(), sum.end());
    return body;
}

bool UtxoAccumulator::deserialize(const Bytes& data, std::string& err) {
    if (data.size() < 8 + 8 + 8 + 8 + 32) {
        err = "accumulator data too short";
        return false;
    }
    const auto magic_ok = std::equal(data.begin(), data.begin() + 7, "AURMMR1") && data[7] == 0;
    if (!magic_ok) {
        err = "accumulator bad magic";
        return false;
    }
    Bytes body(data.begin(), data.end() - 32);
    const Hash256 expect = sha3_256(body);
    if (!std::equal(expect.begin(), expect.end(), data.end() - 32)) {
        err = "accumulator checksum mismatch (corrupt data)";
        return false;
    }
    Reader r(body);
    try {
        (void)r.bytes(8);
        if (r.u64() != 1) {
            err = "unsupported accumulator format version";
            return false;
        }
        const uint64_t utxo_count = r.u64();
        const uint64_t spent_count = r.u64();
        const bool spent_complete_flag = r.u8() != 0;
        constexpr uint64_t kMaxLeaves = 100000000ULL;
        if (utxo_count > kMaxLeaves || spent_count > kMaxLeaves) {
            err = "accumulator leaf count unreasonable";
            return false;
        }
        if (r.remaining() < (utxo_count + spent_count) * 64) {
            err = "truncated accumulator leaves";
            return false;
        }
        Mmr new_utxo, new_spent;
        {
            std::vector<Hash512> leaves;
            leaves.reserve(static_cast<size_t>(utxo_count));
            for (uint64_t i = 0; i < utxo_count; ++i) {
                Hash512 h;
                if (!r.bytes_into(h)) { err = "truncated utxo leaves"; return false; }
                leaves.push_back(h);
            }
            new_utxo.bulk_load(std::move(leaves));
        }
        {
            std::vector<Hash512> leaves;
            leaves.reserve(static_cast<size_t>(spent_count));
            for (uint64_t i = 0; i < spent_count; ++i) {
                Hash512 h;
                if (!r.bytes_into(h)) { err = "truncated spent leaves"; return false; }
                leaves.push_back(h);
            }
            new_spent.bulk_load(std::move(leaves));
        }
        std::vector<Mmr::Peak> stored_utxo_peaks, stored_spent_peaks;
        if (!read_peaks(r, stored_utxo_peaks, err)) return false;
        if (!read_peaks(r, stored_spent_peaks, err)) return false;
        if (!r.empty()) {
            err = "trailing bytes in accumulator data";
            return false;
        }
        auto peaks_equal = [](const std::vector<Mmr::Peak>& a, const std::vector<Mmr::Peak>& b) {
            if (a.size() != b.size()) return false;
            for (size_t i = 0; i < a.size(); ++i) {
                if (a[i].hash != b[i].hash || a[i].level != b[i].level) return false;
            }
            return true;
        };
        if (!peaks_equal(new_utxo.peaks, stored_utxo_peaks) ||
            !peaks_equal(new_spent.peaks, stored_spent_peaks)) {
            err = "accumulator peaks mismatch after replay (corrupt data)";
            return false;
        }
        utxo_ = std::move(new_utxo);
        spent_ = std::move(new_spent);
        spent_complete_ = spent_complete_flag;
        checkpoints_.clear();
        return true;
    } catch (const SerializeError&) {
        err = "malformed accumulator data";
        return false;
    }
}

bool UtxoAccumulator::save_to_file(const std::string& path, std::string& err) const {
    const std::string tmp = path + ".tmp";
    const std::string bak = path + ".bak";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            err = "cannot open accumulator tmp file";
            return false;
        }
        const Bytes data = serialize();
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        out.flush();
        if (!out) {
            err = "accumulator tmp write failed";
            return false;
        }
    }
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) {
        std::filesystem::remove(bak, ec);
        ec.clear();
        std::filesystem::rename(path, bak, ec);
        if (ec) {
            err = "cannot rotate accumulator file: " + ec.message();
            return false;
        }
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        err = "cannot install accumulator file: " + ec.message();
        return false;
    }
    return true;
}

bool UtxoAccumulator::load_from_file(const std::string& path, std::string& err) {
    auto try_load = [&](const std::string& p) {
        std::ifstream in(p, std::ios::binary);
        if (!in) return false;
        Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        return deserialize(data, err);
    };
    if (try_load(path)) return true;
    const std::string first_err = err;
    if (try_load(path + ".bak")) return true;
    err = first_err + " (and .bak fallback failed: " + err + ")";
    return false;
}

} // namespace aurelia
