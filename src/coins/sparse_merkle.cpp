#include "coins/sparse_merkle.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <openssl/evp.h>

namespace aurelia {

namespace {

Hash512 smt_combine(const Hash512& left, const Hash512& right) {
    // Stack-buffer one-shot: this is the hottest hash in the tree (256 per
    // update), so avoid Writer/EVP_MCTX allocations per combine.
    alignas(8) unsigned char buf[15 + 64 + 64];
    std::memcpy(buf, "AUR-SMT-NODE-v1", 15);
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

} // namespace

const Hash512& SparseMerkleTree::empty_hash(uint32_t level) {
    static const std::array<Hash512, kDepth + 1> table = [] {
        std::array<Hash512, kDepth + 1> t{};
        {
            Writer w;
            w.bytes("AUR-SMT-EMPTY-v1", 16);
            t[kDepth] = sha3_512(w.take());
        }
        for (uint32_t d = kDepth; d-- > 0;) {
            t[d] = smt_combine(t[d + 1], t[d + 1]);
        }
        return t;
    }();
    return table[level];
}

Hash256 SparseMerkleTree::outpoint_key(const OutPoint& op) {
    Writer w;
    w.bytes("AUR-SMT-KEY-v1", 14);
    w.bytes(op.txid);
    w.u32(op.index);
    return sha3_256(w.take());
}

Hash512 SparseMerkleTree::leaf_value_hash(const Coin& coin) {
    Writer w;
    w.bytes("AUR-SMT-LEAF-v1", 15);
    w.u64(coin.value);
    w.compact_size(coin.locking_script.size());
    w.bytes(coin.locking_script);
    w.u32(coin.height);
    w.u8(coin.coinbase ? 1 : 0);
    return sha3_512(w.take());
}

Hash512 SparseMerkleTree::spent_leaf_value_hash(const OutPoint& op) {
    Writer w;
    w.bytes("AUR-SMT-SPENT-v1", 16);
    w.bytes(op.txid);
    w.u32(op.index);
    return sha3_512(w.take());
}

bool SparseMerkleTree::bit_at(const Hash256& key, uint32_t depth) {
    return ((key[depth / 8] >> (7 - (depth % 8))) & 1u) != 0;
}

SparseMerkleTree::NodeKey SparseMerkleTree::pack_prefix(const Hash256& key, uint32_t depth) {
    NodeKey nk;
    nk.depth = depth;
    nk.prefix = key;
    const uint32_t full_bytes = depth / 8;
    const uint32_t rem_bits = depth % 8;
    if (rem_bits == 0) {
        for (uint32_t i = full_bytes; i < 32; ++i) nk.prefix[i] = 0;
    } else {
        for (uint32_t i = full_bytes + 1; i < 32; ++i) nk.prefix[i] = 0;
        if (full_bytes < 32) {
            const uint8_t mask = static_cast<uint8_t>(0xffu << (8 - rem_bits));
            nk.prefix[full_bytes] = static_cast<uint8_t>(nk.prefix[full_bytes] & mask);
        }
    }
    return nk;
}

Hash512 SparseMerkleTree::node_at(const NodeKey& nk) const {
    const auto it = nodes_.find(nk);
    if (it != nodes_.end()) return it->second;
    return empty_hash(nk.depth);
}

void SparseMerkleTree::recompute_path(const Hash256& key) {
    // Leaf node (depth 256) mirrors leaves_ for this key.
    {
        NodeKey leaf_nk = pack_prefix(key, kDepth);
        const auto it = leaves_.find(key);
        if (it == leaves_.end()) {
            nodes_.erase(leaf_nk);
        } else {
            nodes_[leaf_nk] = it->second;
        }
    }
    for (uint32_t depth = kDepth; depth-- > 0;) {
        Hash256 left_key = key;
        Hash256 right_key = key;
        const uint32_t byte_idx = depth / 8;
        const uint8_t bit_mask = static_cast<uint8_t>(1u << (7 - (depth % 8)));
        left_key[byte_idx] = static_cast<uint8_t>(left_key[byte_idx] & ~bit_mask);
        right_key[byte_idx] = static_cast<uint8_t>(right_key[byte_idx] | bit_mask);
        const Hash512 left = node_at(pack_prefix(left_key, depth + 1));
        const Hash512 right = node_at(pack_prefix(right_key, depth + 1));
        Hash512 combined = smt_combine(left, right);
        NodeKey nk = pack_prefix(key, depth);
        if (combined == empty_hash(depth)) {
            nodes_.erase(nk);
        } else {
            nodes_[nk] = combined;
        }
    }
}

void SparseMerkleTree::set(const Hash256& key, const Hash512& value_hash) {
    const auto it = leaves_.find(key);
    JournalEntry entry;
    entry.key = key;
    entry.old_value = (it == leaves_.end()) ? std::nullopt : std::optional<Hash512>(it->second);
    journal_.push_back(entry);
    leaves_[key] = value_hash;
    recompute_path(key);
}

void SparseMerkleTree::erase(const Hash256& key) {
    const auto it = leaves_.find(key);
    if (it == leaves_.end()) return;
    journal_.push_back(JournalEntry{key, it->second});
    leaves_.erase(it);
    recompute_path(key);
}

bool SparseMerkleTree::contains(const Hash256& key, Hash512* value_out) const {
    const auto it = leaves_.find(key);
    if (it == leaves_.end()) return false;
    if (value_out) *value_out = it->second;
    return true;
}

Hash512 SparseMerkleTree::root() const {
    Hash256 zero{};
    return node_at(pack_prefix(zero, 0));
}

bool SparseMerkleTree::proof_for(const Hash256& key, Proof& out) const {
    out.key = key;
    const auto it = leaves_.find(key);
    out.present = it != leaves_.end();
    out.leaf_value = out.present ? it->second : empty_hash(kDepth);
    for (uint32_t depth = 0; depth < kDepth; ++depth) {
        Hash256 sib_key = key;
        const uint32_t byte_idx = depth / 8;
        const uint8_t bit_mask = static_cast<uint8_t>(1u << (7 - (depth % 8)));
        if (bit_at(key, depth)) {
            sib_key[byte_idx] = static_cast<uint8_t>(sib_key[byte_idx] & ~bit_mask);
        } else {
            sib_key[byte_idx] = static_cast<uint8_t>(sib_key[byte_idx] | bit_mask);
        }
        out.siblings[depth] = node_at(pack_prefix(sib_key, depth + 1));
    }
    return true;
}

bool SparseMerkleTree::verify(const Hash512& root, const Proof& proof) {
    if (proof.present) {
        if (proof.leaf_value == empty_hash(kDepth)) return false;
    } else {
        if (proof.leaf_value != empty_hash(kDepth)) return false;
    }
    Hash512 cur = proof.leaf_value;
    for (uint32_t depth = kDepth; depth-- > 0;) {
        const Hash512& sib = proof.siblings[depth];
        cur = bit_at(proof.key, depth) ? smt_combine(sib, cur) : smt_combine(cur, sib);
    }
    return cur == root;
}

bool SparseMerkleTree::update_witness(Proof& proof,
                                      const std::vector<std::pair<uint32_t, Hash512>>& new_siblings) {
    for (const auto& [depth, hash] : new_siblings) {
        if (depth >= kDepth) return false;
        proof.siblings[depth] = hash;
    }
    return true;
}

Bytes SparseMerkleTree::serialize_proof(const Proof& proof) const {
    Writer w;
    w.bytes(proof.key);
    w.u8(proof.present ? 1 : 0);
    w.bytes(proof.leaf_value);
    std::array<uint8_t, 32> bitmap{};
    std::vector<Hash512> present_siblings;
    for (uint32_t depth = 0; depth < kDepth; ++depth) {
        if (proof.siblings[depth] != empty_hash(depth + 1)) {
            bitmap[depth / 8] = static_cast<uint8_t>(bitmap[depth / 8] | (1u << (7 - (depth % 8))));
            present_siblings.push_back(proof.siblings[depth]);
        }
    }
    w.bytes(bitmap.data(), bitmap.size());
    w.u32(static_cast<uint32_t>(present_siblings.size()));
    for (const auto& s : present_siblings) w.bytes(s);
    return w.take();
}

bool SparseMerkleTree::deserialize_proof(const Bytes& data, Proof& out, std::string& err) const {
    Reader r(data);
    try {
        if (!r.bytes_into(out.key)) {
            err = "truncated smt proof key";
            return false;
        }
        out.present = r.u8() != 0;
        if (!r.bytes_into(out.leaf_value)) {
            err = "truncated smt proof leaf";
            return false;
        }
        const Bytes bitmap = r.bytes(32);
        const uint32_t count = r.u32();
        size_t expected = 0;
        for (uint32_t depth = 0; depth < kDepth; ++depth) {
            const bool is_set = ((bitmap[depth / 8] >> (7 - (depth % 8))) & 1u) != 0;
            out.siblings[depth] = is_set ? Hash512{} : empty_hash(depth + 1);
            if (is_set) ++expected;
        }
        if (count != expected || r.remaining() != static_cast<size_t>(count) * 64) {
            err = "smt proof sibling count mismatch";
            return false;
        }
        for (uint32_t depth = 0; depth < kDepth; ++depth) {
            const bool is_set = ((bitmap[depth / 8] >> (7 - (depth % 8))) & 1u) != 0;
            if (is_set) {
                if (!r.bytes_into(out.siblings[depth])) {
                    err = "truncated smt proof siblings";
                    return false;
                }
            }
        }
        if (out.present && out.leaf_value == empty_hash(kDepth)) {
            err = "smt proof present with empty leaf";
            return false;
        }
        if (!r.empty()) {
            err = "trailing bytes in smt proof";
            return false;
        }
        return true;
    } catch (const SerializeError&) {
        err = "malformed smt proof";
        return false;
    }
}

void SparseMerkleTree::checkpoint(uint64_t height) { checkpoints_[height] = journal_.size(); }

bool SparseMerkleTree::rollback_to_height(uint64_t height) {
    const auto it = checkpoints_.find(height);
    if (it == checkpoints_.end()) return false;
    while (journal_.size() > it->second) {
        const JournalEntry entry = journal_.back();
        journal_.pop_back();
        if (entry.old_value) {
            leaves_[entry.key] = *entry.old_value;
        } else {
            leaves_.erase(entry.key);
        }
        recompute_path(entry.key);
    }
    checkpoints_.erase(std::next(it), checkpoints_.end());
    return true;
}

void SparseMerkleTree::rebuild(const CoinsView& utxo) {
    leaves_.clear();
    nodes_.clear();
    journal_.clear();
    checkpoints_.clear();
    for (const auto& [op, coin] : utxo.coins()) {
        leaves_[outpoint_key(op)] = leaf_value_hash(coin);
    }
    for (const auto& [key, value] : leaves_) {
        (void)value;
        recompute_path(key);
    }
    journal_.clear();
}

bool SparseMerkleTree::matches_coins(const CoinsView& utxo) const {
    if (leaves_.size() != utxo.size()) return false;
    for (const auto& [op, coin] : utxo.coins()) {
        const auto it = leaves_.find(outpoint_key(op));
        if (it == leaves_.end() || it->second != leaf_value_hash(coin)) return false;
    }
    return true;
}

Bytes SparseMerkleTree::serialize() const {
    Writer w;
    w.bytes("AURSMT1", 7);
    w.u8(0);
    w.u64(1);
    w.u64(static_cast<uint64_t>(leaves_.size()));
    w.bytes(root());
    for (const auto& [key, value] : leaves_) {
        w.bytes(key);
        w.bytes(value);
    }
    Bytes body = w.take();
    const Hash256 sum = sha3_256(body);
    body.insert(body.end(), sum.begin(), sum.end());
    return body;
}

bool SparseMerkleTree::deserialize(const Bytes& data, std::string& err) {
    if (data.size() < 8 + 8 + 8 + 64 + 32) {
        err = "smt data too short";
        return false;
    }
    if (!std::equal(data.begin(), data.begin() + 7, "AURSMT1") || data[7] != 0) {
        err = "smt bad magic";
        return false;
    }
    Bytes body(data.begin(), data.end() - 32);
    const Hash256 expect = sha3_256(body);
    if (!std::equal(expect.begin(), expect.end(), data.end() - 32)) {
        err = "smt checksum mismatch (corrupt data)";
        return false;
    }
    Reader r(body);
    try {
        (void)r.bytes(8);
        if (r.u64() != 1) {
            err = "unsupported smt format version";
            return false;
        }
        const uint64_t count = r.u64();
        if (count > 100000000ULL) {
            err = "smt leaf count unreasonable";
            return false;
        }
        Hash512 stored_root;
        if (!r.bytes_into(stored_root)) {
            err = "truncated smt root";
            return false;
        }
        if (r.remaining() != count * (32 + 64)) {
            err = "smt leaf section size mismatch";
            return false;
        }
        SparseMerkleTree fresh;
        for (uint64_t i = 0; i < count; ++i) {
            Hash256 key;
            Hash512 value;
            if (!r.bytes_into(key) || !r.bytes_into(value)) {
                err = "truncated smt leaves";
                return false;
            }
            fresh.leaves_[key] = value;
        }
        for (const auto& [key, value] : fresh.leaves_) {
            (void)value;
            fresh.recompute_path(key);
        }
        if (fresh.root() != stored_root) {
            err = "smt root mismatch after replay (corrupt data)";
            return false;
        }
        leaves_ = std::move(fresh.leaves_);
        nodes_ = std::move(fresh.nodes_);
        journal_.clear();
        checkpoints_.clear();
        return true;
    } catch (const SerializeError&) {
        err = "malformed smt data";
        return false;
    }
}

bool SparseMerkleTree::save_to_file(const std::string& path, std::string& err) const {
    const std::string tmp = path + ".tmp";
    const std::string bak = path + ".bak";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            err = "cannot open smt tmp file";
            return false;
        }
        const Bytes data = serialize();
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        out.flush();
        if (!out) {
            err = "smt tmp write failed";
            return false;
        }
    }
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) {
        std::filesystem::remove(bak, ec);
        ec.clear();
        std::filesystem::rename(path, bak, ec);
        if (ec) {
            err = "cannot rotate smt file: " + ec.message();
            return false;
        }
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        err = "cannot install smt file: " + ec.message();
        return false;
    }
    return true;
}

bool SparseMerkleTree::load_from_file(const std::string& path, std::string& err) {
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
