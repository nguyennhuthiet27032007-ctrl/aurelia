#pragma once

// F55 RESEARCH PROTOTYPE — not wired into consensus.
//
// Sparse Merkle Tree (SMT) over outpoint keys. Where the MMR accumulator
// (coins/utxo_accumulator.h) proves membership in an append-ordered set,
// this tree proves BOTH directions against a single root:
//   present=true  + leaf value  -> key maps to exactly this coin binding
//   present=false + empty leaf  -> key is absent (non-membership)
// A verifier who trusts only a root (e.g. from a snapshot manifest bound
// to a block hash) can therefore check "this coin exists and is unspent"
// (membership in the UTXO tree) or "this outpoint was never created / is
// not in the set" (non-membership) without trusting the prover's data.
//
// Definitions:
//  - key   = SHA3-256("AUR-SMT-KEY-v1" || txid || u32le(index))   (256 bit)
//  - value = SHA3-512("AUR-SMT-LEAF-v1" || value || script || height ||
//            coinbase) for a present UTXO; the empty hash for absence.
//  - node  = SHA3-512("AUR-SMT-NODE-v1" || left || right)
//  - empty subtree hash E[d] is precomputed per depth (E[256] = leaf-empty).
//  - root  = node hash at depth 0 (empty prefix).
//
// Costs (honest trade-off vs MMR): update and proof verification are
// O(depth) = 256 hashes regardless of set size, vs O(log n) for MMR.
// The tree buys constant-shape non-membership proofs and key-addressed
// updates; it pays ~15x per-update hashing at n=100k. Proof wire size is
// bitmap-compressed (default-empty siblings are elided).

#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <unordered_map>
#include <optional>
#include <string>
#include <vector>

#include "coins/coins.h"
#include "crypto/hash.h"
#include "primitives/outpoint.h"
#include "util/bytes.h"

namespace aurelia {

class SparseMerkleTree {
public:
    static constexpr uint32_t kDepth = 256;

    struct Proof {
        Hash256 key{};
        bool present = false;
        Hash512 leaf_value{}; // empty_hash(256) iff !present
        // siblings[d] = hash of the sibling subtree at depth d+1 on the
        // path from the root (d = 0..255), full uncompressed form.
        std::array<Hash512, kDepth> siblings{};
    };

    static Hash256 outpoint_key(const OutPoint& op);
    static Hash512 leaf_value_hash(const Coin& coin);
    static Hash512 spent_leaf_value_hash(const OutPoint& op);
    static const Hash512& empty_hash(uint32_t level); // level 0..256

    void set(const Hash256& key, const Hash512& value_hash);
    void erase(const Hash256& key);
    bool contains(const Hash256& key, Hash512* value_out = nullptr) const;
    size_t size() const { return leaves_.size(); }
    Hash512 root() const;

    bool proof_for(const Hash256& key, Proof& out) const;
    static bool verify(const Hash512& root, const Proof& proof);
    // Witness update: replace sibling hashes at the given depths (as learned
    // from a fresher proof/server) so an old witness can be rolled forward.
    // The caller must still verify against the new root; stale proofs fail.
    static bool update_witness(Proof& proof,
                               const std::vector<std::pair<uint32_t, Hash512>>& new_siblings);

    Bytes serialize_proof(const Proof& proof) const;
    bool deserialize_proof(const Bytes& data, Proof& out, std::string& err) const;

    void checkpoint(uint64_t height);
    bool rollback_to_height(uint64_t height);
    void rebuild(const CoinsView& utxo);

    // True iff leaf set (key -> value hash) equals the set derived from view.
    bool matches_coins(const CoinsView& utxo) const;

    // Persistence: leaves only (sorted), root recomputed+compared on load.
    // Format: magic "AURSMT1\0" | u64 version=1 | u64 count |
    //         root(64B) | count x (key32 || value64) | sha3_256(rest) 32B.
    Bytes serialize() const;
    bool deserialize(const Bytes& data, std::string& err);
    bool save_to_file(const std::string& path, std::string& err) const;
    bool load_from_file(const std::string& path, std::string& err);

private:
    struct NodeKey {
        uint32_t depth = 0;
        std::array<uint8_t, 32> prefix{};
        auto operator<=>(const NodeKey&) const = default;
    };
    static NodeKey pack_prefix(const Hash256& key, uint32_t depth);
    static bool bit_at(const Hash256& key, uint32_t depth);
    Hash512 node_at(const NodeKey& nk) const; // nodes_ lookup or empty_hash(depth)
    void recompute_path(const Hash256& key);

    struct NodeKeyHash {
        size_t operator()(const NodeKey& nk) const noexcept {
            uint64_t v = nk.depth;
            std::memcpy(&v, nk.prefix.data(), sizeof(v));
            return static_cast<size_t>(v * 0x9e3779b97f4a7c15ULL);
        }
    };
    std::map<Hash256, Hash512> leaves_;
    std::unordered_map<NodeKey, Hash512, NodeKeyHash> nodes_;
    struct JournalEntry {
        Hash256 key;
        std::optional<Hash512> old_value;
    };
    std::vector<JournalEntry> journal_;
    std::map<uint64_t, size_t> checkpoints_; // height -> journal size
};

} // namespace aurelia
