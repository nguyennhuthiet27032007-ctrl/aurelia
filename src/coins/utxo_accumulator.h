#pragma once

// F52 RESEARCH PROTOTYPE — not wired into consensus validation.
//
// Two Merkle Mountain Ranges (MMRs): one over live UTXO leaves, one over
// spent outpoints. Each append costs O(log n) hashes and updates the root
// incrementally (vs. the O(n) full-set digest in utxo_digest_hex). A
// membership proof is O(log n + #peaks); verification needs only the root
// plus the proof. The spent MMR is the spent-state counterpart: a spent
// proof shows an outpoint was appended to the spent set (i.e. consumed at
// some point in this accumulator's history).
//
// Definitions (F54):
//  - UTXO leaf = SHA3-512(domain || outpoint || value || script || height ||
//    coinbase): membership proves that exact coin is in the set, in this
//    append order. MMRs give NO non-membership proof: absence from the UTXO
//    set cannot be proven from a root alone (that needs a sorted/sparse
//    structure; see docs/CORE_RESEARCH_F52.md Part IV evaluation).
//  - Spent leaf = SHA3-512(domain || outpoint): membership proves the
//    outpoint was consumed by a canonical-block transaction at some point
//    in the tracked append history. spent_complete_ records whether that
//    history is whole (rebuilt from genesis) or truncated (prune horizon).
//  - Root = SHA3-512(domain || leaf_count || peaks...), family-separated.
//  - Rollback = truncate leaves/peaks to a checkpoint (module level) or
//    rebuild from the canonical chain (NodeContext level).
//
// Honest limitations of this prototype:
//  - Leaves are retained in memory (hashes only) to generate proofs.
//  - Rollback works to in-memory per-height checkpoints only; nothing is
//    persisted. Production use would persist peaks + leaf count per block
//    and rebuild leaves from the UTXO set after a crash (spent proofs for
//    spends before the rebuild point would need the spent leaves persisted
//    or re-derived from block history — see docs/CORE_RESEARCH_F52.md).
//  - Insertion order defines the root: two nodes must append in the same
//    canonical order (e.g. block order, then txid/index) to agree.

#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

#include "coins/coins.h"
#include "crypto/hash.h"
#include "primitives/outpoint.h"
#include "util/serialize.h"

namespace aurelia {

class UtxoAccumulator {
public:
    struct Proof {
        uint32_t leaf_index = 0;
        Hash512 leaf_hash{};
        std::vector<Hash512> path; // siblings, bottom-up within the peak
        std::vector<Hash512> peaks; // all MMR peaks at proof time, in order
        uint32_t peak_index = 0;
        uint64_t total_leaves = 0; // leaf count bound into the root
    };

    void append_utxo(const OutPoint& op, const Coin& coin);
    void append_spent(const OutPoint& op);

    Hash512 utxo_root() const;
    Hash512 spent_root() const;
    size_t utxo_count() const { return utxo_.leaves.size(); }
    size_t spent_count() const { return spent_.leaves.size(); }

    // Membership in the live UTXO MMR (coin must be the exact appended coin).
    bool proof_for_utxo(const OutPoint& op, const Coin& coin, Proof& out) const;
    // Spent-state proof: op was appended to the spent MMR.
    bool proof_for_spent(const OutPoint& op, Proof& out) const;

    // Verifies a proof against a root from utxo_root() (spent=false) or
    // spent_root() (spent=true): recomputes the leaf's peak from the path,
    // then folds all peaks into the family root (domain + leaf count bound
    // in) and compares. Pure function of (root, proof, family).
    static bool verify_membership(const Hash512& root, const Proof& proof, bool spent_family);

    // Rebuilds the UTXO MMR wholesale from a coins view (crash-recovery
    // path). The spent MMR is cleared: spent history cannot be recovered
    // from the live set alone (documented prototype limitation).
    void rebuild(const CoinsView& utxo);

    // True iff the persisted UTXO leaf set equals the leaf-hash set of the
    // given view (order-independent). The spent MMR cannot be checked this
    // way from a live view and is not covered.
    bool matches_utxo_set(const CoinsView& utxo) const;

    // --- Persistence (F53, format v1) ---
    // Layout: magic "AURMMR1\0" | u64 version=1 | u64 utxo_count |
    // u64 spent_count | utxo leaves (64B each) | spent leaves (64B each) |
    // utxo peaks (u32 count, then hash64+u32 level each) | spent peaks |
    // sha3_256(everything before) 32B. Internal nodes are NOT stored: load
    // replays leaves through append() and verifies recomputed peaks match
    // the stored peaks, so any corruption is detected either by checksum
    // or by peak mismatch.
    Bytes serialize() const;
    bool deserialize(const Bytes& data, std::string& err);
    // Atomic-ish save: write <path>.tmp, rotate <path> -> <path>.bak, rename
    // tmp -> <path>. Load tries <path> first, then <path>.bak; a leftover
    // .tmp from a crash mid-write is ignored.
    bool save_to_file(const std::string& path, std::string& err) const;
    bool load_from_file(const std::string& path, std::string& err);

    // Per-height checkpoints for reorganization rollback.
    void checkpoint(uint64_t height);
    bool rollback_to_height(uint64_t height);

    // Whether the spent MMR covers the full canonical history from genesis
    // (false after a prune-horizon rebuild). Persisted with the state.
    bool spent_complete() const { return spent_complete_; }
    void set_spent_complete(bool complete) { spent_complete_ = complete; }

    static Hash512 utxo_leaf_hash(const OutPoint& op, const Coin& coin);
    static Hash512 spent_leaf_hash(const OutPoint& op);

private:
    struct Mmr {
        struct Peak {
            Hash512 hash{};
            uint32_t level = 0; // covers 2^level leaves
        };
        std::vector<Hash512> leaves;
        std::vector<Peak> peaks;
        // Internal nodes created by merges, keyed by
        // (level << 56) | leaf offset of the segment start. Lets proof
        // generation fetch each sibling in O(1) instead of recomputing
        // segment hashes from leaves (O(n)).
        std::unordered_map<uint64_t, Hash512> nodes;
        // leaf hash -> leaf index, for O(1) proof lookup
        struct LeafHash {
            size_t operator()(const Hash512& h) const noexcept {
                uint64_t v = 0;
                std::memcpy(&v, h.data(), sizeof(v));
                return static_cast<size_t>(v);
            }
        };
        std::unordered_map<Hash512, uint32_t, LeafHash> index_by_leaf;
        void append(Hash512 leaf);
        // O(n) bulk construction from existing leaf hashes (load/rebuild
        // path): computes peaks by segment pairing and populates nodes_ in
        // one pass instead of replaying single appends.
        void bulk_load(std::vector<Hash512> leaves_in);
        Hash512 root(const char* domain) const;
        bool proof_for_leaf(uint32_t leaf_index, const Hash512& leaf_hash, Proof& out) const;
        void truncate(size_t leaf_count);
    };

    static void write_peaks(Writer& w, const std::vector<Mmr::Peak>& peaks);
    static bool read_peaks(Reader& r, std::vector<Mmr::Peak>& peaks, std::string& err);

    Mmr utxo_;
    Mmr spent_;
    bool spent_complete_ = true;
    struct SavedState {
        std::vector<Mmr::Peak> utxo_peaks;
        std::vector<Mmr::Peak> spent_peaks;
        size_t utxo_leaves = 0;
        size_t spent_leaves = 0;
    };
    std::map<uint64_t, SavedState> checkpoints_;
};

} // namespace aurelia
