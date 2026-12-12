#pragma once

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "coins/coins.h"
#include "consensus/biguint.h"
#include "consensus/params.h"
#include "consensus/validation.h" // RevealedKeys (F70)
#include "primitives/block.h"

namespace aurelia {

Block make_genesis(const ConsensusParams& params);

// SHA3-512 hash of the genesis block for a parameter set. Peers exchange
// this in the hello handshake so nodes on different genesis configurations
// (even with equal chain_id) refuse each other explicitly.
Hash512 genesis_hash_for(const ConsensusParams& params);

class ChainState {
public:
    explicit ChainState(const ConsensusParams& params = mainnet_params());

    bool initialize(std::string& err);
    // Seeds the chainstate from a persisted UTXO snapshot at `height`
    // (used after pruning bodies below the snapshot). The snapshot block
    // contributes only its header; ancestors below it are not indexed.
    bool initialize_from_snapshot(uint32_t height, const Block& tip_block,
                                  const BigUInt& chainwork, CoinsView utxo,
                                  RevealedKeys revealed, std::string& err,
                                  const std::set<Bytes>* key_images = nullptr);
    bool accept_block(const Block& block, uint64_t now, std::string& err,
                      std::vector<std::pair<OutPoint, Coin>>* spent_out = nullptr);

    const ConsensusParams& params() const { return params_; }
    const Block& tip() const { return index_.at(tip_hash_).block; }
    Hash512 tip_hash() const { return tip_hash_; }
    uint32_t height() const { return index_.at(tip_hash_).height; }
    const BigUInt& tip_chainwork() const { return index_.at(tip_hash_).chainwork; }
    const CoinsView& utxo() const { return tip_utxo_; }
    // F70: revealed-key index at the active tip (commitment -> pubkey).
    const RevealedKeys& revealed_keys() const { return tip_revealed_; }
    // F84: spent ring key images at the active tip.
    const std::set<Bytes>& spent_key_images() const { return tip_key_images_; }
    // F70: revealed-key index reconstructed for the branch ending at
    // `hash` (genesis-first walk; used on reorg/rollback paths, which
    // are rare compared to straight-line extension).
    RevealedKeys revealed_at(const Hash512& hash) const;
    const Block* find_block(const Hash512& hash) const;
    const Block* ancestor_at_height(uint32_t height) const;
    // F68: the target the next block on the current tip must carry
    // (single source of truth shared by miner and verifier).
    Target expected_target_for_height(uint32_t height) const;
    // F68 header retention: seed header-only entries (below snapshot) so
    // anchor/MTP walks remain exact on snapshot-seeded chains. Entries
    // carry headers only (no transactions/undo) and are guarded against
    // disconnect/reorg-through. Heights are taken from the entries as
    // given; callers pass the canonical header chain below the tip.
    void seed_headers(const std::map<Hash512, BlockHeader>& headers_by_hash,
                      const std::map<Hash512, uint32_t>& height_by_hash);
    size_t block_count() const { return index_.size(); }

    // Disconnects the active tip back to `target`, which must be an ancestor
    // of the current tip (inclusive). Uses the same per-entry undo records
    // as reorganization disconnects. Returns false (state unchanged) when
    // target is not on the tip chain. Index entries are retained.
    bool rollback_to_hash(const Hash512& target);
    // Removes a non-tip index entry. Callers must forget children before
    // parents. Returns false for the tip or unknown hashes.
    bool forget_block(const Hash512& hash);

private:
    struct Entry {
        Block block;
        uint32_t height = 0;
        BigUInt chainwork;
        Hash512 parent{};
        // Undo record: coins this block spent that existed in its parent
        // view. Disconnecting restores exactly these and drops the block's
        // own outputs — no per-entry UTXO view is kept in memory.
        std::vector<std::pair<OutPoint, Coin>> spent;
        // F84: ring key images spent by this block (undo on disconnect).
        std::vector<Bytes> spent_key_images;
        // F68 ASERT anchor (epoch-start block of this entry's branch):
        // stamped at acceptance so expected-target computation is O(1)
        // instead of an O(epoch) parent walk per block.
        Target anchor_target{};
        uint64_t anchor_time = 0;
        uint32_t anchor_height = 0;
        bool anchor_valid = false;
        // F68 header-retention: entry seeded from a retained header only
        // (no body/UTXO history). Such entries may serve anchor/MTP walks
        // but must never be disconnected through (no undo data).
        bool header_only = false;
    };

    static void disconnect_entry(const Entry& entry, CoinsView& view);
    // F70: fold every pubkey carried by this block's inputs into the
    // index (commitment derived from alg+pubkey; first reveal wins).
    static void collect_block_reveals(const Block& block, RevealedKeys& out);
    // F84: key images from this block's ring inputs (already validated).
    static std::vector<Bytes> collect_block_key_images(const Block& block);
    // F84: spent key-image set for the branch ending at `hash`.
    std::set<Bytes> key_images_at(const Hash512& hash) const;
    std::vector<uint64_t> timestamps_to(const Hash512& block_hash) const;
    uint64_t median_time_past_for(const Hash512& parent_hash) const;
    // Consensus difficulty enforcement (F64-01): the only target a block at
    // `height` on this parent's branch may carry. Mirrors the miner's
    // next_target_for_height along the block's own branch; falls back to
    // the parent target when the retarget anchor is not indexed (pruned /
    // snapshot-seeded chain), exactly like the miner's fallback.
    Target expected_target_for(const Entry& parent, uint32_t height) const;
    void stamp_anchor(Entry& e, const Block& b, uint32_t h, const Entry* parent) const;

    ConsensusParams params_;
    std::map<Hash512, Entry> index_;
    Hash512 tip_hash_{};
    CoinsView tip_utxo_; // UTXO set at the active tip only (computed via undo walks)
    RevealedKeys tip_revealed_; // F70: revealed-key index at the active tip
    std::set<Bytes> tip_key_images_; // F84: spent ring key images at the tip
    uint32_t snapshot_height_ = 0;   // F84: snapshot horizon (0 = genesis-seeded)
    bool initialized_ = false;
};

} // namespace aurelia
