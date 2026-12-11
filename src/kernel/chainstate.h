#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "coins/coins.h"
#include "consensus/biguint.h"
#include "consensus/params.h"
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
                                  const BigUInt& chainwork, CoinsView utxo, std::string& err);
    bool accept_block(const Block& block, uint64_t now, std::string& err,
                      std::vector<std::pair<OutPoint, Coin>>* spent_out = nullptr);

    const ConsensusParams& params() const { return params_; }
    const Block& tip() const { return index_.at(tip_hash_).block; }
    Hash512 tip_hash() const { return tip_hash_; }
    uint32_t height() const { return index_.at(tip_hash_).height; }
    const BigUInt& tip_chainwork() const { return index_.at(tip_hash_).chainwork; }
    const CoinsView& utxo() const { return tip_utxo_; }
    const Block* find_block(const Hash512& hash) const;
    const Block* ancestor_at_height(uint32_t height) const;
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
    };

    static void disconnect_entry(const Entry& entry, CoinsView& view);
    std::vector<uint64_t> timestamps_to(const Hash512& block_hash) const;
    uint64_t median_time_past_for(const Hash512& parent_hash) const;
    // Consensus difficulty enforcement (F64-01): the only target a block at
    // `height` on this parent's branch may carry. Mirrors the miner's
    // next_target_for_height along the block's own branch; falls back to
    // the parent target when the retarget anchor is not indexed (pruned /
    // snapshot-seeded chain), exactly like the miner's fallback.
    Target expected_target_for(const Entry& parent, uint32_t height) const;

    ConsensusParams params_;
    std::map<Hash512, Entry> index_;
    Hash512 tip_hash_{};
    CoinsView tip_utxo_; // UTXO set at the active tip only (computed via undo walks)
    bool initialized_ = false;
};

} // namespace aurelia
