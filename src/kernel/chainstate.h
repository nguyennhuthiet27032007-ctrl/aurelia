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

    std::vector<uint64_t> timestamps_to(const Hash512& block_hash) const;
    uint64_t median_time_past_for(const Hash512& parent_hash) const;

    ConsensusParams params_;
    std::map<Hash512, Entry> index_;
    Hash512 tip_hash_{};
    CoinsView tip_utxo_; // UTXO set at the active tip only (computed via undo walks)
    bool initialized_ = false;
};

} // namespace aurelia
