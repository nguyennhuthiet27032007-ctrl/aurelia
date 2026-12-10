#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "consensus/params.h"
#include "kernel/chainstate.h"
#include "primitives/block.h"

namespace aurelia {

Transaction make_coinbase(const ConsensusParams& params, uint32_t height,
                          const Bytes& locking_script, uint64_t value);

Target next_target_for_height(const ConsensusParams& params, const ChainState& chain,
                              uint32_t height);

Block create_block(const ConsensusParams& params, const ChainState& chain,
                   const Bytes& coinbase_locking_script, const std::vector<Transaction>& txs,
                   uint64_t timestamp);

bool mine_block(const ConsensusParams& params, ChainState& chain,
                const Bytes& coinbase_locking_script, const std::vector<Transaction>& txs,
                uint64_t timestamp, uint64_t start_nonce, uint64_t max_tries, Block& out,
                std::string& err);

} // namespace aurelia
