#pragma once

#include <cstdint>
#include <string>

#include "coins/coins.h"
#include "consensus/params.h"
#include "primitives/block.h"

namespace aurelia {

// Validates a non-coinbase transaction against a UTXO view and verifies signatures.
bool validate_transaction(const ConsensusParams& params, const Transaction& tx, const CoinsView& view,
                          uint32_t spend_height, std::string& err);

// Applies a fully validated non-coinbase transaction to a UTXO view.
void apply_transaction(CoinsView& view, const Transaction& tx, uint32_t height);

// Validates all transactions in a block and produces the post-block UTXO view.
// parent_view must be the UTXO set immediately before this block.
bool validate_block(const ConsensusParams& params, const Block& block, const CoinsView& parent_view,
                    uint32_t height, uint64_t median_time_past, uint64_t now, std::string& err,
                    CoinsView* post_view = nullptr);

Bytes sighash_preimage(const ConsensusParams& params, const Transaction& tx, size_t input_index,
                       const Coin& spent_coin, uint8_t sig_hash_type);
Hash512 sighash_digest(const ConsensusParams& params, const Transaction& tx, size_t input_index,
                       const Coin& spent_coin, uint8_t sig_hash_type);

} // namespace aurelia
