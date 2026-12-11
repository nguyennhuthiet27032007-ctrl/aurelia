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

// F69 aggregate sighash: digest over the no-witness tx plus, for every
// input in order, the spent coin's value and locking script. `coins` must
// be aligned with tx.inputs (coins[i] is the coin spent by input i) and
// all entries must be non-null; callers check that before calling.
Bytes aggregate_sighash_preimage(const Transaction& tx, const std::vector<const Coin*>& coins);
Hash512 aggregate_sighash_digest(const Transaction& tx, const std::vector<const Coin*>& coins);

// True when the tx syntactically selects aggregate signing (input 0
// carries kSigHashAggregate). Full checks live in validation.
bool is_aggregate_spend(const Transaction& tx);

} // namespace aurelia
