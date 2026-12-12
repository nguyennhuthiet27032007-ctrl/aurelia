#pragma once

#include <cstdint>
#include <set>
#include <map>
#include <string>

#include "coins/coins.h"
#include "consensus/params.h"
#include "primitives/block.h"

namespace aurelia {

// F70 revealed-key index: locking-script commitment (32 B) -> public key
// revealed by an earlier spend on the same branch. A spend may then omit
// the public key from witness (saving 1,952 B per repeat ML-DSA-65 spend)
// because the key is already public history: the commitment in the
// locking script still binds the authority, and the signature is verified
// against the revealed key. Omission is deterministic given the branch:
// valid iff the commitment was revealed in an earlier block on this
// branch or by an earlier input of this block. Passing nullptr for the
// index disables omission based on earlier blocks (legacy callers);
// reveals earlier in the same tx/block still count, being determined by
// the tx/block itself rather than by node state.
using RevealedKeys = std::map<Bytes, Bytes>;

// Validates a non-coinbase transaction against a UTXO view and verifies signatures.
bool validate_transaction(const ConsensusParams& params, const Transaction& tx, const CoinsView& view,
                          uint32_t spend_height, std::string& err,
                          const RevealedKeys* revealed = nullptr,
                          // F84: spent ring key images to reject against (nullptr = skip)
                          const std::set<Bytes>* spent_key_images = nullptr);

// Applies a fully validated non-coinbase transaction to a UTXO view.
void apply_transaction(CoinsView& view, const Transaction& tx, uint32_t height);

// F80: test/ops override for the validation worker count (>=0 forces it,
// 0 = sequential; -1 = env/hardware default). Used by equivalence tests
// and benchmarks to compare 1/2/4/8 workers in one process.
void set_validation_workers_override(int n);

// Validates all transactions in a block and produces the post-block UTXO view.
// parent_view must be the UTXO set immediately before this block.
// parent_revealed/post_revealed carry the F70 revealed-key index across
// the block boundary (post is written only on successful validation).
bool validate_block(const ConsensusParams& params, const Block& block, const CoinsView& parent_view,
                    uint32_t height, uint64_t median_time_past, uint64_t now, std::string& err,
                    CoinsView* post_view = nullptr, const RevealedKeys* parent_revealed = nullptr,
                    RevealedKeys* post_revealed = nullptr,
                    // F84: spent ring key images at the parent (checked, and
                    // extended into post_key_images on success)
                    const std::set<Bytes>* spent_key_images = nullptr,
                    std::set<Bytes>* post_key_images = nullptr);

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
