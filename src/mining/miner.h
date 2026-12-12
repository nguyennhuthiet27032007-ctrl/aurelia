#pragma once

#include <cstdint>
#include <memory>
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

// F69 fast PoW searcher over a fixed header template: the prefix (domain
// + serialized header up to the nonce field) is absorbed once, then each
// try_nonce() hashes only nonce||tx_count through a copied context.
// Results are bit-identical to BlockHeader::hash() (unit-tested); the
// miner additionally re-verifies a found nonce with the canonical hash.
// F81 pool share accounting (v2): a share target is the block target
// shifted left by 16 bits (found ~65.536x as often as a block), so
// pool miners can submit low-difficulty work continuously. Big-endian
// 64-byte shift: byte i takes old byte i+2, last two bytes zero
// (wrapping at 512 bits; zero stays zero).
Target share_target_for(const Target& block_target);

// True iff hash meets the share target derived from block_target
// (hash <= share_target_for(block_target)).
bool meets_share_target(const Hash512& hash, const Target& block_target);

class PowSearcher {
public:
    explicit PowSearcher(const BlockHeader& tmpl);
    ~PowSearcher(); // defined where Impl is complete
    bool try_nonce(uint64_t nonce); // true iff canonical hash meets tmpl.target
    // F81: same canonical digest, compared against an arbitrary target
    // (e.g. the pool share target) without disturbing tmpl.target.
    bool try_nonce_with_target(uint64_t nonce, const Target& target);
    const BlockHeader& header() const { return header_; }

private:
    BlockHeader header_;
    // Sha3512Prefix is non-copyable and heavy; hold via unique_ptr.
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

bool mine_block(const ConsensusParams& params, ChainState& chain,
                const Bytes& coinbase_locking_script, const std::vector<Transaction>& txs,
                uint64_t timestamp, uint64_t start_nonce, uint64_t max_tries, Block& out,
                std::string& err);

} // namespace aurelia
