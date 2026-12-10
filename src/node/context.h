#pragma once

#include <deque>
#include <memory>
#include <mutex>
#include <string>

#include "coins/utxo_accumulator.h"
#include "kernel/chainstate.h"
#include "mempool/txmempool.h"
#include "node/blockstorage.h"

namespace aurelia {

class NodeContext {
public:
    explicit NodeContext(const ConsensusParams& params = mainnet_params());

    bool initialize(std::string& err);
    bool initialize_with_storage(const std::string& path, std::string& err);
    // accepted_out (when given) receives every block that entered the
    // chain index during this call — the top-level block plus any orphans
    // accepted by the retry, in acceptance order (parents before
    // children), each with its spent-coin list. Persisting callers MUST
    // write all of them: persisting only the top-level block stores later
    // children without their (retry-accepted) parents, and restart replay
    // then fails permanently with "unknown parent block".
    bool accept_block(const Block& block, uint64_t now, std::string& err,
                      std::vector<std::pair<OutPoint, Coin>>* spent_out = nullptr,
                      std::vector<std::pair<Block, std::vector<std::pair<OutPoint, Coin>>>>* accepted_out = nullptr);
    bool accept_block_persist(const Block& block, uint64_t now, std::string& err);
    // Informational MMR accumulator over the live UTXO/spent sets (F53).
    // NOT part of consensus: roots/proofs are diagnostics and a future
    // snapshot-commitment input, never a validation source.
    Hash512 utxo_accumulator_root(bool spent) const;
    size_t accumulator_utxo_count() const;
    size_t accumulator_spent_count() const;
    bool accumulator_proof_for_utxo(const OutPoint& op, const Coin& coin,
                                     UtxoAccumulator::Proof& out) const;

    // Persists a UTXO snapshot of the current tip (see BlockStorage).
    bool snapshot_tip(std::string& err);
    // Deletes stored block bodies below `height`. Refuses to prune above the
    // latest UTXO snapshot height, so restart still works from the snapshot.
    bool prune_below_height(uint32_t height, std::string& err);
    bool accept_transaction(const Transaction& tx, std::string& err);
    bool load_block_by_height(uint32_t height, Block& out, std::string& err) const;
    bool load_block_by_hash(const Hash512& hash, Block& out, std::string& err) const;
    bool find_transaction(const Hash256& txid, Transaction& out, uint32_t& height,
                          std::string& err) const;
    // All transactions (with append-order heights) paying the given locking
    // script, ascending, capped at `limit`. Uses the LevelDB address index
    // when available; falls back to a full scan for legacy databases.
    std::vector<std::pair<uint32_t, Transaction>> transactions_for_script(const Bytes& locking_script,
                                                                           size_t limit) const;
    uint32_t chain_height() const;
    uint32_t chain_id() const;
    Hash512 tip_hash() const;

    ChainState& chain() { return chain_; }
    const ChainState& chain() const { return chain_; }
    TxMempool& mempool() { return mempool_; }
    const TxMempool& mempool() const { return mempool_; }

    // Repository-wide lock for components (RPC) that read chain state through
    // the chain()/mempool() references outside NodeContext's own locked
    // methods. Recursive, matching the internal locking discipline.
    std::recursive_mutex& mutex() { return mutex_; }

private:
    mutable std::recursive_mutex mutex_;
    ChainState chain_;
    TxMempool mempool_;
    BlockStorage storage_;
    // Bounded FIFO pool of blocks whose parent is not yet known (RAM only;
    // entries are retried whenever an accept succeeds and re-fetched by
    // sync after a restart).
    std::deque<Block> orphans_;
    // MMR accumulator maintenance (informational only, see accessors above).
    std::unique_ptr<UtxoAccumulator> mmr_;
    Hash512 mmr_tip_{};
    bool mmr_has_tip_ = false;
    std::string mmr_path_; // <storage>.mmr when storage-backed
};

// Deterministic SHA3-256 digest (hex) over the canonicalized UTXO set:
// domain prefix, then per outpoint (map order = canonical) the txid,
// index, value, locking script, height and coinbase flag. Two nodes with
// identical chainstate produce identical digests regardless of insertion
// history; any field difference changes the digest.
std::string utxo_digest_hex(const CoinsView& utxo);

} // namespace aurelia
