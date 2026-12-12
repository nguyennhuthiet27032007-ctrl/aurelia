#pragma once

#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <string>

#include "coins/sparse_merkle.h"
#include "coins/utxo_accumulator.h"
#include "node/snapshot_manifest.h"
#include "kernel/chainstate.h"
#include "mempool/txmempool.h"
#include "node/blockstorage.h"

namespace aurelia {

class NodeContext {
public:
    explicit NodeContext(const ConsensusParams& params = mainnet_params());
    ~NodeContext();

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
    bool accumulator_proof_for_spent(const OutPoint& op, UtxoAccumulator::Proof& out) const;
    bool accumulator_spent_complete() const;
    // Sparse Merkle Tree over the live UTXO set (F55, informational like the
    // MMR): membership and non-membership proofs against smt_root().
    Hash512 smt_root() const;
    bool smt_proof_for_outpoint(const OutPoint& op, SparseMerkleTree::Proof& out) const;
    bool smt_proof_for_key(const Hash256& key, SparseMerkleTree::Proof& out) const;
    // Snapshot manifest: builds one from the current tip state and writes it
    // next to storage (<storage>.snapshot); verify checks every field
    // against live state (meaningful when the live tip is the manifest block).
    bool write_current_snapshot_manifest(std::string& err);
    bool verify_snapshot_manifest(const SnapshotManifest& manifest, std::string& err) const;

    // Relay/reconstruction counters (F54, informational; atomics because
    // many dial threads sync concurrently).
    void count_compact_attempt() { ++compact_attempts_; }
    void count_compact_success() { ++compact_success_; }
    void count_compact_fallback() { ++compact_fallbacks_; }
    void count_compact_missing(uint64_t n) { compact_missing_ += n; }
    void count_inv_pulled(uint64_t n) { inv_pulled_ += n; }
    uint64_t compact_attempts() const { return compact_attempts_.load(); }
    uint64_t compact_success() const { return compact_success_.load(); }
    uint64_t compact_fallbacks() const { return compact_fallbacks_.load(); }
    uint64_t compact_missing_txs() const { return compact_missing_.load(); }
    uint64_t inv_pulled_txs() const { return inv_pulled_.load(); }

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
    // Rebuilds the spent MMR from canonical block history (parent-link walk
    // from the tip). Returns (and records) whether genesis was reached;
    // after pruning it returns false and only the retained window's spends
    // are present. Assumes mmr_'s spent MMR is empty.
    bool rebuild_spent_from_chain();
    // MMR accumulator maintenance (informational only, see accessors above).
    std::atomic<uint64_t> compact_attempts_{0};
    std::atomic<uint64_t> compact_success_{0};
    std::atomic<uint64_t> compact_fallbacks_{0};
    std::atomic<uint64_t> compact_missing_{0};
    std::atomic<uint64_t> inv_pulled_{0};
    std::unique_ptr<UtxoAccumulator> mmr_;
    Hash512 mmr_tip_{};
    bool mmr_has_tip_ = false;
    std::string mmr_path_; // <storage>.mmr when storage-backed
    std::string smt_path_; // <storage>.smt when storage-backed
    std::string storage_path_; // as passed to initialize_with_storage
    std::unique_ptr<SparseMerkleTree> smt_;
    // F85 self-repair janitor: periodically purges expired mempool
    // entries and revalidates the rest against the live tip.
    void start_janitor();
    void janitor_loop();
    std::thread janitor_thread_;
    std::atomic<bool> stop_janitor_{false};
};

// Deterministic SHA3-256 digest (hex) over the canonicalized UTXO set:
// domain prefix, then per outpoint (map order = canonical) the txid,
// index, value, locking script, height and coinbase flag. Two nodes with
// identical chainstate produce identical digests regardless of insertion
// history; any field difference changes the digest.
std::string utxo_digest_hex(const CoinsView& utxo);

} // namespace aurelia
