#pragma once

#include <cstdint>
#include <set>
#include <map>
#include <utility>
#include <string>
#include <vector>

#include "coins/coins.h"
#include "consensus/biguint.h"
#include "consensus/validation.h" // RevealedKeys (F70 snapshot v3)
#include "primitives/block.h"

namespace leveldb {
class DB;
}

namespace aurelia {

// LevelDB-backed block storage (see doc/DATABASE.md). `path` is a LevelDB
// database directory. Layout:
//   "h" || height_index_be64  -> serialized block
//   "x" || block_hash(64)     -> height_index_be64
//   "meta/count"              -> next height index (be64)
// append_block writes all three keys in one synchronous WriteBatch, so a
// crash can never leave a torn record: either the whole block is durable
// (WAL replay on open) or it is absent. Blocks are stored in append order;
// the append index of the first stored block is 0 (chain height 1).
// The uint64 "offset" handles exchanged between find_block_offset and
// read_block_at are opaque to callers and currently equal the append index.
class BlockStorage {
public:
    BlockStorage() = default;
    ~BlockStorage();
    BlockStorage(const BlockStorage&) = delete;
    BlockStorage& operator=(const BlockStorage&) = delete;

    // append=true opens (creating if needed) and keeps existing blocks;
    // append=false destroys any existing database at path first.
    // Opens (or creates) storage for `chain_id`. A database stamped with a
    // different chain id is refused (wrong-network database protection);
    // legacy unstamped databases are treated as regtest (chain_id 2).
    bool open(const std::string& path, bool append, std::string& err, uint32_t chain_id);
    // Opens an existing database without creating one.
    bool open_read(const std::string& path);
    bool append_block(const Block& block, std::string& err);
    // Same as append_block but also persists the undo record (coins spent by
    // this block that existed in its parent UTXO view) in the same atomic
    // batch. This is the on-disk foundation for disconnect/reorg without
    // per-entry in-memory UTXO views.
    bool append_block_with_undo(const Block& block,
                                const std::vector<std::pair<OutPoint, Coin>>& spent_coins,
                                std::string& err,
                                const std::vector<std::pair<uint64_t, uint64_t>>& canonical_updates = {});
    uint64_t block_count() const;
    // Canonical-chain index: chain height -> append index, written in the
    // same atomic batch as the block when it becomes the tip. Advisory:
    // readers fall back to append order when no entry exists.
    bool load_canonical_index(uint64_t chain_height, uint64_t& append_index) const;
    // Undo record for the block at append index `offset`. Blocks appended
    // before undo records existed have no record; that yields an empty
    // spent list and success.
    bool read_undo_at(uint64_t offset, std::vector<std::pair<OutPoint, Coin>>& spent_out,
                      std::string& err) const;
    // Single latest UTXO snapshot (tip header + chainwork + full UTXO set),
    // keyed by append index. load returns false with err cleared when no
    // snapshot exists; err is set when a snapshot exists but is corrupt.
    bool store_utxo_snapshot(uint64_t height_index, const BlockHeader& tip_header,
                             const BigUInt& chainwork, const CoinsView& utxo,
                             const RevealedKeys& revealed, std::string& err);
    // F84 v4 (with spent ring key images); the overloads above delegate
    // with an empty image set (v3 snapshots load with an empty set --
    // sound because ring spends did not exist before F84).
    bool store_utxo_snapshot(uint64_t height_index, const BlockHeader& tip_header,
                             const BigUInt& chainwork, const CoinsView& utxo,
                             const RevealedKeys& revealed,
                             const std::set<Bytes>& key_images, std::string& err);
    bool load_utxo_snapshot(uint64_t& height_index, BlockHeader& tip_header, BigUInt& chainwork,
                            CoinsView& utxo, RevealedKeys& revealed, std::string& err) const;
    bool load_utxo_snapshot(uint64_t& height_index, BlockHeader& tip_header, BigUInt& chainwork,
                            CoinsView& utxo, RevealedKeys& revealed,
                            std::set<Bytes>& key_images, std::string& err) const;
    // Deletes block bodies and undo records with append index < `index`
    // (hash index entries are kept: hash->height lookups keep working while
    // body reads for pruned heights fail cleanly). Callers must snapshot at
    // or after `index` first, or restart cannot replay the pruned prefix.
    bool prune_below(uint64_t index, std::string& err);
    // F68 header retention: every appended block also stores its header
    // under "h"||hash (65-byte keys; distinct from 9-byte height keys).
    // Pruning keeps headers, so snapshot-seeded chains can still walk
    // anchors/MTP exactly (fixes the F65-01 divergence class).
    bool store_header_if_absent(const BlockHeader& header);
    bool load_all_headers(std::map<Hash512, BlockHeader>& out) const;
    uint64_t prune_through() const;
    std::vector<Block> read_all(std::string& err) const;
    bool read_block_at(uint64_t offset, Block& out, std::string& err) const;
    bool find_block_offset(const Hash512& hash, uint64_t& offset) const;
    // Transaction index: "t" || txid -> append index, written atomically with
    // each block. Blocks appended before the index existed are found by
    // caller-side scan fallback.
    bool find_tx_index(const Hash256& txid, uint64_t& offset) const;
    // Address (locking script) index lookup: append indices of blocks paying
    // the given locking script, ascending. Empty when the index has no entry
    // (caller may fall back to a scan for legacy databases).
    std::vector<uint64_t> find_script_blocks(const Bytes& locking_script) const;
    void close();
    bool is_open() const { return db_ != nullptr; }
    const std::string& path() const { return path_; }

private:
    uint64_t stored_count() const;

    std::string path_;
    leveldb::DB* db_ = nullptr;
    uint64_t count_ = 0;
    bool read_only_ = false;
};

} // namespace aurelia
