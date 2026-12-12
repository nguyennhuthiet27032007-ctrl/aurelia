#include "node/context.h"
#include <iostream>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string_view>

#include "consensus/validation.h"
#include "crypto/hash.h"
#include "crypto/signature.h"
#include "script/script.h"
#include "util/serialize.h"

#ifdef AURELIA_FAULT_INJECT
// Test-only crash point (see blockstorage.cpp): AURELIA_CRASH_AT=<point>
// aborts the process so crash-recovery can be exercised at exact points in
// the snapshot/prune sequence. Never compiled into release builds.
static void fault_crash_point(const char* point) {
    const char* env = std::getenv("AURELIA_CRASH_AT");
    if (env && std::string_view(point) == std::string_view(env)) {
        std::fprintf(stderr, "FAULT-INJECT crash at %s\n", point);
        std::fflush(stderr);
        std::abort();
    }
}
#endif

namespace aurelia {

NodeContext::NodeContext(const ConsensusParams& params) : chain_(params) {}

NodeContext::~NodeContext() {
    stop_janitor_.store(true);
    if (janitor_thread_.joinable()) janitor_thread_.join();
}

void NodeContext::start_janitor() {
    if (janitor_thread_.joinable()) return;
    stop_janitor_.store(false);
    janitor_thread_ = std::thread([this] { janitor_loop(); });
}

void NodeContext::janitor_loop() {
    while (!stop_janitor_.load()) {
        for (int i = 0; i < 30 && !stop_janitor_.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        if (stop_janitor_.load()) break;
        // F86 scan finding: an escaping exception here would terminate the
        // process. The janitor pass is fully contained: log and retry next cycle.
        try {
            std::lock_guard<std::recursive_mutex> lock(mutex_);
            size_t evicted =
                mempool_.purge_expired(std::chrono::steady_clock::now() - std::chrono::hours(1));
            evicted += mempool_.revalidate(chain_.params(), chain_.utxo(), chain_.height() + 1,
                                           &chain_.revealed_keys(), &chain_.spent_key_images());
            if (evicted > 0) {
                std::cerr << "mempool janitor: evicted " << evicted << " stale transaction(s)\n";
            }
        } catch (const std::exception& e) {
            std::cerr << "mempool janitor pass failed (contained): " << e.what() << "\n";
        } catch (...) {
            std::cerr << "mempool janitor pass failed (unknown exception, contained)\n";
        }
    }
}

bool NodeContext::initialize(std::string& err) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!chain_.initialize(err)) return false;
    mmr_ = std::make_unique<UtxoAccumulator>();
    mmr_->rebuild(chain_.utxo());
    mmr_->set_spent_complete(true); // genesis-only chain: empty history is complete
    smt_ = std::make_unique<SparseMerkleTree>();
    smt_->rebuild(chain_.utxo());
    mmr_tip_ = chain_.tip_hash();
    mmr_has_tip_ = true;
    mmr_path_.clear();
    start_janitor();
    return true;
}

bool NodeContext::initialize_with_storage(const std::string& path, std::string& err) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!storage_.open(path, true, err, chain_.params().chain_id)) return false;
    const uint64_t prune_through = storage_.prune_through();
    uint64_t snap_index = 0;
    BlockHeader snap_header;
    BigUInt snap_work;
    CoinsView snap_utxo;
    RevealedKeys snap_revealed;
    std::set<Bytes> snap_key_images;
    std::string snap_err;
    bool have_snapshot = storage_.load_utxo_snapshot(snap_index, snap_header, snap_work,
                                                           snap_utxo, snap_revealed, snap_key_images,
                                                           snap_err);
    uint64_t skip_through = 0;
    bool have_skip = false;
    if (have_snapshot) {
        Block tip_block;
        tip_block.header = snap_header;
        tip_block.transactions.clear();
        // F67-01: verify the sidecar manifest against the snapshot being
        // seeded when a manifest file exists. The LevelDB snapshot itself
        // is checksum-protected, but a snapshot swapped under a valid
        // manifest (or a manifest left stale by a crash between snapshot
        // store and manifest write) was previously trusted silently.
        // Checks are against SNAPSHOT-time state (before replay): network,
        // chain, height, block hash, UTXO count, MMR root (bulk-rebuild is
        // O(n)), and SMT root for bounded UTXO sizes (rebuild is
        // O(n*depth); skipped with the snapshot fast-startup purpose in
        // mind for very large sets). spent_count is not compared: it
        // reflects accumulator history a UTXO-only rebuild cannot
        // reproduce on pruned chains. Remedy for a stale manifest: delete
        // the .snapshot sidecar (startup then trusts the LevelDB snapshot
        // alone, as before).
        {
            const std::string mpath = path + ".snapshot";
            std::error_code mec;
            if (std::filesystem::exists(mpath, mec)) {
                SnapshotManifest mf;
                std::string merr;
                bool manifest_bad = false;
                std::string bad_field;
                auto mmismatch = [&](const char* field) {
                    if (!manifest_bad) {
                        manifest_bad = true;
                        bad_field = field;
                    }
                    return false;
                };
                if (!read_snapshot_manifest_file(mpath, mf, merr)) {
                    manifest_bad = true;
                    bad_field = "unparseable";
                }
                if (!manifest_bad && mf.network_name != chain_.params().network_name)
                    mmismatch("network");
                if (!manifest_bad && mf.chain_id != chain_.params().chain_id) mmismatch("chain_id");
                if (!manifest_bad && mf.height != snap_index + 1) mmismatch("height");
                if (!manifest_bad && mf.block_hash != tip_block.header.hash()) mmismatch("block_hash");
                if (!manifest_bad && mf.utxo_count != snap_utxo.size()) mmismatch("utxo_count");
                if (!manifest_bad) {
                    const std::string mmr_path = path + ".mmr";
                    std::error_code mec2;
                    if (std::filesystem::exists(mmr_path, mec2)) {
                        UtxoAccumulator persisted;
                        std::string merr2;
                        if (persisted.load_from_file(mmr_path, merr2) &&
                            persisted.utxo_root() != mf.mmr_utxo_root) {
                            mmismatch("mmr_utxo_root");
                        }
                    }
                }
                if (!manifest_bad && snap_utxo.size() <= 100000) {
                    SparseMerkleTree tmp_smt;
                    tmp_smt.rebuild(snap_utxo);
                    if (tmp_smt.root() != mf.smt_root) mmismatch("smt_root");
                }
                if (manifest_bad) {
                    // F86 self-repair: a stale/forged manifest must not brick
                    // the node. With bodies retained, discard the snapshot
                    // and replay full history below (the snapshot's own
                    // checksum may be intact while its sidecar is not, and
                    // vice versa). With pruned bodies there is nothing safe
                    // to replay from, so fail closed as before.
                    if (prune_through != 0) {
                        err = "snapshot manifest mismatch on field: " + bad_field +
                              " (block bodies pruned; cannot self-repair)";
                        return false;
                    }
                    std::cerr << "warning: snapshot manifest mismatch on field: " << bad_field
                              << "; discarding snapshot and replaying full history (self-repair)\n";
                    err.clear();
                    have_snapshot = false;
                }
            }
        }
        if (have_snapshot) {
            if (!chain_.initialize_from_snapshot(static_cast<uint32_t>(snap_index + 1), tip_block,
                                                  snap_work, std::move(snap_utxo),
                                                  std::move(snap_revealed), err,
                                                  &snap_key_images)) {
                return false;
            }
            skip_through = snap_index;
            have_skip = true;
        } else {
            if (prune_through != 0 && !snap_err.empty()) {
                err = "UTXO snapshot corrupt and block bodies pruned: " + snap_err;
                return false;
            }
            if (prune_through != 0) {
                err = "block bodies pruned without UTXO snapshot";
                return false;
            }
            if (!chain_.initialize(err)) return false;
        }
    } else {
        if (prune_through != 0 && !snap_err.empty()) {
            err = "UTXO snapshot corrupt and block bodies pruned: " + snap_err;
            return false;
        }
        if (prune_through != 0) {
            err = "block bodies pruned without UTXO snapshot";
            return false;
        }
        if (!chain_.initialize(err)) return false;
    }
    // F68 header retention: ensure the genesis header is stored, then seed
    // header-only entries below the snapshot so anchor/MTP walks remain
    // exact on snapshot-seeded chains (fixes the F65-01 divergence class
    // for chains whose storage was written by this build).
    storage_.store_header_if_absent(make_genesis(chain_.params()).header);
    if (have_snapshot) {
        std::map<Hash512, BlockHeader> hdrs;
        if (storage_.load_all_headers(hdrs)) {
            std::map<Hash512, uint32_t> heights;
            Hash512 cur = snap_header.previous_hash;
            uint64_t hgt = snap_index; // snapshot height is snap_index+1; parent is snap_index
            while (true) {
                auto it = hdrs.find(cur);
                if (it == hdrs.end()) break;
                heights[cur] = static_cast<uint32_t>(hgt);
                if (hgt == 0) break;
                cur = it->second.previous_hash;
                --hgt;
            }
            chain_.seed_headers(hdrs, heights);
        }
    }
    std::string read_err;
    std::vector<Block> blocks = storage_.read_all(read_err);
    uint64_t append_index = prune_through;
    for (const auto& block : blocks) {
        const uint64_t this_index = append_index++;
        if (have_skip && this_index <= skip_through) continue;
        // Historical blocks loaded from disk are in the past; passing 0 lets
        // ChainState apply the future-timestamp rule against the real clock.
        if (!chain_.accept_block(block, 0, err)) {
            err = "storage replay failed at append index " + std::to_string(this_index) +
                  ": " + err +
                  " (database written by an older build may miss blocks accepted via the "
                  "orphan-retry path; resync into a fresh storage to recover)";
            return false;
        }
    }
    if (have_snapshot && prune_through == 0) {
        const char* verify_env = std::getenv("AURELIA_VERIFY_SNAPSHOT");
        if (verify_env && verify_env[0] == '1') {
            // Snapshot verification mode: replay the full retained chain into
            // a scratch chainstate and require identical tip + UTXO state.
            // Only possible when no bodies were pruned (prune_through == 0).
            ChainState verify_chain(chain_.params());
            std::string verr;
            if (!verify_chain.initialize(verr)) {
                err = "snapshot verification init failed: " + verr;
                return false;
            }
            for (const auto& block : blocks) {
                if (!verify_chain.accept_block(block, 0, verr)) {
                    err = "snapshot verification replay failed: " + verr;
                    return false;
                }
            }
            if (verify_chain.tip_hash() != chain_.tip_hash() ||
                verify_chain.height() != chain_.height()) {
                err = "snapshot verification tip mismatch";
                return false;
            }
            const auto& expected = verify_chain.utxo().coins();
            const auto& actual = chain_.utxo().coins();
            if (expected.size() != actual.size()) {
                err = "snapshot verification UTXO size mismatch";
                return false;
            }
            for (const auto& [op, coin] : expected) {
                const auto it_other = actual.find(op);
                const Coin* other = it_other == actual.end() ? nullptr : &it_other->second;
                if (!other || other->value != coin.value ||
                    other->locking_script != coin.locking_script || other->height != coin.height ||
                    other->coinbase != coin.coinbase) {
                    err = "snapshot verification UTXO mismatch";
                    return false;
                }
            }
        }
    }
    if (!read_err.empty()) {
        // Non-fatal: read_all stops at the first missing/corrupt record and
        // returns the intact prefix, which has been accepted above.
        err.clear();
    }
    // Accumulator recovery (F53): adopt the persisted MMR only if its UTXO
    // leaf set matches the replayed state exactly; otherwise rebuild from
    // the live set (spent history then starts empty — documented limit).
    mmr_ = std::make_unique<UtxoAccumulator>();
    mmr_path_ = path + ".mmr";
    {
        UtxoAccumulator persisted;
        std::string merr;
        if (persisted.load_from_file(mmr_path_, merr) &&
            persisted.matches_utxo_set(chain_.utxo())) {
            *mmr_ = std::move(persisted);
        } else {
            mmr_->rebuild(chain_.utxo());
            // Recover spent history from canonical blocks when available
            // (full history unless pruned below the snapshot horizon).
            (void)rebuild_spent_from_chain();
        }
    }
    mmr_tip_ = chain_.tip_hash();
    mmr_has_tip_ = true;
    // SMT recovery (F55): adopt persisted tree only if its leaf set matches
    // the replayed UTXO set exactly; otherwise rebuild from the live view.
    storage_path_ = path;
    smt_path_ = path + ".smt";
    smt_ = std::make_unique<SparseMerkleTree>();
    {
        SparseMerkleTree persisted;
        std::string serr;
        if (persisted.load_from_file(smt_path_, serr) &&
            persisted.matches_coins(chain_.utxo())) {
            *smt_ = std::move(persisted);
        } else {
            smt_->rebuild(chain_.utxo());
        }
    }
    start_janitor();
    return true;
}

bool NodeContext::accept_block(const Block& block, uint64_t now, std::string& err,
                               std::vector<std::pair<OutPoint, Coin>>* spent_out,
                               std::vector<std::pair<Block, std::vector<std::pair<OutPoint, Coin>>>>* accepted_out) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const Hash512 tip_at_entry = chain_.tip_hash();
    const uint32_t height_at_entry = chain_.height();
    std::vector<std::pair<OutPoint, Coin>> top_spent;
    auto* const top_spent_ptr = spent_out ? spent_out : (accepted_out ? &top_spent : nullptr);
    if (!chain_.accept_block(block, now, err, top_spent_ptr)) {
        if (err.find("unknown parent") != std::string::npos) {
            const Hash512 orphan_hash = block.header.hash();
            bool duplicate = false;
            for (const auto& orphan : orphans_) {
                if (orphan.header.hash() == orphan_hash) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                if (orphans_.size() >= 64) orphans_.pop_front();
                orphans_.push_back(block);
            }
        }
        return false;
    }
    if (accepted_out) accepted_out->emplace_back(block, spent_out ? *spent_out : top_spent);
    for (const auto& tx : block.transactions) {
        if (!tx.is_coinbase()) mempool_.remove(tx.txid());
    }
    // F72: dynamic base fee follows the tip's block weight utilization.
    auto note_connected = [&](const Block& b) {
        if (chain_.tip_hash() != b.header.hash()) return;
        size_t w = 0;
        for (const auto& tx : b.transactions) w += tx.weight();
        mempool_.on_block_connected(w, chain_.params().max_block_weight);
    };
    note_connected(block);
    // Retry orphans that may now connect (bounded passes over the pool).
    bool progressed = true;
    while (progressed) {
        progressed = false;
        for (auto it = orphans_.begin(); it != orphans_.end();) {
            std::string oerr;
            std::vector<std::pair<OutPoint, Coin>> ospent;
            if (chain_.accept_block(*it, now, oerr, accepted_out ? &ospent : nullptr)) {
                if (accepted_out) accepted_out->emplace_back(*it, ospent);
                for (const auto& tx : it->transactions) {
                    if (!tx.is_coinbase()) mempool_.remove(tx.txid());
                }
                note_connected(*it);
                it = orphans_.erase(it);
                progressed = true;
            } else {
                ++it;
            }
        }
    }
    // F68 tx-orphan promotion: chained spends parked as orphans may now
    // validate directly against the chain (their parents got confirmed).
    {
        bool progressed = true;
        while (progressed) {
            progressed = false;
            for (const auto& otx : mempool_.orphans()) {
                std::string terr;
                CoinsView sim = chain_.utxo();
                if (validate_transaction(chain_.params(), otx, sim, chain_.height() + 1, terr,
                                         &chain_.revealed_keys()) &&
                    mempool_.fee_admissible(otx, sim, mempool_.total_bytes(), terr) &&
                    mempool_.add(otx, terr)) {
                    mempool_.remove_orphan(otx.txid());
                    progressed = true;
                }
            }
        }
    }
    // Mempool reorg restore (F54): if accepting this block moved the tip to
    // a branch that does not contain the previous tip, transactions from
    // the disconnected branch that are still valid against the new state
    // return to the mempool (oldest first). Conflicting/invalid ones are
    // dropped by accept_transaction's normal validation - this never
    // affects consensus state, only mempool contents.
    if (height_at_entry > 0 && chain_.tip_hash() != tip_at_entry) {
        bool extends = false;
        if (chain_.height() >= height_at_entry) {
            const Block* anc = chain_.ancestor_at_height(height_at_entry);
            extends = anc && anc->header.hash() == tip_at_entry;
        }
        if (!extends) {
            Hash512 cur_new = chain_.tip_hash();
            Hash512 cur_old = tip_at_entry;
            uint32_t h_new = chain_.height();
            uint32_t h_old = height_at_entry;
            while (h_new > h_old) {
                const Block* b = chain_.find_block(cur_new);
                if (!b) break;
                cur_new = b->header.previous_hash;
                --h_new;
            }
            while (h_old > h_new) {
                const Block* b = chain_.find_block(cur_old);
                if (!b) break;
                cur_old = b->header.previous_hash;
                --h_old;
            }
            size_t guard = 0;
            while (cur_new != cur_old && guard++ < 100000) {
                const Block* bn = chain_.find_block(cur_new);
                const Block* bo = chain_.find_block(cur_old);
                if (!bn || !bo) break;
                cur_new = bn->header.previous_hash;
                cur_old = bo->header.previous_hash;
            }
            if (cur_new == cur_old) {
                std::vector<const Block*> branch;
                Hash512 cur = tip_at_entry;
                size_t guard2 = 0;
                while (cur != cur_old && guard2++ < 100000) {
                    const Block* b = chain_.find_block(cur);
                    if (!b) break;
                    branch.push_back(b);
                    cur = b->header.previous_hash;
                }
                for (auto it = branch.rbegin(); it != branch.rend(); ++it) {
                    for (const auto& tx : (*it)->transactions) {
                        if (!tx.is_coinbase()) {
                            std::string rerr;
                            (void)accept_transaction(tx, rerr);
                        }
                    }
                }
            }
        }
    }
    return true;
}

bool NodeContext::accept_block_persist(const Block& block, uint64_t now, std::string& err) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const Hash512 tip_before = chain_.tip_hash();
    const uint32_t height_before = chain_.height();
    std::vector<std::pair<Block, std::vector<std::pair<OutPoint, Coin>>>> accepted;
    if (!accept_block(block, now, err, nullptr, &accepted)) return false;
    if (storage_.is_open()) {
        // Persist EVERY block accepted by this call (top-level plus orphans
        // accepted by the retry), in acceptance order so parents always
        // land before children. Persisting only the top-level block was a
        // brick-the-node bug: a child of a retry-accepted orphan was
        // stored without its parent, and restart replay then failed
        // permanently with "unknown parent block".
        for (auto& [blk, blk_spent] : accepted) {
            std::vector<std::pair<uint64_t, uint64_t>> canonical_updates;
            // Atomic canonical-chain fixup: when this block is on the
            // current tip chain, every height up to it gets its append
            // index in the same batch, so the index can never point at a
            // stale branch after a crash. Side-branch blocks get none.
            uint32_t blk_h = 0;
            if (blk.header.hash() == chain_.tip_hash()) {
                blk_h = chain_.height();
            } else {
                for (uint32_t h = 1; h <= chain_.height(); ++h) {
                    const Block* anc = chain_.ancestor_at_height(h);
                    if (!anc) break;
                    if (anc->header.hash() == blk.header.hash()) {
                        blk_h = h;
                        break;
                    }
                }
            }
            if (blk_h > 0) {
                for (uint32_t h = 1; h <= blk_h; ++h) {
                    const Block* ancestor = chain_.ancestor_at_height(h);
                    if (!ancestor) break;
                    uint64_t idx = 0;
                    if (storage_.find_block_offset(ancestor->header.hash(), idx)) {
                        canonical_updates.emplace_back(h, idx);
                    }
                }
                canonical_updates.emplace_back(blk_h, storage_.block_count());
            }
            if (!storage_.append_block_with_undo(blk, blk_spent, err, canonical_updates)) {
                // Persist failure after in-memory acceptance (F58): roll the
                // in-memory chain back to the pre-call tip and forget the
                // accepted entries, so RAM never reports a tip the disk
                // rejected. Blocks persisted earlier in this same call stay
                // in storage and are replayed on restart; forgetting their
                // index entries here is still correct because restart
                // rebuilds the index from storage. Mempool removals from
                // accept_block are not restored (relay will re-fetch).
                (void)chain_.rollback_to_hash(tip_before);
                for (auto rit = accepted.rbegin(); rit != accepted.rend(); ++rit) {
                    (void)chain_.forget_block(rit->first.header.hash());
                }
                return false;
            }
        }
    }
    // Accumulator maintenance (informational): incremental appends only
    // when the accepted blocks form a straight extension of the previous
    // tip; any reorg/side-branch shape rebuilds from the live UTXO set.
    const bool straight_extension = [&] {
        if (accepted.empty()) return false;
        Hash512 expect_prev = tip_before;
        for (const auto& [blk, blk_spent] : accepted) {
            (void)blk_spent;
            if (!(blk.header.previous_hash == expect_prev)) return false;
            expect_prev = blk.header.hash();
        }
        return expect_prev == chain_.tip_hash();
    }();
    if (mmr_) {
        bool incremental = mmr_has_tip_ && tip_before == mmr_tip_ && straight_extension;
        if (incremental) {
            Hash512 expect_prev = tip_before;
            uint32_t h = height_before;
            for (const auto& [blk, blk_spent] : accepted) {
                if (!(blk.header.previous_hash == expect_prev)) {
                    incremental = false;
                    break;
                }
                expect_prev = blk.header.hash();
                ++h;
            }
            if (incremental && expect_prev != chain_.tip_hash()) incremental = false;
        }
        if (incremental) {
            // Mirror apply_transaction order per tx (spends then outputs) so
            // within-block chained spends are recorded too - blk_spent only
            // carries parent-view coins and would miss them.
            uint32_t h = height_before;
            for (const auto& [blk, blk_spent] : accepted) {
                (void)blk_spent;
                ++h;
                for (const auto& tx : blk.transactions) {
                    if (!tx.is_coinbase()) {
                        for (const auto& in : tx.inputs) {
                            mmr_->append_spent(in.previous);
                            if (smt_) smt_->erase(SparseMerkleTree::outpoint_key(in.previous));
                        }
                    }
                    const Hash256 txid = tx.txid();
                    for (size_t oi = 0; oi < tx.outputs.size(); ++oi) {
                        Coin coin;
                        coin.value = tx.outputs[oi].value;
                        coin.locking_script = tx.outputs[oi].locking_script;
                        coin.height = h;
                        coin.coinbase = tx.is_coinbase();
                        const OutPoint op{txid, static_cast<uint32_t>(oi)};
                        mmr_->append_utxo(op, coin);
                        if (smt_) smt_->set(SparseMerkleTree::outpoint_key(op),
                                            SparseMerkleTree::leaf_value_hash(coin));
                    }
                }
            }
        } else {
            mmr_->rebuild(chain_.utxo());
        }
        if (smt_ && !incremental) {
            smt_->rebuild(chain_.utxo());
        }
        mmr_tip_ = chain_.tip_hash();
        mmr_has_tip_ = true;
    }
    if (storage_.is_open() && chain_.height() != 0 && chain_.height() % 1000 == 0) {
        std::string snap_err;
        const char* no_prune = std::getenv("AURELIA_DISABLE_AUTO_PRUNE");
        uint64_t keep_blocks = 1000;
        if (const char* keep_env = std::getenv("AURELIA_PRUNE_KEEP_BLOCKS")) {
            try {
                keep_blocks = std::stoull(keep_env);
            } catch (...) {
                keep_blocks = 1000;
            }
            if (keep_blocks < 100) keep_blocks = 100;
        }
#ifdef AURELIA_FAULT_INJECT
        fault_crash_point("auto_before_snapshot");
#endif
        const bool snap_ok = snapshot_tip(snap_err);
#ifdef AURELIA_FAULT_INJECT
        fault_crash_point("auto_after_snapshot");
#endif
        if (snap_ok && chain_.height() > keep_blocks &&
            !(no_prune && no_prune[0] == '1')) {
            // Automatic pruning policy: keep the most recent
            // AURELIA_PRUNE_KEEP_BLOCKS bodies (default 1000, min 100);
            // older bodies are deleted once a snapshot covers them, which
            // bounds recoverable reorg depth to the retained window plus
            // the snapshot segment. Archive/seed nodes opt out with
            // AURELIA_DISABLE_AUTO_PRUNE=1.
            std::string prune_err;
            (void)prune_below_height(
                chain_.height() - static_cast<uint32_t>(keep_blocks), prune_err);
#ifdef AURELIA_FAULT_INJECT
            fault_crash_point("auto_after_prune");
#endif
        }
    }
    return true;
}

bool NodeContext::snapshot_tip(std::string& err) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!storage_.is_open()) {
        err = "block storage is not open";
        return false;
    }
    const uint32_t height = chain_.height();
    if (height == 0) {
        err = "nothing to snapshot at genesis";
        return false;
    }
    const bool ok = storage_.store_utxo_snapshot(height - 1, chain_.tip().header,
                                                  chain_.tip_chainwork(), chain_.utxo(),
                                                  chain_.revealed_keys(), chain_.spent_key_images(),
                                                  err);
    if (ok && mmr_ && !mmr_path_.empty()) {
        std::string merr;
        if (!mmr_->save_to_file(mmr_path_, merr)) {
            std::fprintf(stderr, "warning: accumulator persist failed: %s\n", merr.c_str());
        }
    }
    if (ok && smt_ && !smt_path_.empty()) {
        std::string serr;
        if (!smt_->save_to_file(smt_path_, serr)) {
            std::fprintf(stderr, "warning: SMT persist failed: %s\n", serr.c_str());
        }
    }
    if (ok) {
        std::string merr;
        (void)write_current_snapshot_manifest(merr); // best-effort, alongside snapshot
    }
    return ok;
}

Hash512 NodeContext::smt_root() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return smt_ ? smt_->root() : Hash512{};
}

bool NodeContext::smt_proof_for_outpoint(const OutPoint& op, SparseMerkleTree::Proof& out) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return smt_ && smt_->proof_for(SparseMerkleTree::outpoint_key(op), out);
}

bool NodeContext::smt_proof_for_key(const Hash256& key, SparseMerkleTree::Proof& out) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return smt_ && smt_->proof_for(key, out);
}

bool NodeContext::write_current_snapshot_manifest(std::string& err) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (storage_path_.empty()) {
        err = "no storage path (in-memory node)";
        return false;
    }
    SnapshotManifest m;
    m.version = 1;
    m.network_name = chain_.params().network_name;
    m.chain_id = chain_.params().chain_id;
    m.height = chain_.height();
    m.block_hash = chain_.tip_hash();
    m.smt_root = smt_ ? smt_->root() : Hash512{};
    m.mmr_utxo_root = mmr_ ? mmr_->utxo_root() : Hash512{};
    m.utxo_count = chain_.utxo().size();
    m.spent_count = mmr_ ? mmr_->spent_count() : 0;
    return write_snapshot_manifest_file(storage_path_ + ".snapshot", m, err);
}

bool NodeContext::verify_snapshot_manifest(const SnapshotManifest& m, std::string& err) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const ConsensusParams& params = chain_.params();
    auto mismatch = [&](const char* field) {
        err = std::string("snapshot manifest mismatch on field: ") + field;
        return false;
    };
    if (m.version != 1) return mismatch("version");
    if (m.network_name != params.network_name) return mismatch("network");
    if (m.chain_id != params.chain_id) return mismatch("chain_id");
    if (m.height != chain_.height()) return mismatch("height");
    if (m.block_hash != chain_.tip_hash()) return mismatch("block_hash");
    if (m.utxo_count != chain_.utxo().size()) return mismatch("utxo_count");
    if (!smt_ || m.smt_root != smt_->root()) return mismatch("smt_root");
    if (!mmr_ || m.mmr_utxo_root != mmr_->utxo_root()) return mismatch("mmr_utxo_root");
    if (!mmr_ || m.spent_count != mmr_->spent_count()) return mismatch("spent_count");
    return true;
}

Hash512 NodeContext::utxo_accumulator_root(bool spent) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!mmr_) return Hash512{};
    return spent ? mmr_->spent_root() : mmr_->utxo_root();
}

size_t NodeContext::accumulator_utxo_count() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return mmr_ ? mmr_->utxo_count() : 0;
}

size_t NodeContext::accumulator_spent_count() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return mmr_ ? mmr_->spent_count() : 0;
}

bool NodeContext::accumulator_proof_for_utxo(const OutPoint& op, const Coin& coin,
                                             UtxoAccumulator::Proof& out) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return mmr_ && mmr_->proof_for_utxo(op, coin, out);
}

bool NodeContext::accumulator_proof_for_spent(const OutPoint& op,
                                              UtxoAccumulator::Proof& out) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return mmr_ && mmr_->proof_for_spent(op, out);
}

bool NodeContext::accumulator_spent_complete() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return mmr_ && mmr_->spent_complete();
}

bool NodeContext::rebuild_spent_from_chain() {
    if (!mmr_) return false;
    // Walk the canonical ancestry from the tip. In-memory index entries may
    // be header-only after a snapshot restore, so prefer stored block
    // bodies (load_block_by_hash) and fall back to the index. The walk stops
    // at genesis (complete) or at the first body that is neither in memory
    // nor in storage (prune horizon -> incomplete, reported honestly).
    std::vector<Block> canonical; // reverse chronological
    Hash512 cur = chain_.tip_hash();
    bool complete = false;
    while (true) {
        Block blk;
        std::string lerr;
        const Block* src = nullptr;
        if (load_block_by_hash(cur, blk, lerr)) {
            src = &blk;
        } else if (const Block* mem = chain_.find_block(cur)) {
            src = mem;
        }
        if (!src) break;
        const bool is_genesis = src->header.previous_hash == Hash512{};
        canonical.push_back(*src);
        if (is_genesis) {
            complete = true;
            break;
        }
        // Genesis itself is implicit (not a stored record): reaching a block
        // whose parent is the genesis hash means the full spend history has
        // been walked (the genesis block carries no transactions).
        if (src->header.previous_hash == genesis_hash_for(chain_.params())) {
            complete = true;
            break;
        }
        cur = src->header.previous_hash;
    }
    for (auto it = canonical.rbegin(); it != canonical.rend(); ++it) {
        for (size_t ti = 1; ti < it->transactions.size(); ++ti) {
            for (const auto& in : it->transactions[ti].inputs) {
                mmr_->append_spent(in.previous);
            }
        }
    }
    mmr_->set_spent_complete(complete);
    return complete;
}

bool NodeContext::prune_below_height(uint32_t height, std::string& err) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!storage_.is_open()) {
        err = "block storage is not open";
        return false;
    }
    if (height <= 1) return true;
    uint64_t snap_index = 0;
    BlockHeader snap_header;
    BigUInt snap_work;
    CoinsView snap_utxo;
    RevealedKeys snap_revealed; // prune gate only needs height; index unused here
    std::string snap_err;
    if (!storage_.load_utxo_snapshot(snap_index, snap_header, snap_work, snap_utxo,
                                     snap_revealed, snap_err)) {
        err = snap_err.empty() ? "no UTXO snapshot to prune from" : snap_err;
        return false;
    }
    const uint64_t snap_chain_height = snap_index + 1;
    if (height > snap_chain_height) {
        err = "cannot prune above UTXO snapshot height " + std::to_string(snap_chain_height);
        return false;
    }
    return storage_.prune_below(height - 1, err);
}

std::string utxo_digest_hex(const CoinsView& utxo) {
    Writer w;
    const char domain[] = "AUR-UTXO-DIGEST-v1";
    w.bytes(domain, sizeof(domain) - 1);
    w.compact_size(utxo.size());
    for (const auto& [op, coin] : utxo.coins()) {
        w.bytes(op.txid);
        w.u32(op.index);
        w.u64(coin.value);
        w.compact_size(coin.locking_script.size());
        w.bytes(coin.locking_script);
        w.u32(coin.height);
        w.u8(coin.coinbase ? 1 : 0);
    }
    return hex_encode(sha3_256(w.take()));
}

bool NodeContext::load_block_by_height(uint32_t height, Block& out, std::string& err) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!storage_.is_open()) {
        err = "block storage is not open";
        return false;
    }
    if (height == 0) {
        err = "block height not found";
        return false;
    }
    // Preferred: canonical-chain index (chain height -> append index),
    // written atomically with the block when it became the tip.
    uint64_t append_index = 0;
    if (storage_.load_canonical_index(height, append_index) &&
        storage_.read_block_at(append_index, out, err)) {
        return true;
    }
    // Fallback: storage append order matches canonical height for the
    // regtest chain; the stored block at chain height h lives at index h-1.
    err.clear();
    if (!storage_.read_block_at(height - 1, out, err)) {
        err = "block height not found";
        return false;
    }
    return true;
}

bool NodeContext::load_block_by_hash(const Hash512& hash, Block& out, std::string& err) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!storage_.is_open()) {
        err = "block storage is not open";
        return false;
    }
    uint64_t offset = 0;
    if (storage_.find_block_offset(hash, offset)) {
        return storage_.read_block_at(offset, out, err);
    }
    err = "block hash not found";
    return false;
}

bool NodeContext::find_transaction(const Hash256& txid, Transaction& out, uint32_t& height,
                                   std::string& err) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!storage_.is_open()) {
        err = "block storage is not open";
        return false;
    }
    // Fast path: LevelDB transaction index (txid -> append index), populated
    // atomically for every block appended since the index existed.
    uint64_t tx_index = 0;
    if (storage_.find_tx_index(txid, tx_index)) {
        Block block;
        if (storage_.read_block_at(tx_index, block, err)) {
            for (const auto& tx : block.transactions) {
                if (tx.txid() == txid) {
                    out = tx;
                    height = static_cast<uint32_t>(tx_index + 1);
                    return true;
                }
            }
        }
        // Index pointed at a block not containing the txid (should not
        // happen); fall through to the scan below.
    }
    // Fallback scan for legacy databases whose blocks predate the tx index.
    // Height is append index + 1 under the append-order assumption, offset
    // by the prune horizon (read_all starts there).
    std::string read_err;
    std::vector<Block> blocks = storage_.read_all(read_err);
    const uint64_t first = storage_.prune_through();
    for (size_t i = 0; i < blocks.size(); ++i) {
        for (const auto& tx : blocks[i].transactions) {
            if (tx.txid() == txid) {
                out = tx;
                height = static_cast<uint32_t>(first + i + 1);
                return true;
            }
        }
    }
    err = "transaction not found";
    return false;
}

std::vector<std::pair<uint32_t, Transaction>> NodeContext::transactions_for_script(
    const Bytes& locking_script, size_t limit) const {
    std::vector<std::pair<uint32_t, Transaction>> out;
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!storage_.is_open() || limit == 0) return out;
    const std::vector<uint64_t> indices = storage_.find_script_blocks(locking_script);
    if (!indices.empty()) {
        for (const uint64_t idx : indices) {
            Block block;
            std::string err;
            if (!storage_.read_block_at(idx, block, err)) continue;
            for (const auto& tx : block.transactions) {
                for (const auto& o : tx.outputs) {
                    if (o.locking_script == locking_script) {
                        out.emplace_back(static_cast<uint32_t>(idx + 1), tx);
                        break;
                    }
                }
                if (out.size() >= limit) return out;
            }
        }
        return out;
    }
    // Legacy fallback: scan retained blocks (heights are append-order based).
    std::string read_err;
    std::vector<Block> blocks = storage_.read_all(read_err);
    const uint64_t first = storage_.prune_through();
    for (size_t i = 0; i < blocks.size(); ++i) {
        for (const auto& tx : blocks[i].transactions) {
            for (const auto& o : tx.outputs) {
                if (o.locking_script == locking_script) {
                    out.emplace_back(static_cast<uint32_t>(first + i + 1), tx);
                    break;
                }
            }
            if (out.size() >= limit) return out;
        }
    }
    return out;
}

uint32_t NodeContext::chain_height() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return chain_.height();
}

uint32_t NodeContext::chain_id() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return chain_.params().chain_id;
}

Hash512 NodeContext::tip_hash() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return chain_.tip_hash();
}

bool NodeContext::accept_transaction(const Transaction& tx, std::string& err) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    // Mempool acceptance validates against the current UTXO set but does not
    // connect the transaction; block validation remains authoritative.
    CoinsView simulated = chain_.utxo();
    if (!validate_transaction(chain_.params(), tx, simulated, chain_.height() + 1, err,
                              &chain_.revealed_keys(), &chain_.spent_key_images())) {
        // F68 orphan path: if every input exists in the chain+mempool view
        // (chained spend whose parent is mempool-only), park as orphan
        // instead of rejecting. Any other validation failure stands.
        CoinsView widened = chain_.utxo();
        // F70: mempool parents also reveal keys for the widened view.
        RevealedKeys widened_revealed = chain_.revealed_keys();
        for (int pass = 0; pass < 10; ++pass) {
            bool progressed = false;
            for (const auto& mtx : mempool_.transactions()) {
                bool ready = true;
                for (const auto& in : mtx.inputs) {
                    if (!widened.contains(in.previous)) ready = false;
                }
                if (!ready) continue;
                bool applied = false;
                for (const auto& in : mtx.inputs) {
                    if (widened.spend(in.previous)) applied = true;
                }
                if (!applied) continue;
                for (const auto& in : mtx.inputs) {
                    if (!in.public_key.empty() &&
                        signature_algorithm_known(in.sig_algorithm)) {
                        widened_revealed.emplace(
                            public_key_commitment(in.sig_algorithm, in.public_key,
                                                  kScriptCommitmentLen),
                            in.public_key);
                    }
                }
                const Hash256 id = mtx.txid();
                for (size_t i = 0; i < mtx.outputs.size(); ++i) {
                    Coin c;
                    c.value = mtx.outputs[i].value;
                    c.locking_script = mtx.outputs[i].locking_script;
                    c.height = 0;
                    c.coinbase = false;
                    widened.add(OutPoint{id, static_cast<uint32_t>(i)}, c);
                }
                progressed = true;
            }
            if (!progressed) break;
        }
        bool all_present = true;
        for (const auto& in : tx.inputs) {
            if (!widened.contains(in.previous)) all_present = false;
        }
        if (!all_present) return false; // original err stands
        std::string werr;
        if (!validate_transaction(chain_.params(), tx, widened, chain_.height() + 1, werr,
                                  &widened_revealed)) {
            return false;
        }
        if (!mempool_.fee_admissible(tx, widened, mempool_.total_bytes(), err)) return false;
        return mempool_.add_orphan(tx, err);
    }
    if (!mempool_.fee_admissible(tx, simulated, mempool_.total_bytes(), err)) return false;
    if (mempool_.add(tx, err)) return true;
    // F68 RBF-lite: single-conflict replacement when the newcomer pays a
    // strictly higher absolute fee AND a strictly higher fee rate than
    // the conflicting mempool transaction. Policy only (mempool-local);
    // consensus validity is unchanged either way.
    if (auto conflict = mempool_.find_conflict(tx)) {
        const Transaction* old = mempool_.get(*conflict);
        if (old != nullptr) {
            auto fee_of = [&](const Transaction& t) {
                unsigned __int128 in_sum = 0;
                for (const auto& in : t.inputs) {
                    if (const Coin* c = simulated.get(in.previous)) in_sum += c->value;
                }
                unsigned __int128 out_sum = 0;
                for (const auto& o : t.outputs) out_sum += o.value;
                if (in_sum <= out_sum) return static_cast<unsigned __int128>(0);
                return in_sum - out_sum;
            };
            const unsigned __int128 new_fee = fee_of(tx);
            const unsigned __int128 old_fee = fee_of(*old);
            const unsigned __int128 lhs = new_fee * old->serialized_size();
            const unsigned __int128 rhs = old_fee * tx.serialized_size();
            if (new_fee > old_fee && lhs > rhs) {
                mempool_.remove(*conflict);
                std::string add_err;
                if (mempool_.add(tx, add_err)) {
                    err.clear();
                    return true;
                }
                err = add_err;
                return false;
            }
        }
    }
    return false;
}

} // namespace aurelia
