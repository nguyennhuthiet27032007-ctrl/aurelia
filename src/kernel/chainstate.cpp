#include "kernel/chainstate.h"

#include <algorithm>
#include <chrono>

#include "consensus/chainwork.h"
#include "consensus/validation.h"
#include "crypto/ring.h"
#include "crypto/signature.h"
#include "script/script.h"

namespace aurelia {

// Genesis timestamp comes from ConsensusParams::genesis_timestamp
// (mainnet/regtest keep the original 1735689600 = 2025-01-01T00:00:00Z).

Block make_genesis(const ConsensusParams& params) {
    Block block;
    block.header.version = kBlockVersion1;
    block.header.previous_hash = zero_hash512();
    block.header.merkle_root = zero_hash512();
    block.header.timestamp = params.genesis_timestamp;
    block.header.target = params.initial_target;
    block.header.nonce = 0;
    block.header.tx_count = 0;
    block.transactions.clear();
    return block;
}

Hash512 genesis_hash_for(const ConsensusParams& params) {
    return make_genesis(params).header.hash();
}

ChainState::ChainState(const ConsensusParams& params) : params_(params) {}

bool ChainState::initialize(std::string& err) {
    if (initialized_) {
        err = "chainstate already initialized";
        return false;
    }
    Block genesis = make_genesis(params_);
    Entry entry;
    entry.block = genesis;
    entry.height = 0;
    entry.chainwork = work_for_target(genesis.header.target);
    entry.parent = zero_hash512();
    stamp_anchor(entry, genesis, 0, nullptr);
    index_.emplace(genesis.header.hash(), std::move(entry));
    tip_hash_ = genesis.header.hash();
    initialized_ = true;
    return true;
}

const Block* ChainState::find_block(const Hash512& hash) const {
    auto it = index_.find(hash);
    return it == index_.end() ? nullptr : &it->second.block;
}

const Block* ChainState::ancestor_at_height(uint32_t height) const {
    if (!initialized_ || height > this->height()) return nullptr;
    const Entry* cur = &index_.at(tip_hash_);
    while (cur->height > height) {
        auto it = index_.find(cur->parent);
        if (it == index_.end()) return nullptr;
        cur = &it->second;
    }
    return cur->height == height ? &cur->block : nullptr;
}

std::vector<uint64_t> ChainState::timestamps_to(const Hash512& block_hash) const {
    std::vector<uint64_t> out;
    Hash512 cur = block_hash;
    while (true) {
        auto it = index_.find(cur);
        if (it == index_.end()) break;
        out.push_back(it->second.block.header.timestamp);
        if (it->second.parent == zero_hash512()) break;
        cur = it->second.parent;
    }
    std::reverse(out.begin(), out.end());
    return out;
}

void ChainState::disconnect_entry(const Entry& entry, CoinsView& view) {
    for (const auto& tx : entry.block.transactions) {
        const Hash256 txid = tx.txid();
        for (size_t i = 0; i < tx.outputs.size(); ++i) {
            view.spend(OutPoint{txid, static_cast<uint32_t>(i)});
        }
    }
    for (const auto& [op, coin] : entry.spent) {
        view.add(op, coin);
    }
}


bool ChainState::rollback_to_hash(const Hash512& target) {
    if (!initialized_) return false;
    {
        // F68: header-only entries have no UTXO/undo data; rolling back
        // into the retained-header segment would corrupt the tip view.
        auto tit = index_.find(target);
        if (tit != index_.end() && tit->second.header_only) return false;
    }
    if (target == tip_hash_) return true;
    // Collect first, mutate only once the target is confirmed on the tip
    // chain, so a failed rollback leaves state untouched.
    std::vector<const Entry*> to_disconnect;
    const Entry* cur = &index_.at(tip_hash_);
    while (cur && cur->block.header.hash() != target) {
        to_disconnect.push_back(cur);
        if (cur->parent == zero_hash512()) return false;
        const auto it = index_.find(cur->parent);
        if (it == index_.end()) return false;
        cur = &it->second;
    }
    if (!cur) return false;
    for (const Entry* e : to_disconnect) disconnect_entry(*e, tip_utxo_);
    tip_hash_ = target;
    tip_revealed_ = revealed_at(target); // F70: index follows the tip back
    tip_key_images_ = key_images_at(target); // F84: image set follows the tip back
    return true;
}

bool ChainState::forget_block(const Hash512& hash) {
    if (hash == tip_hash_) return false;
    return index_.erase(hash) > 0;
}

void ChainState::stamp_anchor(Entry& e, const Block& b, uint32_t h, const Entry* parent) const {
    const uint32_t epoch = params_.difficulty_interval_blocks;
    if (parent == nullptr || epoch == 0 || (epoch != 0 && h % epoch == 0) || !parent->anchor_valid) {
        e.anchor_target = b.header.target;
        e.anchor_time = b.header.timestamp;
        e.anchor_height = h;
        e.anchor_valid = true;
    } else {
        e.anchor_target = parent->anchor_target;
        e.anchor_time = parent->anchor_time;
        e.anchor_height = parent->anchor_height;
        e.anchor_valid = true;
    }
}

Target ChainState::expected_target_for_height(uint32_t /*height*/) const {
    if (!initialized_) return params_.initial_target;
    const Entry& tip = index_.at(tip_hash_);
    return expected_target_for(tip, tip.height + 1);
}

void ChainState::seed_headers(const std::map<Hash512, BlockHeader>& headers_by_hash,
                              const std::map<Hash512, uint32_t>& height_by_hash) {
    // Insert header-only entries first (no UTXO/undo semantics), then stamp
    // ASERT anchors in ascending height order so parent lookups resolve.
    std::vector<std::pair<uint32_t, Hash512>> ordered;
    ordered.reserve(headers_by_hash.size());
    for (const auto& [hash, hdr] : headers_by_hash) {
        if (index_.find(hash) != index_.end()) continue;
        auto hit = height_by_hash.find(hash);
        if (hit == height_by_hash.end()) continue;
        Entry e;
        e.block.header = hdr;
        e.block.transactions.clear();
        e.height = hit->second;
        e.parent = hdr.previous_hash;
        e.header_only = true;
        index_.emplace(hash, std::move(e));
        ordered.push_back({hit->second, hash});
    }
    std::sort(ordered.begin(), ordered.end());
    for (const auto& [h, hash] : ordered) {
        Entry& e = index_.at(hash);
        const Entry* parent = nullptr;
        auto pit = index_.find(e.parent);
        if (pit != index_.end()) parent = &pit->second;
        stamp_anchor(e, e.block, h, parent);
    }
    // Restamp real entries sitting directly above the seeded segment
    // (typically the snapshot tip, self-stamped at seeding time) so their
    // ASERT anchor becomes the true epoch anchor from the header chain
    // instead of the snapshot block itself.
    {
        std::vector<Entry*> reals;
        for (auto& [hash, e] : index_) {
            (void)hash;
            if (!e.header_only) reals.push_back(&e);
        }
        std::sort(reals.begin(), reals.end(),
                  [](const Entry* a, const Entry* b) { return a->height < b->height; });
        const uint32_t epoch = params_.difficulty_interval_blocks;
        for (Entry* e : reals) {
            if (epoch != 0 && e->height % epoch == 0) continue; // epoch start: self anchor is correct
            if (!(e->anchor_valid && e->anchor_height == e->height)) continue; // only self-stamped
            auto pit = index_.find(e->parent);
            if (pit == index_.end() || !pit->second.header_only) continue;
            stamp_anchor(*e, e->block, e->height, &pit->second);
        }
    }
}

Target ChainState::expected_target_for(const Entry& parent, uint32_t height) const {
    const uint32_t interval = params_.difficulty_interval_blocks;
    if (interval == 0) {
        return parent.block.header.target;
    }
    // F68: ASERT-style continuous adjustment from the branch epoch anchor
    // (stamped at acceptance; O(1)). Falls through to the legacy
    // AUR-DIFF-1 walk for unstamped entries (e.g. header-only seeds whose
    // anchor chain is incomplete).
    if (parent.anchor_valid) {
        return asert_next_target(params_, parent.anchor_target, parent.anchor_time,
                                 parent.anchor_height, parent.block.header.timestamp,
                                 parent.height, 96);
    }
    if (height < interval || height % interval != 0) {
        return parent.block.header.target;
    }
    // Anchor is `interval` blocks below this height; parent sits at
    // height-1, so walk (interval-1) parent links from the parent entry.
    const Entry* cur = &parent;
    const uint32_t steps = interval - 1;
    for (uint32_t i = 0; i < steps; ++i) {
        auto it = index_.find(cur->parent);
        if (it == index_.end()) {
            // Anchor not indexed (pruned / snapshot-seeded chain): cannot
            // recompute the retarget; mirror the miner's fallback.
            return parent.block.header.target;
        }
        cur = &it->second;
    }
    if (cur->height != height - interval) {
        return parent.block.header.target;
    }
    return retarget_target(params_, cur->block.header.target, cur->block.header.timestamp,
                           parent.block.header.timestamp);
}

uint64_t ChainState::median_time_past_for(const Hash512& parent_hash) const {
    // median_time_past only consumes the last mtp_blocks timestamps, so walk
    // at most that many ancestors instead of the whole chain (which made
    // block acceptance O(chain length) per block, O(n^2) over a sync).
    std::vector<uint64_t> times;
    times.reserve(params_.mtp_blocks);
    Hash512 cur = parent_hash;
    while (times.size() < params_.mtp_blocks) {
        auto it = index_.find(cur);
        if (it == index_.end()) break;
        times.push_back(it->second.block.header.timestamp);
        if (it->second.parent == zero_hash512()) break;
        cur = it->second.parent;
    }
    std::reverse(times.begin(), times.end());
    return median_time_past(times, params_.mtp_blocks);
}

static uint64_t current_unix_time() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());
}

bool ChainState::initialize_from_snapshot(uint32_t height, const Block& tip_block,
                                          const BigUInt& chainwork, CoinsView utxo,
                                          RevealedKeys revealed, std::string& err,
                                          const std::set<Bytes>* key_images) {
    if (initialized_) {
        err = "chainstate already initialized";
        return false;
    }
    Entry entry;
    entry.block = tip_block;
    entry.height = height;
    entry.chainwork = chainwork;
    entry.parent = tip_block.header.previous_hash;
    stamp_anchor(entry, tip_block, height, nullptr);
    tip_utxo_ = std::move(utxo);
    tip_revealed_ = std::move(revealed);
    snapshot_height_ = height;
    tip_key_images_ = key_images ? *key_images : std::set<Bytes>{};
    tip_hash_ = tip_block.header.hash();
    index_.emplace(tip_hash_, std::move(entry));
    initialized_ = true;
    return true;
}

void ChainState::collect_block_reveals(const Block& block, RevealedKeys& out) {
    for (const auto& tx : block.transactions) {
        for (const auto& in : tx.inputs) {
            if (in.public_key.empty()) continue;
            if (!signature_algorithm_known(in.sig_algorithm)) continue;
            Bytes commitment =
                public_key_commitment(in.sig_algorithm, in.public_key, kScriptCommitmentLen);
            if (commitment.size() == kScriptCommitmentLen) {
                out.emplace(std::move(commitment), in.public_key);
            }
        }
    }
}

std::vector<Bytes> ChainState::collect_block_key_images(const Block& block) {
    std::vector<Bytes> out;
    for (const auto& tx : block.transactions) {
        for (const auto& in : tx.inputs) {
            if (in.sig_hash_type != kSigHashRing) continue;
            RingProofInfo proof;
            if (parse_ring_proof(in.signature, proof)) out.push_back(proof.key_image);
        }
    }
    return out;
}

std::set<Bytes> ChainState::key_images_at(const Hash512& hash) const {
    std::set<Bytes> out;
    std::vector<const Entry*> branch;
    const Entry* cur = nullptr;
    auto it = index_.find(hash);
    if (it != index_.end()) cur = &it->second;
    bool rooted = false;
    while (cur) {
        branch.push_back(cur);
        // F86 scan fix: header-only entries seeded below the snapshot can
        // walk all the way to genesis, which would falsely mark the branch
        // "rooted" and drop the snapshot's key-image set. Stop at the
        // snapshot horizon and merge the snapshot base set below.
        if (snapshot_height_ > 0 && cur->height == snapshot_height_) break;
        if (cur->parent == zero_hash512()) {
            rooted = true;
            break;
        }
        auto pit = index_.find(cur->parent);
        cur = (pit == index_.end()) ? nullptr : &pit->second;
    }
    if (!rooted && snapshot_height_ > 0) {
        // Snapshot-seeded branch: start from the snapshot's image set
        // (tip_key_images_ minus entries above the horizon on the tip
        // chain), then fold in this branch's post-horizon entries.
        out = tip_key_images_;
        const Entry* tcur = index_.find(tip_hash_) != index_.end() ? &index_.at(tip_hash_) : nullptr;
        while (tcur && tcur->height > snapshot_height_) {
            for (const auto& img : tcur->spent_key_images) out.erase(img);
            if (tcur->parent == zero_hash512()) break;
            auto pit = index_.find(tcur->parent);
            tcur = (pit == index_.end()) ? nullptr : &pit->second;
        }
    }
    for (auto rit = branch.rbegin(); rit != branch.rend(); ++rit) {
        for (const auto& img : (*rit)->spent_key_images) out.insert(img);
    }
    return out;
}

RevealedKeys ChainState::revealed_at(const Hash512& hash) const {
    RevealedKeys out;
    std::vector<const Entry*> branch;
    const Entry* cur = nullptr;
    auto it = index_.find(hash);
    if (it != index_.end()) cur = &it->second;
    while (cur) {
        branch.push_back(cur);
        if (cur->parent == zero_hash512()) break;
        auto pit = index_.find(cur->parent);
        cur = (pit == index_.end()) ? nullptr : &pit->second;
    }
    for (auto rit = branch.rbegin(); rit != branch.rend(); ++rit) {
        collect_block_reveals((*rit)->block, out);
    }
    return out;
}

namespace {

void apply_block_unchecked_impl(const Block& blk, uint32_t hgt, CoinsView& view) {
    for (size_t tx_i = 0; tx_i < blk.transactions.size(); ++tx_i) {
        const Transaction& tx = blk.transactions[tx_i];
        const Hash256 txid = tx.txid();
        if (tx_i > 0) {
            for (const auto& in : tx.inputs) view.spend(in.previous);
        }
        for (size_t i = 0; i < tx.outputs.size(); ++i) {
            Coin coin;
            coin.value = tx.outputs[i].value;
            coin.locking_script = tx.outputs[i].locking_script;
            coin.height = hgt;
            coin.coinbase = tx_i == 0;
            view.add(OutPoint{txid, static_cast<uint32_t>(i)}, coin);
        }
    }
}

} // namespace

bool ChainState::accept_block(const Block& block, uint64_t now, std::string& err,
                              std::vector<std::pair<OutPoint, Coin>>* spent_out) {
    if (!initialized_) {
        err = "chainstate not initialized";
        return false;
    }
    Hash512 block_hash = block.header.hash();
    if (index_.find(block_hash) != index_.end()) {
        err = "duplicate block";
        return false;
    }
    auto parent_it = index_.find(block.header.previous_hash);
    if (parent_it == index_.end()) {
        err = "unknown parent block";
        return false;
    }
    if (block.header.tx_count != block.transactions.size()) {
        err = "block tx_count mismatch";
        return false;
    }
    uint32_t height = parent_it->second.height + 1;
    // Difficulty is a consensus rule, not miner policy (F64-01): the block
    // must carry exactly the target the retarget schedule prescribes for
    // its branch. Without this check any miner could ignore retargeting
    // forever and mine at pow_limit. Enforced before both the fast path
    // and the reorganization path below.
    if (!(block.header.target == expected_target_for(parent_it->second, height))) {
        err = "block target does not match expected difficulty target";
        return false;
    }
    uint64_t mtp = median_time_past_for(block.header.previous_hash);
    // now == 0 means "use the local clock". Callers must not pass a synthetic
    // time derived from the block itself: that would disable the
    // future-timestamp consensus rule entirely.
    uint64_t effective_now = now == 0 ? current_unix_time() : now;

    // Reconstruct the parent UTXO view from the tip view via undo walks:
    // disconnect the active tip down to the common ancestor with the parent
    // block, then re-apply the parent branch. Stored blocks were fully
    // validated when accepted, so re-applying them unchecked is sound. The
    // active tip state is only replaced when the new block wins; otherwise
    // the original branch is reconnected exactly (restore_tip).
    auto apply_block_unchecked = [](const Block& blk, uint32_t hgt, CoinsView& view) {
        apply_block_unchecked_impl(blk, hgt, view);
    };
    auto disconnect_block = [](const Entry& entry, CoinsView& view) {
        disconnect_entry(entry, view);
    };

    // Fast path (F54): block extends the current tip. Validation runs over
    // a read-through overlay on tip_utxo_ with no post-view materialization
    // (no whole-UTXO-set copies); only after validation succeeds do we apply
    // the block to the live tip view. A validation failure therefore leaves
    // state untouched, exactly as the copy-based path did. The child always
    // has strictly more chainwork than its parent, so it becomes the tip.
    if (block.header.previous_hash == tip_hash_) {
        RevealedKeys post_revealed;
        std::set<Bytes> post_images;
        if (!validate_block(params_, block, tip_utxo_, height, mtp, effective_now, err, nullptr,
                            &tip_revealed_, &post_revealed, &tip_key_images_, &post_images)) {
            return false;
        }
        tip_revealed_ = std::move(post_revealed);
        tip_key_images_ = std::move(post_images);
        std::vector<std::pair<OutPoint, Coin>> spent;
        for (size_t tx_i = 1; tx_i < block.transactions.size(); ++tx_i) {
            for (const auto& in : block.transactions[tx_i].inputs) {
                if (const Coin* coin = tip_utxo_.get(in.previous)) {
                    spent.emplace_back(in.previous, *coin);
                }
            }
        }
        if (spent_out) *spent_out = spent;
        const BigUInt new_chainwork =
            parent_it->second.chainwork.add(work_for_target(block.header.target));
        Entry entry;
        entry.block = block;
        entry.height = height;
        entry.chainwork = new_chainwork;
        entry.parent = block.header.previous_hash;
        entry.spent = spent;
        entry.spent_key_images = collect_block_key_images(block);
        stamp_anchor(entry, block, height, &parent_it->second);
        index_.emplace(block_hash, std::move(entry));
        apply_block_unchecked(block, height, tip_utxo_);
        tip_hash_ = block_hash;
        return true;
    }


    std::map<Hash512, const Entry*> tip_chain;
    {
        const Entry* cur = &index_.at(tip_hash_);
        while (cur) {
            tip_chain[cur->block.header.hash()] = cur;
            if (cur->parent == zero_hash512()) break;
            auto it = index_.find(cur->parent);
            cur = (it == index_.end()) ? nullptr : &it->second;
        }
    }
    const Entry* common = nullptr;
    {
        const Entry* cur = &parent_it->second;
        while (cur) {
            if (tip_chain.find(cur->block.header.hash()) != tip_chain.end()) {
                common = cur;
                break;
            }
            if (cur->parent == zero_hash512()) break;
            auto it = index_.find(cur->parent);
            cur = (it == index_.end()) ? nullptr : &it->second;
        }
    }
    if (!common) {
        err = "no common ancestor with active tip";
        return false;
    }
    if (common->header_only) {
        // F68: the fork point is in the retained-header segment below the
        // snapshot horizon; its UTXO state is not available, so the
        // parent view cannot be reconstructed. Reject rather than guess.
        err = "reorg across snapshot horizon unsupported";
        return false;
    }

    std::vector<const Entry*> disconnected;
    CoinsView view = tip_utxo_;
    {
        const Entry* cur = &index_.at(tip_hash_);
        while (cur != common) {
            disconnected.push_back(cur);
            disconnect_block(*cur, view);
            auto it = index_.find(cur->parent);
            cur = (it == index_.end()) ? nullptr : &it->second;
        }
    }
    std::vector<const Entry*> to_parent;
    {
        const Entry* cur = &parent_it->second;
        while (cur != common) {
            to_parent.push_back(cur);
            auto it = index_.find(cur->parent);
            cur = (it == index_.end()) ? nullptr : &it->second;
        }
    }
    for (auto it = to_parent.rbegin(); it != to_parent.rend(); ++it) {
        apply_block_unchecked((*it)->block, (*it)->height, view);
    }
    CoinsView parent_view = view;

    const std::set<Bytes> saved_tip_images = tip_key_images_;
    auto restore_tip = [&]() {
        for (const Entry* e : to_parent) disconnect_block(*e, view);
        for (auto it = disconnected.rbegin(); it != disconnected.rend(); ++it) {
            apply_block_unchecked((*it)->block, (*it)->height, view);
        }
        tip_utxo_ = view;
        tip_key_images_ = saved_tip_images;
    };

    CoinsView post_view;
    // F70: the parent branch's revealed-key index, reconstructed from
    // its block history (reorg path is rare; straight-line extension
    // uses the maintained tip index above).
    RevealedKeys parent_revealed = revealed_at(block.header.previous_hash);
    std::set<Bytes> parent_images = key_images_at(block.header.previous_hash);
    RevealedKeys post_revealed;
    std::set<Bytes> post_images;
    if (!validate_block(params_, block, parent_view, height, mtp, effective_now, err,
                        &post_view, &parent_revealed, &post_revealed, &parent_images,
                        &post_images)) {
        restore_tip();
        return false;
    }

    // Undo record: coins this block spends that existed in the parent view.
    // Within-block chained spends are excluded — their coins are created by
    // this block and vanish with it on disconnect.
    std::vector<std::pair<OutPoint, Coin>> spent;
    for (size_t tx_i = 1; tx_i < block.transactions.size(); ++tx_i) {
        for (const auto& in : block.transactions[tx_i].inputs) {
            if (const Coin* coin = parent_view.get(in.previous)) {
                spent.emplace_back(in.previous, *coin);
            }
        }
    }
    if (spent_out) *spent_out = spent;

    const BigUInt new_chainwork =
        parent_it->second.chainwork.add(work_for_target(block.header.target));
    const BigUInt old_tip_work = index_.at(tip_hash_).chainwork;
    Entry entry;
    entry.block = block;
    entry.height = height;
    entry.chainwork = new_chainwork;
    entry.parent = block.header.previous_hash;
    entry.spent = spent;
    entry.spent_key_images = collect_block_key_images(block);
    stamp_anchor(entry, block, height, &parent_it->second);
    index_.emplace(block_hash, std::move(entry));

    if (new_chainwork > old_tip_work) {
        tip_hash_ = block_hash;
        tip_utxo_ = std::move(post_view);
        tip_revealed_ = std::move(post_revealed); // F70: index of the winning branch
        tip_key_images_ = std::move(post_images); // F84: winning branch image set
    } else {
        restore_tip();
    }
    return true;
}

} // namespace aurelia
