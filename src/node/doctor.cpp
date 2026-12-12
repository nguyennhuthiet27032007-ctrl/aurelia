#include "node/doctor.h"

#include <set>

#include "kernel/chainstate.h"
#include "node/blockstorage.h"

namespace aurelia {
namespace {

bool coins_equal(const CoinsView& a, const CoinsView& b) {
    if (a.size() != b.size()) return false;
    for (const auto& [op, coin] : a.coins()) {
        const Coin* o = b.get(op);
        if (!o || o->value != coin.value || o->locking_script != coin.locking_script ||
            o->height != coin.height || o->coinbase != coin.coinbase) {
            return false;
        }
    }
    return true;
}

} // namespace

DoctorReport diagnose_storage(const std::string& storage_path, const ConsensusParams& params,
                              bool repair) {
    DoctorReport rep;
    BlockStorage storage;
    std::string err;
    if (!storage.open(storage_path, true, err, params.chain_id)) {
        rep.repair_err = err;
        return rep;
    }
    rep.opened = true;
    rep.stored_blocks = storage.prune_through(); // + retained blocks below

    // Snapshot state (latest, with previous as loader fallback).
    uint64_t snap_index = 0;
    BlockHeader snap_header;
    BigUInt snap_work;
    CoinsView snap_utxo;
    RevealedKeys snap_revealed;
    std::set<Bytes> snap_images;
    // Presence probe: load returns false with err cleared when absent.
    std::string snap_err;
    rep.snapshot_loads = storage.load_utxo_snapshot(snap_index, snap_header, snap_work, snap_utxo,
                                                    snap_revealed, snap_images, snap_err);
    rep.snapshot_present = rep.snapshot_loads || !snap_err.empty();
    rep.snapshot_err = snap_err;
    rep.snapshot_height = rep.snapshot_loads ? snap_index + 1 : 0;

    // Full replay into a scratch chain.
    std::string read_err;
    std::vector<Block> blocks = storage.read_all(read_err);
    rep.stored_blocks += blocks.size();
    ChainState scratch(params);
    std::string rerr;
    bool replay_ok = scratch.initialize(rerr);
    if (replay_ok) {
        for (const auto& block : blocks) {
            if (!scratch.accept_block(block, 0, rerr)) {
                replay_ok = false;
                break;
            }
        }
    }
    rep.replay_ok = replay_ok;
    rep.replay_err = rerr;
    rep.replay_height = replay_ok ? scratch.height() : 0;

    // Canonical index consistency (tip height -> last append index).
    if (replay_ok && rep.stored_blocks > 0) {
        uint64_t append_index = 0;
        rep.canonical_index_ok =
            storage.load_canonical_index(scratch.height(), append_index) == false ||
            append_index + 1 == rep.stored_blocks;
        // load_canonical_index false = no entry stored (append-order
        // fallback is in effect, which is consistent by construction).
    }

    if (replay_ok && rep.snapshot_loads) {
        rep.snapshot_matches_replay =
            snap_header.hash() == scratch.tip().header.hash() &&
            snap_utxo.size() == scratch.utxo().size() && coins_equal(snap_utxo, scratch.utxo()) &&
            snap_revealed == scratch.revealed_keys() &&
            snap_images == scratch.spent_key_images();
    }

    if (repair && replay_ok) {
        const bool needs_repair = !rep.snapshot_loads || !rep.snapshot_matches_replay;
        if (needs_repair && scratch.height() > 0) {
            std::string serr;
            if (storage.store_utxo_snapshot(scratch.height() - 1, scratch.tip().header,
                                            scratch.tip_chainwork(), scratch.utxo(),
                                            scratch.revealed_keys(), scratch.spent_key_images(),
                                            serr)) {
                // F86 safe-repair invariant: never trust the just-written
                // snapshot. Reload it and require exact equality with the
                // replayed state before reporting success; on mismatch the
                // previous snapshot remains the loader's fallback.
                uint64_t vi = 0;
                BlockHeader vh;
                BigUInt vw;
                CoinsView vutxo;
                RevealedKeys vrevealed;
                std::set<Bytes> vimages;
                std::string verr;
                const bool verified =
                    storage.load_utxo_snapshot(vi, vh, vw, vutxo, vrevealed, vimages, verr) &&
                    vh.hash() == scratch.tip().header.hash() && coins_equal(vutxo, scratch.utxo()) &&
                    vrevealed == scratch.revealed_keys() && vimages == scratch.spent_key_images();
                if (!verified) {
                    rep.repair_err = "post-repair verification failed: " +
                                     (verr.empty() ? std::string("state mismatch") : verr);
                } else {
                    rep.repaired = true;
                    rep.snapshot_present = true;
                    rep.snapshot_loads = true;
                    rep.snapshot_matches_replay = true;
                    rep.snapshot_height = scratch.height();
                    rep.snapshot_err.clear();
                }
            } else {
                rep.repair_err = serr;
            }
        }
    }
    return rep;
}

} // namespace aurelia
