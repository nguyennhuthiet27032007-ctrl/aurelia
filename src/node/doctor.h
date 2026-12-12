#pragma once

#include <cstdint>
#include <string>

#include "consensus/params.h"
#include "util/bytes.h"

namespace aurelia {

// F85 self-repair diagnostics for a block storage directory.
// diagnose_storage opens the LevelDB storage (creating nothing when the
// path exists but is empty — callers check existence first), verifies
// the UTXO snapshot (checksum, tip, UTXO set, revealed index, spent
// key-image set) against a full replay of the stored blocks into a
// scratch ChainState, and reports each check. With repair=true and a
// successful replay, a missing/corrupt/mismatched snapshot is rewritten
// from the replayed state (the previous snapshot remains as the
// loader's fallback). Replay failure (e.g. bodies pruned below a
// corrupt snapshot) is unrecoverable and reported as such.
struct DoctorReport {
    bool opened = false;
    uint64_t stored_blocks = 0;
    bool snapshot_present = false;
    bool snapshot_loads = false;
    std::string snapshot_err;
    uint64_t snapshot_height = 0;
    bool replay_ok = false;
    std::string replay_err;
    uint64_t replay_height = 0;
    bool snapshot_matches_replay = false; // only meaningful when both load
    bool canonical_index_ok = false;
    bool repaired = false;
    std::string repair_err;
    bool healthy() const {
        return opened && replay_ok && (!snapshot_present || snapshot_loads) &&
               (!snapshot_loads || snapshot_matches_replay);
    }
};

DoctorReport diagnose_storage(const std::string& storage_path, const ConsensusParams& params,
                              bool repair);

} // namespace aurelia
