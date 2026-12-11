#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "util/bytes.h"

namespace aurelia {

// F73: Invertible Bloom Lookup Table (IBLT) set sketch for mempool
// reconciliation, Erlay-style (Bitcoin Core has this as research; it is
// not deployed in production Core). One party sketches its txid set;
// the other subtracts its own set and peels the sketch to recover the
// *difference* — bandwidth O(|difference|) instead of O(|mempool|)
// for a full inventory announcement. A failed peel falls back to the
// existing inventory exchange, so the sketch is purely an optimization
// layer: it can waste one sketch, never correctness.
//
// Cell: int16 count (+1/-1 contributions) + 32-byte key XOR + 8-byte
// truncated-hash XOR (first 64 bits of SHA3-512(domain || txid)).
// Wire size per cell: 42 bytes. Each txid hashes to 3 cells.

struct IbltCell {
    int16_t count = 0;
    Hash256 key_sum{};
    uint64_t hash_sum = 0;
    bool empty() const { return count == 0 && hash_sum == 0 && key_sum == Hash256{}; }
};

struct IbltSketch {
    std::vector<IbltCell> cells;
};

// Builds a sketch of `ids` with `cell_count` cells (power-of-two not
// required). Duplicate ids in the input are counted once per occurrence
// by the caller contract: callers pass sets (mempool txids are unique).
IbltSketch iblt_build(const std::vector<Hash256>& ids, size_t cell_count);

// Subtracts each id's contributions from the sketch in place (the
// requester's own set). Counts may go negative for requester-only ids.
void iblt_subtract(IbltSketch& sketch, const std::vector<Hash256>& ids);

// Peels a subtracted sketch. On success returns true and fills
// `recovered_positive` with the ids present in the sketch's original
// set but not subtracted (responder-only txids). On failure (peeling
// stalls with residue) returns false; caller falls back.
bool iblt_decode(const IbltSketch& sketch, std::vector<Hash256>& recovered_positive);

// Sketch sizing heuristic: cells needed grows with the *expected
// difference*, which neither side knows; estimate from the set-size
// asymmetry plus a small fraction of the responder set (frequent sync
// rounds have tiny differences; under-provisioning safely falls back).
// Result is a power of two clamped to [512, 262144].
size_t iblt_cells_for(size_t responder_count, size_t requester_count);

// F76 escalation policy: after a failed decode, retry once with 8x cells
// (peeling headroom is hungry: measured ~4 cells per differing element
// at 3 hashes) — but only while the retry sketch stays cheaper than
// ~2x a full inventory of a comparable-size mempool (32 B/txid);
// beyond that the inventory fallback is the right answer. Returns 0
// to give up.
size_t iblt_next_cells(size_t cells_tried, size_t local_count);

// Smallest power of two >= n, clamped to [512, 262144].
size_t iblt_pow2_ceil(size_t n);

// Wire payload: u64 cell_count || cells(count i16 LE, key_sum 32B,
// hash_sum u64 LE). Decode rejects truncation and oversized counts.
Bytes encode_iblt_sketch(const IbltSketch& sketch);
bool decode_iblt_sketch(const Bytes& payload, IbltSketch& sketch, std::string& err);

} // namespace aurelia
