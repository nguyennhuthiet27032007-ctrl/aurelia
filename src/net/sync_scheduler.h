#pragma once

#include <cstdint>
#include <deque>
#include <map>

namespace aurelia {

// F81: chunk scheduling with in-round retry for parallel block
// download in sync_from_peer (main.cpp). Callers hold their own
// mutex around every access; this type is a plain state machine.
//
// Chunks are 16-block ranges claimed in height order. A chunk whose
// fetch fails is requeued for another connection (the reporting
// connection is assumed desynced and retires), up to max_attempts
// failures per chunk, instead of aborting the whole sync round
// (the pre-F81 behavior). Retries have claim priority over new
// chunks. A chunk handed back because a foreign worker is shorter
// than the chunk start (F78 height cap) is requeued without
// counting as a failure attempt. The round aborts when a chunk
// exhausts its attempts or when the last live worker retires with
// work outstanding.
struct SyncChunkScheduler {
    uint64_t batch_end = 0;
    uint64_t next_h = 0; // next never-claimed chunk start
    std::deque<uint64_t> retries;
    std::map<uint64_t, int> failures; // chunk start -> failure count
    int in_flight = 0;
    int live_workers = 0;
    bool aborted = false;
    int max_attempts = 3;

    void init(uint64_t start, uint64_t end, int workers) {
        batch_end = end;
        next_h = start;
        live_workers = workers;
    }

    bool done() const { return next_h > batch_end && retries.empty() && in_flight == 0; }

    bool claimable(bool allow_new) const {
        if (aborted) return false;
        if (!retries.empty()) return true;
        return allow_new && next_h <= batch_end;
    }

    // Claims a chunk into in_flight. False when nothing is claimable
    // right now (caller waits on its condition variable).
    bool claim(uint64_t& h0, bool allow_new) {
        if (aborted) return false;
        if (!retries.empty()) {
            h0 = retries.front();
            retries.pop_front();
            ++in_flight;
            return true;
        }
        if (allow_new && next_h <= batch_end) {
            h0 = next_h;
            next_h = batch_end + 1 < h0 + 16 ? batch_end + 1 : h0 + 16;
            ++in_flight;
            return true;
        }
        return false;
    }

    void chunk_succeeded(uint64_t h0) {
        --in_flight;
        failures.erase(h0);
    }

    // Records a fetch failure for h0 and requeues it. Returns true
    // when the round must abort (attempts exhausted).
    bool chunk_failed(uint64_t h0) {
        --in_flight;
        const int a = ++failures[h0];
        if (a >= max_attempts) {
            aborted = true;
            return true;
        }
        retries.push_back(h0);
        return false;
    }

    // Hands a claimed chunk back without a failure attempt (foreign
    // worker shorter than the chunk start). Caller retires next.
    void chunk_handed_back(uint64_t h0) {
        --in_flight;
        retries.push_front(h0);
    }

    void worker_retired() {
        if (live_workers > 0) --live_workers;
        if (live_workers == 0 && !done()) aborted = true;
    }
};

} // namespace aurelia
