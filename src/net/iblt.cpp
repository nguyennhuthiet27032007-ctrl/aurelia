#include "net/iblt.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <queue>

#include "crypto/hash.h"
#include "util/serialize.h"

namespace aurelia {
namespace {

uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

uint64_t load_le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

// Truncated per-id hash for cell verification (64-bit).
uint64_t id_hash(const Hash256& id) {
    const char* domain = "AUR-IBLT-H-v1";
    Hash512 h = sha3_512_pieces(
        {{reinterpret_cast<const uint8_t*>(domain), std::strlen(domain)}, {id.data(), id.size()}});
    return load_le64(h.data());
}

std::array<size_t, 3> cell_indices(const Hash256& id, size_t cell_count) {
    const uint64_t x = load_le64(id.data());
    const uint64_t z1 = splitmix64(x ^ 0xA0761d6478bd642fULL);
    const uint64_t z2 = splitmix64(z1 ^ 0xE7037ed1a0b428dbULL);
    const uint64_t z3 = splitmix64(z2 ^ 0x8EBc6aed2aafbeecULL);
    return {static_cast<size_t>(z1 % cell_count), static_cast<size_t>(z2 % cell_count),
            static_cast<size_t>(z3 % cell_count)};
}

void apply_id(IbltCell& cell, const Hash256& id, uint64_t h, int delta) {
    cell.count = static_cast<int16_t>(cell.count + delta);
    for (size_t i = 0; i < id.size(); ++i) cell.key_sum[i] ^= id[i];
    cell.hash_sum ^= h;
}

} // namespace

IbltSketch iblt_build(const std::vector<Hash256>& ids, size_t cell_count) {
    IbltSketch sk;
    if (cell_count == 0) return sk;
    sk.cells.assign(cell_count, IbltCell{});
    for (const Hash256& id : ids) {
        const uint64_t h = id_hash(id);
        for (size_t idx : cell_indices(id, cell_count)) apply_id(sk.cells[idx], id, h, +1);
    }
    return sk;
}

void iblt_subtract(IbltSketch& sketch, const std::vector<Hash256>& ids) {
    if (sketch.cells.empty()) return;
    const size_t n = sketch.cells.size();
    for (const Hash256& id : ids) {
        const uint64_t h = id_hash(id);
        for (size_t idx : cell_indices(id, n)) apply_id(sketch.cells[idx], id, h, -1);
    }
}

bool iblt_decode(const IbltSketch& sketch_in, std::vector<Hash256>& recovered_positive) {
    recovered_positive.clear();
    if (sketch_in.cells.empty()) return false;
    IbltSketch sk = sketch_in; // peeling mutates
    const size_t n = sk.cells.size();
    std::queue<size_t> pure;
    std::vector<char> in_queue(n, 0);
    auto consider = [&](size_t idx) {
        const IbltCell& c = sk.cells[idx];
        if ((c.count == 1 || c.count == -1) && !in_queue[idx]) {
            pure.push(idx);
            in_queue[idx] = 1;
        }
    };
    for (size_t i = 0; i < n; ++i) consider(i);
    while (!pure.empty()) {
        const size_t idx = pure.front();
        pure.pop();
        in_queue[idx] = 0;
        IbltCell& c = sk.cells[idx];
        if (c.count != 1 && c.count != -1) continue;
        const Hash256 key = c.key_sum;
        const uint64_t h = id_hash(key);
        if (h != c.hash_sum) continue; // false pure cell (collision): skip
        const int sign = c.count;      // +1: sketch-only id; -1: subtracted-only
        if (sign == 1) recovered_positive.push_back(key);
        for (size_t cidx : cell_indices(key, n)) {
            apply_id(sk.cells[cidx], key, h, -sign);
            consider(cidx);
        }
    }
    for (const IbltCell& c : sk.cells) {
        if (!c.empty()) return false;
    }
    return true;
}

size_t iblt_cells_for(size_t responder_count, size_t requester_count) {
    // The actual difference is unknown to both sides; estimate it from
    // the size asymmetry plus a small fraction of the responder set.
    // Provision ~2 cells per expected differing element (peeling needs
    // headroom). Under-provisioning is safe: decode fails and the caller
    // falls back to inventory, so err small — frequent sync rounds have
    // tiny differences, and a wasted small sketch beats a wasted large one.
    const size_t asym =
        responder_count > requester_count ? responder_count - requester_count
                                          : requester_count - responder_count;
    const size_t est_diff = asym + responder_count / 32 + 128;
    size_t cells = 512;
    while (cells < est_diff * 2 && cells < 262144) cells <<= 1;
    return cells;
}

size_t iblt_pow2_ceil(size_t n) {
    size_t c = 512;
    while (c < n && c < 262144) c <<= 1;
    return c;
}

size_t iblt_next_cells(size_t cells_tried, size_t local_count) {
    // Peeling needs substantial headroom over the symmetric difference
    // (measured: ~4 cells/element at 3 hashes), so escalate by 8x. The
    // budget guard keeps the retry sketch under ~2x a full inventory of
    // a comparable-size mempool (64 B/txid): beyond that, fallback wins.
    if (cells_tried == 0) return 0;
    const size_t next = cells_tried * 8;
    if (next > 262144) return 0;
    if (local_count > 0 && next * 42 >= 64 * local_count) return 0;
    return next;
}

Bytes encode_iblt_sketch(const IbltSketch& sketch) {
    Writer w;
    w.u64(sketch.cells.size());
    for (const IbltCell& c : sketch.cells) {
        w.u16(static_cast<uint16_t>(c.count));
        w.bytes(c.key_sum);
        w.u64(c.hash_sum);
    }
    return w.take();
}

bool decode_iblt_sketch(const Bytes& payload, IbltSketch& sketch, std::string& err) {
    sketch.cells.clear();
    try {
        Reader r(payload);
        const uint64_t count = r.u64();
        if (count == 0 || count > 262144) {
            err = "bad iblt cell count";
            return false;
        }
        if (r.remaining() != static_cast<size_t>(count) * 42) {
            err = "bad iblt sketch size";
            return false;
        }
        sketch.cells.reserve(static_cast<size_t>(count));
        for (uint64_t i = 0; i < count; ++i) {
            IbltCell c;
            c.count = static_cast<int16_t>(r.u16());
            if (!r.bytes_into(c.key_sum)) {
                err = "truncated iblt sketch";
                return false;
            }
            c.hash_sum = r.u64();
            sketch.cells.push_back(c);
        }
        return r.empty();
    } catch (const SerializeError&) {
        err = "malformed iblt sketch";
        return false;
    }
}

} // namespace aurelia
