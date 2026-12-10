#pragma once

#include <cstdint>

#include "util/bytes.h"
#include "util/serialize.h"

namespace aurelia {

constexpr uint32_t kCoinbaseIndex = 0xffffffffU;

struct OutPoint {
    Hash256 txid{};
    uint32_t index = 0;

    bool is_null() const { return index == kCoinbaseIndex && txid == zero_hash256(); }
    static OutPoint coinbase() { OutPoint out; out.txid = Hash256{}; out.index = kCoinbaseIndex; return out; }

    void serialize(Writer& w) const;
    static bool deserialize(Reader& r, OutPoint& out);
    bool operator==(const OutPoint& other) const { return txid == other.txid && index == other.index; }
    bool operator<(const OutPoint& other) const {
        if (txid != other.txid) return txid < other.txid;
        return index < other.index;
    }
};

} // namespace aurelia
