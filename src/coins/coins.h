#pragma once

#include <cstdint>
#include <map>

#include "primitives/outpoint.h"
#include "util/bytes.h"

namespace aurelia {

struct Coin {
    uint64_t value = 0;
    Bytes locking_script;
    uint32_t height = 0;
    bool coinbase = false;
};

class CoinsView {
public:
    bool contains(const OutPoint& outpoint) const { return coins_.find(outpoint) != coins_.end(); }
    const Coin* get(const OutPoint& outpoint) const {
        auto it = coins_.find(outpoint);
        return it == coins_.end() ? nullptr : &it->second;
    }
    void add(const OutPoint& outpoint, const Coin& coin) { coins_[outpoint] = coin; }
    bool spend(const OutPoint& outpoint) { return coins_.erase(outpoint) != 0; }
    size_t size() const { return coins_.size(); }
    bool empty() const { return coins_.empty(); }
    const std::map<OutPoint, Coin>& coins() const { return coins_; }

private:
    std::map<OutPoint, Coin> coins_;
};

} // namespace aurelia
