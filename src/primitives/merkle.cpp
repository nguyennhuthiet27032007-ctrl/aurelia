#include "primitives/merkle.h"

#include <string>

namespace aurelia {

static Hash512 hash_domain(const char* domain, const uint8_t* data, size_t len) {
    Sha3512 h;
    h.update(reinterpret_cast<const uint8_t*>(domain), std::char_traits<char>::length(domain));
    h.update(data, len);
    Hash512 out{};
    h.final(out);
    return out;
}

Hash512 merkle_leaf(const Hash256& txid) {
    return hash_domain("AUR-MERKLE-LEAF-v1", txid.data(), txid.size());
}

Hash512 merkle_root(const std::vector<Hash256>& txids) {
    if (txids.empty()) return zero_hash512();
    std::vector<Hash512> level;
    level.reserve(txids.size());
    for (const auto& id : txids) level.push_back(merkle_leaf(id));
    while (level.size() > 1) {
        std::vector<Hash512> next;
        next.reserve((level.size() + 1) / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            const Hash512& left = level[i];
            const Hash512& right = (i + 1 < level.size()) ? level[i + 1] : level[i];
            Bytes payload;
            payload.reserve(left.size() + right.size());
            payload.insert(payload.end(), left.begin(), left.end());
            payload.insert(payload.end(), right.begin(), right.end());
            next.push_back(hash_domain("AUR-MERKLE-NODE-v1", payload.data(), payload.size()));
        }
        level.swap(next);
    }
    return level[0];
}

bool merkle_is_mutated(const std::vector<Hash256>& txids) {
    if (txids.size() <= 1) return false;
    std::vector<Hash512> level;
    level.reserve(txids.size());
    for (const auto& id : txids) level.push_back(merkle_leaf(id));
    while (level.size() > 1) {
        // Odd-sized level: the last node is duplicated when paired. If it is
        // identical to its predecessor, a list with the last txid duplicated
        // hashes to the same root (mutation ambiguity).
        if (level.size() % 2 == 1 && level[level.size() - 1] == level[level.size() - 2]) {
            return true;
        }
        std::vector<Hash512> next;
        next.reserve((level.size() + 1) / 2);
        for (size_t i = 0; i + 1 < level.size(); i += 2) {
            // Combining two identical hashes is likewise ambiguous.
            if (level[i] == level[i + 1]) return true;
            Bytes payload;
            payload.reserve(level[i].size() + level[i + 1].size());
            payload.insert(payload.end(), level[i].begin(), level[i].end());
            payload.insert(payload.end(), level[i + 1].begin(), level[i + 1].end());
            next.push_back(hash_domain("AUR-MERKLE-NODE-v1", payload.data(), payload.size()));
        }
        if (level.size() % 2 == 1) {
            const Hash512& last = level.back();
            Bytes payload;
            payload.reserve(last.size() * 2);
            payload.insert(payload.end(), last.begin(), last.end());
            payload.insert(payload.end(), last.begin(), last.end());
            next.push_back(hash_domain("AUR-MERKLE-NODE-v1", payload.data(), payload.size()));
        }
        level.swap(next);
    }
    return false;
}


bool merkle_root_checked(const std::vector<Hash256>& txids, Hash512& root_out) {
    if (txids.empty()) {
        root_out = zero_hash512();
        return true;
    }
    std::vector<Hash512> level;
    level.reserve(txids.size());
    for (const auto& id : txids) level.push_back(merkle_leaf(id));
    while (level.size() > 1) {
        if (level.size() % 2 == 1 && level[level.size() - 1] == level[level.size() - 2]) {
            return false;
        }
        std::vector<Hash512> next;
        next.reserve((level.size() + 1) / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            const Hash512& left = level[i];
            const bool has_right = i + 1 < level.size();
            const Hash512& right = has_right ? level[i + 1] : level[i];
            if (has_right && left == right) return false;
            Bytes payload;
            payload.reserve(left.size() + right.size());
            payload.insert(payload.end(), left.begin(), left.end());
            payload.insert(payload.end(), right.begin(), right.end());
            next.push_back(hash_domain("AUR-MERKLE-NODE-v1", payload.data(), payload.size()));
        }
        level.swap(next);
    }
    root_out = level[0];
    return true;
}

} // namespace aurelia
