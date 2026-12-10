#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace aurelia {

using Bytes = std::vector<std::uint8_t>;
using Hash256 = std::array<std::uint8_t, 32>;
using Hash512 = std::array<std::uint8_t, 64>;

inline bool operator==(const Hash256& a, const Hash256& b) { return std::equal(a.begin(), a.end(), b.begin()); }
inline bool operator==(const Hash512& a, const Hash512& b) { return std::equal(a.begin(), a.end(), b.begin()); }
inline bool operator!=(const Hash256& a, const Hash256& b) { return !(a == b); }
inline bool operator!=(const Hash512& a, const Hash512& b) { return !(a == b); }

inline Hash256 zero_hash256() { return Hash256{}; }
inline Hash512 zero_hash512() { return Hash512{}; }
inline bool is_zero(const Hash256& h) { return h == zero_hash256(); }
inline bool is_zero(const Hash512& h) { return h == zero_hash512(); }

std::string hex_encode(const uint8_t* data, size_t len);
std::string hex_encode(const Bytes& bytes);
std::string hex_encode(const Hash256& hash);
std::string hex_encode(const Hash512& hash);

Bytes hex_decode(const std::string& hex);
bool hex_decode_to(const std::string& hex, uint8_t* out, size_t out_len);

} // namespace aurelia
