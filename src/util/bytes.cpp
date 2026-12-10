#include "util/bytes.h"

#include <algorithm>
#include <cctype>

namespace aurelia {

std::string hex_encode(const uint8_t* data, size_t len) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0f]);
    }
    return out;
}

std::string hex_encode(const Bytes& bytes) { return hex_encode(bytes.data(), bytes.size()); }
std::string hex_encode(const Hash256& hash) { return hex_encode(hash.data(), hash.size()); }
std::string hex_encode(const Hash512& hash) { return hex_encode(hash.data(), hash.size()); }

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Bytes hex_decode(const std::string& hex) {
    Bytes out;
    out.reserve(hex.size() / 2);
    size_t i = 0;
    if (hex.size() % 2 != 0) return out;
    while (i < hex.size()) {
        int hi = hex_value(hex[i]);
        int lo = hex_value(hex[i + 1]);
        if (hi < 0 || lo < 0) return Bytes{};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
        i += 2;
    }
    return out;
}

bool hex_decode_to(const std::string& hex, uint8_t* out, size_t out_len) {
    Bytes decoded = hex_decode(hex);
    if (decoded.size() != out_len) return false;
    std::copy(decoded.begin(), decoded.end(), out);
    return true;
}

} // namespace aurelia
