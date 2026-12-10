#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "util/bytes.h"

namespace aurelia {

// Minimal unsigned big integer used only for consensus arithmetic (targets,
// chainwork, issuance checks). It is deterministic and has no floating point.
class BigUInt {
public:
    BigUInt() = default;
    explicit BigUInt(uint64_t v) { if (v) limbs_.push_back(v); }

    static BigUInt from_bytes_be(const uint8_t* data, size_t len);
    static BigUInt from_bytes_be(const Bytes& bytes) { return from_bytes_be(bytes.data(), bytes.size()); }

    bool is_zero() const { return limbs_.empty(); }
    size_t bit_length() const;
    bool get_bit(size_t bit) const;
    void set_bit(size_t bit);

    int compare(const BigUInt& other) const;
    bool operator==(const BigUInt& other) const { return compare(other) == 0; }
    bool operator!=(const BigUInt& other) const { return compare(other) != 0; }
    bool operator<(const BigUInt& other) const { return compare(other) < 0; }
    bool operator<=(const BigUInt& other) const { return compare(other) <= 0; }
    bool operator>(const BigUInt& other) const { return compare(other) > 0; }
    bool operator>=(const BigUInt& other) const { return compare(other) >= 0; }

    BigUInt add(const BigUInt& other) const;
    BigUInt sub(const BigUInt& other) const; // requires *this >= other
    BigUInt mul(const BigUInt& other) const;
    BigUInt mul_small(uint64_t m) const;
    BigUInt add_small(uint64_t a) const;
    std::pair<BigUInt, BigUInt> divmod(const BigUInt& divisor) const; // quotient, remainder
    BigUInt operator/(const BigUInt& divisor) const { return divmod(divisor).first; }
    BigUInt operator%(const BigUInt& divisor) const { return divmod(divisor).second; }

    bool fits_u64() const;
    uint64_t to_u64() const;
    Bytes to_bytes_be(size_t len = 0) const; // len=0 -> minimal; len>0 -> left-padded
    std::string to_hex(size_t len = 0) const;

private:
    void normalize();
    std::vector<uint64_t> limbs_; // little-endian, no leading zero limbs
};

} // namespace aurelia
