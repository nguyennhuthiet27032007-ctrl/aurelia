#include "consensus/biguint.h"

#include <algorithm>
#include <stdexcept>

namespace aurelia {

void BigUInt::normalize() {
    while (!limbs_.empty() && limbs_.back() == 0) limbs_.pop_back();
}

BigUInt BigUInt::from_bytes_be(const uint8_t* data, size_t len) {
    BigUInt out;
    size_t pos = len;
    while (pos > 0) {
        size_t take = std::min<size_t>(8, pos);
        pos -= take;
        uint64_t limb = 0;
        for (size_t i = 0; i < take; ++i) {
            limb = (limb << 8) | data[pos + i];
        }
        out.limbs_.push_back(limb);
    }
    out.normalize();
    return out;
}

size_t BigUInt::bit_length() const {
    if (limbs_.empty()) return 0;
    uint64_t top = limbs_.back();
    size_t bits = (limbs_.size() - 1) * 64;
    while (top) {
        ++bits;
        top >>= 1;
    }
    return bits;
}

bool BigUInt::get_bit(size_t bit) const {
    size_t limb = bit / 64;
    if (limb >= limbs_.size()) return false;
    return (limbs_[limb] >> (bit % 64)) & 1ULL;
}

void BigUInt::set_bit(size_t bit) {
    size_t limb = bit / 64;
    if (limbs_.size() <= limb) limbs_.resize(limb + 1, 0);
    limbs_[limb] |= (1ULL << (bit % 64));
}

int BigUInt::compare(const BigUInt& other) const {
    if (limbs_.size() != other.limbs_.size()) return limbs_.size() < other.limbs_.size() ? -1 : 1;
    for (size_t i = limbs_.size(); i-- > 0;) {
        if (limbs_[i] != other.limbs_[i]) return limbs_[i] < other.limbs_[i] ? -1 : 1;
    }
    return 0;
}

BigUInt BigUInt::add(const BigUInt& other) const {
    BigUInt out;
    size_t n = std::max(limbs_.size(), other.limbs_.size());
    out.limbs_.resize(n, 0);
    unsigned __int128 carry = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned __int128 sum = carry;
        if (i < limbs_.size()) sum += limbs_[i];
        if (i < other.limbs_.size()) sum += other.limbs_[i];
        out.limbs_[i] = static_cast<uint64_t>(sum);
        carry = sum >> 64;
    }
    if (carry) out.limbs_.push_back(static_cast<uint64_t>(carry));
    return out;
}

BigUInt BigUInt::sub(const BigUInt& other) const {
    if (*this < other) throw std::underflow_error("BigUInt subtraction underflow");
    BigUInt out;
    out.limbs_.resize(limbs_.size(), 0);
    unsigned __int128 borrow = 0;
    const unsigned __int128 modulus = (unsigned __int128)1 << 64;
    for (size_t i = 0; i < limbs_.size(); ++i) {
        unsigned __int128 ai = limbs_[i];
        unsigned __int128 bi = borrow;
        if (i < other.limbs_.size()) bi += other.limbs_[i];
        if (ai >= bi) {
            out.limbs_[i] = static_cast<uint64_t>(ai - bi);
            borrow = 0;
        } else {
            out.limbs_[i] = static_cast<uint64_t>(modulus + ai - bi);
            borrow = 1;
        }
    }
    out.normalize();
    return out;
}

BigUInt BigUInt::mul(const BigUInt& other) const {
    if (is_zero() || other.is_zero()) return BigUInt{};
    BigUInt out;
    out.limbs_.assign(limbs_.size() + other.limbs_.size() + 1, 0);
    for (size_t i = 0; i < limbs_.size(); ++i) {
        unsigned __int128 carry = 0;
        for (size_t j = 0; j < other.limbs_.size(); ++j) {
            unsigned __int128 cur = out.limbs_[i + j] + carry +
                static_cast<unsigned __int128>(limbs_[i]) * other.limbs_[j];
            out.limbs_[i + j] = static_cast<uint64_t>(cur);
            carry = cur >> 64;
        }
        size_t k = i + other.limbs_.size();
        while (carry) {
            unsigned __int128 cur = static_cast<unsigned __int128>(out.limbs_[k]) + carry;
            out.limbs_[k] = static_cast<uint64_t>(cur);
            carry = cur >> 64;
            ++k;
        }
    }
    out.normalize();
    return out;
}

BigUInt BigUInt::mul_small(uint64_t m) const {
    if (m == 0 || is_zero()) return BigUInt{};
    BigUInt out;
    out.limbs_.resize(limbs_.size() + 1, 0);
    unsigned __int128 carry = 0;
    for (size_t i = 0; i < limbs_.size(); ++i) {
        unsigned __int128 cur = static_cast<unsigned __int128>(limbs_[i]) * m + carry;
        out.limbs_[i] = static_cast<uint64_t>(cur);
        carry = cur >> 64;
    }
    out.limbs_.back() = static_cast<uint64_t>(carry);
    out.normalize();
    return out;
}

BigUInt BigUInt::add_small(uint64_t a) const {
    if (a == 0) return *this;
    BigUInt out = *this;
    if (out.limbs_.empty()) out.limbs_.push_back(0);
    unsigned __int128 carry = a;
    size_t i = 0;
    while (carry && i < out.limbs_.size()) {
        unsigned __int128 cur = static_cast<unsigned __int128>(out.limbs_[i]) + carry;
        out.limbs_[i] = static_cast<uint64_t>(cur);
        carry = cur >> 64;
        ++i;
    }
    if (carry) out.limbs_.push_back(static_cast<uint64_t>(carry));
    return out;
}

std::pair<BigUInt, BigUInt> BigUInt::divmod(const BigUInt& divisor) const {
    if (divisor.is_zero()) throw std::invalid_argument("division by zero");
    if (*this < divisor) return {BigUInt{}, *this};
    BigUInt quotient;
    BigUInt remainder;
    size_t nbits = bit_length();
    for (size_t i = nbits; i-- > 0;) {
        remainder = remainder.mul_small(2);
        if (get_bit(i)) remainder = remainder.add_small(1);
        if (remainder >= divisor) {
            remainder = remainder.sub(divisor);
            quotient.set_bit(i);
        }
    }
    quotient.normalize();
    return {quotient, remainder};
}

bool BigUInt::fits_u64() const { return limbs_.size() <= 1; }

uint64_t BigUInt::to_u64() const {
    if (!fits_u64()) throw std::overflow_error("BigUInt does not fit in uint64_t");
    return limbs_.empty() ? 0 : limbs_[0];
}

Bytes BigUInt::to_bytes_be(size_t len) const {
    size_t min_len = (bit_length() + 7) / 8;
    size_t out_len = std::max(len, min_len);
    Bytes out(out_len, 0);
    for (size_t i = 0; i < limbs_.size(); ++i) {
        uint64_t limb = limbs_[i];
        for (int b = 0; b < 8; ++b) {
            size_t bit_index = i * 64 + b * 8;
            size_t byte_from_lsb = bit_index / 8;
            if (byte_from_lsb < out_len) {
                // Fill from the most significant byte backwards.
                size_t pos = out_len - 1 - byte_from_lsb;
                out[pos] |= static_cast<uint8_t>((limb >> (b * 8)) & 0xff);
            }
        }
    }
    return out;
}

std::string BigUInt::to_hex(size_t len) const {
    Bytes bytes = to_bytes_be(len);
    if (bytes.empty()) return "0";
    return hex_encode(bytes);
}

} // namespace aurelia
