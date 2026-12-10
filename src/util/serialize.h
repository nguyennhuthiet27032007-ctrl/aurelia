#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include "util/bytes.h"

namespace aurelia {

class SerializeError : public std::runtime_error {
public:
    explicit SerializeError(const std::string& msg) : std::runtime_error(msg) {}
};

// Deterministic little-endian serialization for integer fields.
class Writer {
public:
    void u8(uint8_t v) { bytes_.push_back(v); }
    void u16(uint16_t v) {
        bytes_.push_back(static_cast<uint8_t>(v));
        bytes_.push_back(static_cast<uint8_t>(v >> 8));
    }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes_.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i) bytes_.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void i32(int32_t v) { u32(static_cast<uint32_t>(v)); }
    void bytes(const uint8_t* data, size_t len) { bytes_.insert(bytes_.end(), data, data + len); }
    void bytes(const char* data, size_t len) { bytes(reinterpret_cast<const uint8_t*>(data), len); }
    void bytes(const Bytes& data) { bytes(data.data(), data.size()); }
    void bytes(const Hash256& h) { bytes(h.data(), h.size()); }
    void bytes(const Hash512& h) { bytes(h.data(), h.size()); }
    void varint(uint64_t v);
    void compact_size(size_t v) { varint(static_cast<uint64_t>(v)); }
    Bytes take() const { return bytes_; }
    void clear() { bytes_.clear(); }

private:
    Bytes bytes_;
};

// Reader is a non-owning view; the backing buffer must outlive the Reader.
class Reader {
public:
    explicit Reader(const uint8_t* data, size_t len) : data_(data), len_(len) {}
    explicit Reader(const Bytes& bytes) : Reader(bytes.data(), bytes.size()) {}

    bool empty() const { return pos_ == len_; }
    size_t remaining() const { return len_ - pos_; }
    size_t position() const { return pos_; }

    uint8_t u8();
    uint16_t u16();
    uint32_t u32();
    uint64_t u64();
    int32_t i32() { return static_cast<int32_t>(u32()); }
    Bytes bytes(size_t len);
    bool bytes_into(uint8_t* out, size_t len);
    bool bytes_into(Hash256& out);
    bool bytes_into(Hash512& out);
    uint64_t varint();
    size_t compact_size() { return static_cast<size_t>(varint()); }

private:
    const uint8_t* data_;
    size_t len_;
    size_t pos_ = 0;
    void need(size_t n) const;
};

} // namespace aurelia
