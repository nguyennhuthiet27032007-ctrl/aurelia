#include "util/serialize.h"

namespace aurelia {

void Writer::varint(uint64_t v) {
    if (v < 0xfd) {
        u8(static_cast<uint8_t>(v));
    } else if (v <= 0xffff) {
        u8(0xfd);
        u16(static_cast<uint16_t>(v));
    } else if (v <= 0xffffffffULL) {
        u8(0xfe);
        u32(static_cast<uint32_t>(v));
    } else {
        u8(0xff);
        u64(v);
    }
}

void Reader::need(size_t n) const {
    if (remaining() < n) throw SerializeError("unexpected end of serialization");
}

uint8_t Reader::u8() {
    need(1);
    return data_[pos_++];
}

uint16_t Reader::u16() {
    need(2);
    uint16_t v = static_cast<uint16_t>(data_[pos_]) |
                 static_cast<uint16_t>(static_cast<uint16_t>(data_[pos_ + 1]) << 8);
    pos_ += 2;
    return v;
}

uint32_t Reader::u32() {
    need(4);
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(data_[pos_ + i]) << (8 * i);
    pos_ += 4;
    return v;
}

uint64_t Reader::u64() {
    need(8);
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(data_[pos_ + i]) << (8 * i);
    pos_ += 8;
    return v;
}

Bytes Reader::bytes(size_t len) {
    need(len);
    Bytes out(data_ + pos_, data_ + pos_ + len);
    pos_ += len;
    return out;
}

bool Reader::bytes_into(uint8_t* out, size_t len) {
    need(len);
    for (size_t i = 0; i < len; ++i) out[i] = data_[pos_ + i];
    pos_ += len;
    return true;
}

bool Reader::bytes_into(Hash256& out) { return bytes_into(out.data(), out.size()); }
bool Reader::bytes_into(Hash512& out) { return bytes_into(out.data(), out.size()); }

uint64_t Reader::varint() {
    uint8_t prefix = u8();
    if (prefix < 0xfd) return prefix;
    if (prefix == 0xfd) {
        uint64_t v = u16();
        if (v < 0xfd) throw SerializeError("non-canonical varint");
        return v;
    }
    if (prefix == 0xfe) {
        uint64_t v = u32();
        if (v < 0x10000) throw SerializeError("non-canonical varint");
        return v;
    }
    uint64_t v = u64();
    if (v < 0x100000000ULL) throw SerializeError("non-canonical varint");
    return v;
}

} // namespace aurelia
