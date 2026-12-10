#include "net/protocol.h"

#include "crypto/hash.h"

namespace aurelia {

static uint32_t checksum_u32(const uint8_t* data, size_t len) {
    Hash512 h = sha3_512(data, len);
    return static_cast<uint32_t>(h[0]) | (static_cast<uint32_t>(h[1]) << 8) |
           (static_cast<uint32_t>(h[2]) << 16) | (static_cast<uint32_t>(h[3]) << 24);
}

Bytes HelloPayload::serialize() const {
    Writer w;
    w.u32(chain_id);
    w.u32(version);
    w.u32(height);
    w.bytes(tip_hash);
    w.u64(nonce);
    w.bytes(genesis_hash);
    return w.take();
}

bool HelloPayload::deserialize(const Bytes& data) {
    Reader r(data);
    try {
        chain_id = r.u32();
        version = r.u32();
        height = r.u32();
        if (!r.bytes_into(tip_hash)) return false;
        nonce = r.u64();
        // Genesis hash is appended by F50+ peers. Tolerate its absence here
        // (legacy hello -> zero genesis); the network validation in
        // perform_hello then rejects it with an explicit mismatch error.
        genesis_hash.fill(0);
        if (!r.empty()) {
            if (!r.bytes_into(genesis_hash)) return false;
        }
        return r.empty();
    } catch (const SerializeError&) {
        return false;
    }
}

Bytes encode_message(NetMessageType type, const Bytes& payload, uint32_t magic) {
    if (payload.size() > kMaxNetPayload) return {};
    Writer head;
    head.u32(magic);
    head.u32(kNetVersion);
    head.u16(static_cast<uint16_t>(type));
    head.u32(static_cast<uint32_t>(payload.size()));
    Bytes head_bytes = head.take();
    Bytes framed = head_bytes;
    framed.insert(framed.end(), payload.begin(), payload.end());
    uint32_t sum = checksum_u32(framed.data(), framed.size());
    Writer w;
    w.bytes(head_bytes);
    w.u32(sum);
    w.bytes(payload);
    return w.take();
}

bool decode_message(const uint8_t* data, size_t len, NetMessage& out, std::string& err,
                    uint32_t expected_magic) {
    if (len < kNetHeaderSize) {
        err = "message too short";
        return false;
    }
    Reader r(data, len);
    try {
        uint32_t wire_magic = r.u32();
        uint32_t version = r.u32();
        uint16_t type = r.u16();
        uint32_t payload_len = r.u32();
        uint32_t stored_sum = r.u32();
        if (wire_magic != expected_magic) {
            err = "bad magic (wrong network?)";
            return false;
        }
        if (version != kNetVersion) {
            err = "unsupported net version";
            return false;
        }
        if (payload_len > kMaxNetPayload || payload_len != r.remaining()) {
            err = "bad payload length";
            return false;
        }
        Bytes preimage(data, data + kNetHeaderSize - 4);
        preimage.insert(preimage.end(), data + kNetHeaderSize, data + kNetHeaderSize + payload_len);
        uint32_t expect = checksum_u32(preimage.data(), preimage.size());
        if (stored_sum != expect) {
            err = "checksum mismatch";
            return false;
        }
        out.type = static_cast<NetMessageType>(type);
        out.payload = r.bytes(payload_len);
        return true;
    } catch (const SerializeError& e) {
        err = e.what();
        return false;
    }
}

bool decode_message(const Bytes& bytes, NetMessage& out, std::string& err, uint32_t magic) {
    return decode_message(bytes.data(), bytes.size(), out, err, magic);
}

Bytes encode_hello(const HelloPayload& hello) { return hello.serialize(); }
bool decode_hello(const Bytes& payload, HelloPayload& out) { return out.deserialize(payload); }

Bytes encode_block_payload(const Block& block) { return block.serialize(); }
bool decode_block_payload(const Bytes& payload, Block& out) { return out.deserialize(payload); }

} // namespace aurelia
