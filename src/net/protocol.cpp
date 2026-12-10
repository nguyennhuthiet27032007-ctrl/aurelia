#include "net/protocol.h"

#include <map>
#include <set>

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


std::array<uint8_t, 8> compact_short_id(const Hash256& txid) {
    Writer w;
    w.bytes("AUR-CB-SHORTID-v1", 17);
    w.bytes(txid);
    const Hash512 h = sha3_512(w.take());
    std::array<uint8_t, 8> out{};
    std::copy(h.begin(), h.begin() + 8, out.begin());
    return out;
}

bool build_compact_block(const Block& block, CompactBlock& out) {
    if (block.transactions.empty()) return false;
    out.header = block.header;
    out.coinbase = block.transactions.front();
    out.short_ids.clear();
    out.short_ids.reserve(block.transactions.size() - 1);
    for (size_t i = 1; i < block.transactions.size(); ++i) {
        out.short_ids.push_back(compact_short_id(block.transactions[i].txid()));
    }
    return true;
}

Bytes encode_compact_block_payload(const CompactBlock& cb) {
    Writer w;
    w.bytes(cb.header.serialize());
    const Bytes coinbase = cb.coinbase.serialize_full();
    w.compact_size(coinbase.size());
    w.bytes(coinbase);
    w.compact_size(cb.short_ids.size());
    for (const auto& sid : cb.short_ids) w.bytes(sid.data(), sid.size());
    return w.take();
}

bool decode_compact_block_payload(const Bytes& payload, CompactBlock& out, std::string& err) {
    constexpr size_t kHeaderWireSize = 4 + 64 + 64 + 8 + 64 + 8 + 4; // BlockHeader::serialize
    if (payload.size() < kHeaderWireSize) {
        err = "compact block too short";
        return false;
    }
    Bytes header_bytes(payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(kHeaderWireSize));
    if (!out.header.deserialize(header_bytes)) {
        err = "bad compact block header";
        return false;
    }
    Reader r(payload);
    try {
        (void)r.bytes(kHeaderWireSize);
        const size_t coinbase_len = r.compact_size();
        if (coinbase_len == 0 || coinbase_len > kMaxNetPayload) {
            err = "bad compact coinbase length";
            return false;
        }
        const Bytes coinbase = r.bytes(coinbase_len);
        if (!out.coinbase.deserialize_full(coinbase)) {
            err = "bad compact coinbase transaction";
            return false;
        }
        const size_t count = r.compact_size();
        if (count > 100000 || r.remaining() != count * 8) {
            err = "bad compact short-id count";
            return false;
        }
        if (out.header.tx_count != count + 1) {
            err = "compact tx_count mismatch";
            return false;
        }
        out.short_ids.clear();
        for (size_t i = 0; i < count; ++i) {
            std::array<uint8_t, 8> sid{};
            const Bytes sid_bytes = r.bytes(8);
            std::copy(sid_bytes.begin(), sid_bytes.end(), sid.begin());
            out.short_ids.push_back(sid);
        }
        return true;
    } catch (const SerializeError&) {
        err = "malformed compact block payload";
        return false;
    }
}

bool reconstruct_compact_block(const CompactBlock& cb, const std::vector<Transaction>& available,
                               std::vector<std::optional<Transaction>>& filled,
                               std::vector<uint32_t>& missing) {
    filled.clear();
    missing.clear();
    filled.resize(cb.short_ids.size() + 1);
    filled[0] = cb.coinbase;
    // Duplicate short ids inside the compact block are ambiguous: every
    // affected position goes to the missing list (resolved by index).
    std::map<std::array<uint8_t, 8>, size_t> sid_occurrences;
    for (const auto& sid : cb.short_ids) ++sid_occurrences[sid];
    // Map available transactions by short id; collisions among available
    // transactions are likewise ambiguous and never guessed.
    std::map<std::array<uint8_t, 8>, const Transaction*> by_short_id;
    std::set<std::array<uint8_t, 8>> ambiguous;
    for (const auto& tx : available) {
        const auto sid = compact_short_id(tx.txid());
        if (!by_short_id.emplace(sid, &tx).second) ambiguous.insert(sid);
    }
    for (size_t i = 0; i < cb.short_ids.size(); ++i) {
        const auto& sid = cb.short_ids[i];
        const uint32_t pos = static_cast<uint32_t>(i + 1);
        const auto it = by_short_id.find(sid);
        if (sid_occurrences[sid] > 1 || ambiguous.count(sid) || it == by_short_id.end()) {
            missing.push_back(pos);
        } else {
            filled[i + 1] = *it->second;
        }
    }
    return true;
}

bool assemble_compact_block(const CompactBlock& cb, std::vector<Transaction> txs, Block& out) {
    if (txs.size() != cb.short_ids.size() + 1) return false;
    out.header = cb.header;
    out.transactions = std::move(txs);
    return out.check_tx_count();
}

Bytes encode_blocktx_request(uint64_t height, const std::vector<uint32_t>& indices) {
    Writer w;
    w.u64(height);
    w.u32(static_cast<uint32_t>(indices.size()));
    for (const uint32_t idx : indices) w.u32(idx);
    return w.take();
}

bool decode_blocktx_request(const Bytes& payload, uint64_t& height, std::vector<uint32_t>& indices,
                            std::string& err) {
    Reader r(payload);
    try {
        height = r.u64();
        const uint32_t count = r.u32();
        if (count > 100000 || r.remaining() != static_cast<size_t>(count) * 4) {
            err = "bad blocktx request count";
            return false;
        }
        indices.clear();
        for (uint32_t i = 0; i < count; ++i) indices.push_back(r.u32());
        return true;
    } catch (const SerializeError&) {
        err = "malformed blocktx request";
        return false;
    }
}

Bytes encode_blocktx_response(const std::vector<Transaction>& txs) {
    Writer w;
    w.compact_size(txs.size());
    for (const auto& tx : txs) {
        const Bytes raw = tx.serialize_full();
        w.compact_size(raw.size());
        w.bytes(raw);
    }
    return w.take();
}

bool decode_blocktx_response(const Bytes& payload, std::vector<Transaction>& txs, std::string& err) {
    Reader r(payload);
    txs.clear();
    try {
        const size_t count = r.compact_size();
        if (count > 100000) {
            err = "bad blocktx response count";
            return false;
        }
        for (size_t i = 0; i < count; ++i) {
            const size_t len = r.compact_size();
            if (len == 0 || len > kMaxNetPayload) {
                err = "bad blocktx response tx length";
                return false;
            }
            Transaction tx;
            if (!tx.deserialize_full(r.bytes(len))) {
                err = "bad transaction in blocktx response";
                return false;
            }
            txs.push_back(std::move(tx));
        }
        if (!r.empty()) {
            err = "trailing bytes in blocktx response";
            return false;
        }
        return true;
    } catch (const SerializeError&) {
        err = "malformed blocktx response";
        return false;
    }
}


Bytes encode_inventory(const std::vector<Hash256>& txids) {
    Writer w;
    w.compact_size(txids.size());
    for (const auto& id : txids) w.bytes(id);
    return w.take();
}

bool decode_inventory(const Bytes& payload, std::vector<Hash256>& txids, std::string& err) {
    Reader r(payload);
    txids.clear();
    try {
        const size_t count = r.compact_size();
        if (count > 2000 || r.remaining() != count * 32) {
            err = "bad inventory count";
            return false;
        }
        for (size_t i = 0; i < count; ++i) {
            Hash256 id;
            if (!r.bytes_into(id)) {
                err = "truncated inventory";
                return false;
            }
            txids.push_back(id);
        }
        return true;
    } catch (const SerializeError&) {
        err = "malformed inventory payload";
        return false;
    }
}

} // namespace aurelia
