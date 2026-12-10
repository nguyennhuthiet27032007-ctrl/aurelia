#include "primitives/block.h"

#include <string>

#include "crypto/hash.h"

namespace aurelia {

Bytes BlockHeader::serialize() const {
    Writer w;
    w.u32(version);
    w.bytes(previous_hash);
    w.bytes(merkle_root);
    w.u64(timestamp);
    w.bytes(target.data(), target.size());
    w.u64(nonce);
    w.u32(tx_count);
    return w.take();
}

bool BlockHeader::deserialize(const Bytes& data) {
    Reader r(data);
    try {
        version = r.u32();
        if (!r.bytes_into(previous_hash)) return false;
        if (!r.bytes_into(merkle_root)) return false;
        timestamp = r.u64();
        if (!r.bytes_into(target.data(), target.size())) return false;
        nonce = r.u64();
        tx_count = r.u32();
        return r.empty();
    } catch (const SerializeError&) {
        return false;
    }
}

Hash512 BlockHeader::hash() const {
    Sha3512 h;
    h.update(reinterpret_cast<const uint8_t*>("AUR-BLOCK-v1"), std::char_traits<char>::length("AUR-BLOCK-v1"));
    Bytes payload = serialize();
    h.update(payload);
    Hash512 out{};
    h.final(out);
    return out;
}

Hash512 Block::merkle_root_from_transactions() const {
    std::vector<Hash256> txids;
    txids.reserve(transactions.size());
    for (const auto& tx : transactions) txids.push_back(tx.txid());
    return merkle_root(txids);
}

Bytes Block::serialize() const {
    Writer w;
    w.bytes(header.serialize());
    w.compact_size(transactions.size());
    for (const auto& tx : transactions) {
        Bytes tx_bytes = tx.serialize_full();
        w.compact_size(tx_bytes.size());
        w.bytes(tx_bytes);
    }
    return w.take();
}

bool Block::deserialize(const Bytes& data) {
    Reader r(data);
    try {
        Bytes header_bytes = r.bytes(216); // fixed BlockHeader size
        if (!header.deserialize(header_bytes)) return false;
        size_t tx_count = r.compact_size();
        if (tx_count != header.tx_count || tx_count > kMaxBlockTransactions) return false;
        transactions.resize(tx_count);
        for (auto& tx : transactions) {
            size_t len = r.compact_size();
            if (len > kMaxTxSize) return false;
            Bytes tx_bytes = r.bytes(len);
            if (!tx.deserialize_full(tx_bytes)) return false;
        }
        return r.empty();
    } catch (const SerializeError&) {
        return false;
    }
}

} // namespace aurelia
