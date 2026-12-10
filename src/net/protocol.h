#pragma once

#include <cstdint>
#include <string>

#include "primitives/block.h"
#include "primitives/transaction.h"
#include "util/bytes.h"
#include "util/serialize.h"

namespace aurelia {

constexpr uint32_t kNetMagic = 0x31525541; // "AUR1" little-endian on wire
constexpr uint32_t kNetVersion = 1;
constexpr size_t kNetHeaderSize = 18;
constexpr size_t kMaxNetPayload = 4u * 1024u * 1024u;

enum class NetMessageType : uint16_t {
    kHello = 1,
    kHelloAck = 2,
    kBlock = 3,
    kTx = 4,
    kPing = 5,
    kPong = 6,
    kGetBlock = 7,
    kBlockNotFound = 8,
    kGetTx = 9,
    kTxNotFound = 10,
    kAuth = 11, // legacy PSK proof (removed; reserved, never sent by current nodes)
    kGetHeaders = 12,
    kHeaders = 13,
    kAuth2Pub = 14, // ML-DSA-65 identity public key exchange (authenticated handshake phase 1)
    kAuth2Sig = 15, // signature over the handshake challenge (phase 2)
    kAddr = 16,     // address gossip for peer discovery
    kGetAddr = 17,  // request the peer's known addresses (gossip is query/response, never unsolicited)
};

struct NetMessage {
    NetMessageType type = NetMessageType::kPing;
    Bytes payload;
};

struct HelloPayload {
    uint32_t chain_id = 0;
    uint32_t version = kNetVersion;
    uint32_t height = 0;
    Hash512 tip_hash{};
    uint64_t nonce = 0;

    Bytes serialize() const;
    bool deserialize(const Bytes& data);
};

Bytes encode_message(NetMessageType type, const Bytes& payload);
bool decode_message(const uint8_t* data, size_t len, NetMessage& out, std::string& err);
bool decode_message(const Bytes& bytes, NetMessage& out, std::string& err);

Bytes encode_hello(const HelloPayload& hello);
bool decode_hello(const Bytes& payload, HelloPayload& out);

Bytes encode_block_payload(const Block& block);
bool decode_block_payload(const Bytes& payload, Block& out);

} // namespace aurelia
