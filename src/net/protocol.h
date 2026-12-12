#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>

#include "primitives/block.h"
#include "primitives/transaction.h"
#include "util/bytes.h"
#include "util/serialize.h"

namespace aurelia {

// Default framing magic (mainnet). Per-network magics live in
// ConsensusParams::network_magic (consensus/params.h); kNetMagic remains
// the mainnet value for existing callers/tests that do not carry params.
constexpr uint32_t kNetMagic = 0x31525541; // "AUR1" little-endian on wire
// Hello protocol versions: 2 = AUTH2 required, 3 = gossip-capable (legacy),
// 4 = genesis-hash aware, 5 = genesis-aware + gossip-capable.
constexpr uint32_t kNetVersion = 1;
constexpr size_t kNetHeaderSize = 18;
// F69: raised from 4 MiB to match the 16 MiWU block-weight ceiling
// (serialized block bytes <= weight by the discount invariant, plus
// per-tx framing prefixes and header slack). A peer must still complete
// AUTH2 before block/tx relay handling; the frame cap only bounds the
// allocation a single message can force.
constexpr size_t kMaxNetPayload = 16u * 1024u * 1024u + 1024u * 1024u;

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
    // Compact block relay (F53, BIP152-style adapted). kCompactBlock carries
    // the header, the full coinbase and 8-byte short ids for the rest;
    // kGetBlockTx/kBlockTx fetch only the transactions the receiver lacks.
    // A compact block is never trusted: the reconstructed block goes
    // through the full existing validation (header hash + merkle + chainstate).
    kCompactBlock = 18,
    kGetCompactBlock = 19,
    kGetBlockTx = 20,
    kBlockTx = 21,
    // Transaction inventory relay (F54). kInv announces txids (empty =
    // "send me your inventory"); kGetData requests specific txids and the
    // peer answers with one kTx (or kTxNotFound) per requested txid, in
    // request order. Pulled during sync connections so mempools converge
    // between sync rounds and compact reconstruction stays warm.
    kInv = 22,
    kGetData = 23,
    // SMT witness fetch (F56): request carries a 32-byte SMT key; response
    // carries server root (64B) + height (u64le) + serialized proof. The
    // proof is verified against the carried root; the root's own trust
    // anchor is the caller's snapshot/manifest knowledge, never the peer.
    kWitnessReq = 24,
    kWitness = 25,
    // IBLT sketch mempool reconciliation (F73 one-way pull; F76 retry
    // hint; F79 bidirectional). kSketchReq carries (our mempool tx count,
    // min-cells hint) as u64le pair (legacy 8-byte form = hint 0); the
    // peer answers either kSketch (IBLT sketch of its mempool, see
    // net/iblt.h) or kInv (small/expensive mempools). On successful
    // decode the requester returns the favor with kSketchBack (its own
    // sketch at the same cell count) before fetching, and the peer
    // back-fetches what it lacks via ordinary kGetData. Decode failure
    // falls back to the kInv exchange.
    kSketchReq = 26,
    kSketch = 27,
    kSketchBack = 28,
    // Mining-pool relay (F79, shares F81): poolserve/poolmine framing
    // lives under a DIFFERENT network magic (see main.cpp kPoolMagic),
    // so these types never collide with peer traffic. Job payload:
    // u64 height || encode_block_payload(template). Submit/share
    // payload: u64 height || u64 nonce. Ack payload: u8 (1 = block
    // accepted, 2 = share accepted (F81), 0 = rejected).
    kPoolJob = 40,
    kPoolSubmit = 41,
    kPoolAck = 42,
    kPoolShare = 43,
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
    // Genesis block hash of the sender's network (F50). Zero in hellos from
    // pre-F50 peers; perform_hello rejects zero/mismatched genesis so nodes
    // on different genesis configurations refuse each other explicitly.
    Hash512 genesis_hash{};

    Bytes serialize() const;
    bool deserialize(const Bytes& data);
};

Bytes encode_message(NetMessageType type, const Bytes& payload, uint32_t magic = kNetMagic);
bool decode_message(const uint8_t* data, size_t len, NetMessage& out, std::string& err,
                    uint32_t magic = kNetMagic);
bool decode_message(const Bytes& bytes, NetMessage& out, std::string& err,
                    uint32_t magic = kNetMagic);

Bytes encode_hello(const HelloPayload& hello);
bool decode_hello(const Bytes& payload, HelloPayload& out);

Bytes encode_block_payload(const Block& block);
bool decode_block_payload(const Bytes& payload, Block& out);

// --- Compact blocks (F53) ---
// Short id: first 8 bytes of SHA3-512("AUR-CB-SHORTID-v1" || txid).
std::array<uint8_t, 8> compact_short_id(const Hash256& txid);

struct CompactBlock {
    BlockHeader header;
    Transaction coinbase;
    std::vector<std::array<uint8_t, 8>> short_ids; // for transactions[1..]
};

// Builds the compact form of a block (requires at least the coinbase tx).
bool build_compact_block(const Block& block, CompactBlock& out);
Bytes encode_compact_block_payload(const CompactBlock& cb);
bool decode_compact_block_payload(const Bytes& payload, CompactBlock& out, std::string& err);

// Reconstructs as much of the block as `available` covers. filled[i] holds
// transaction i when known (filled[0] is always the coinbase); missing
// collects the indices that must be requested via kGetBlockTx. A short id
// occurring twice in the compact block, or colliding between two available
// transactions, is treated as missing for every affected position (safe
// ambiguity handling; the request-by-index path then resolves it).
bool reconstruct_compact_block(const CompactBlock& cb, const std::vector<Transaction>& available,
                               std::vector<std::optional<Transaction>>& filled,
                               std::vector<uint32_t>& missing);

// Assembles the final block once every filled[i] is present.
bool assemble_compact_block(const CompactBlock& cb, std::vector<Transaction> txs, Block& out);

// kGetBlockTx request/response payloads.
Bytes encode_blocktx_request(uint64_t height, const std::vector<uint32_t>& indices);
bool decode_blocktx_request(const Bytes& payload, uint64_t& height, std::vector<uint32_t>& indices,
                            std::string& err);
Bytes encode_blocktx_response(const std::vector<Transaction>& txs);
bool decode_blocktx_response(const Bytes& payload, std::vector<Transaction>& txs, std::string& err);

// Inventory payloads (kInv / kGetData): compact_size count + Hash256 each.
// Empty inventory = inventory request (kInv only).
Bytes encode_inventory(const std::vector<Hash256>& txids);
bool decode_inventory(const Bytes& payload, std::vector<Hash256>& txids, std::string& err);

} // namespace aurelia
