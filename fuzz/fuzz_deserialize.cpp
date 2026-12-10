#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "coins/sparse_merkle.h"
#include "net/protocol.h"
#include "node/snapshot_manifest.h"
#include "primitives/block.h"
#include "primitives/transaction.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    aurelia::Bytes bytes(data, data + size);
    aurelia::Transaction tx;
    (void)tx.deserialize_full(bytes);
    aurelia::Transaction tx2;
    (void)tx2.deserialize_no_witness(bytes);
    aurelia::Block block;
    (void)block.deserialize(bytes);
    aurelia::NetMessage msg;
    std::string err;
    (void)aurelia::decode_message(bytes, msg, err);
    aurelia::HelloPayload hello;
    (void)aurelia::decode_hello(bytes, hello);
    // F57+: parsers added with compact relay / inventory / witness / SMT.
    aurelia::CompactBlock cb;
    (void)aurelia::decode_compact_block_payload(bytes, cb, err);
    std::vector<aurelia::Hash256> ids;
    (void)aurelia::decode_inventory(bytes, ids, err);
    std::vector<aurelia::Transaction> txs;
    (void)aurelia::decode_blocktx_response(bytes, txs, err);
    uint64_t height = 0;
    std::vector<uint32_t> indices;
    (void)aurelia::decode_blocktx_request(bytes, height, indices, err);
    aurelia::SparseMerkleTree smt;
    (void)smt.deserialize(bytes, err);
    aurelia::SparseMerkleTree::Proof proof;
    (void)smt.deserialize_proof(bytes, proof, err);
    aurelia::SnapshotManifest manifest;
    (void)aurelia::parse_snapshot_manifest(bytes, manifest, err);
    return 0;
}
