#include <cstdint>
#include <cstdio>
#include <vector>

#include "coins/sparse_merkle.h"
#include "net/protocol.h"
#include "node/snapshot_manifest.h"
#include "primitives/block.h"
#include "primitives/transaction.h"

using namespace aurelia;

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rng() {
    rng_state += 0x9e3779b97f4a7c15ULL;
    uint64_t z = rng_state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void exercise(const Bytes& bytes) {
    Transaction tx;
    (void)tx.deserialize_full(bytes);
    Transaction tx2;
    (void)tx2.deserialize_no_witness(bytes);
    Block block;
    (void)block.deserialize(bytes);
    NetMessage msg;
    std::string err;
    (void)decode_message(bytes, msg, err);
    HelloPayload hello;
    (void)decode_hello(bytes, hello);
    CompactBlock cb;
    (void)decode_compact_block_payload(bytes, cb, err);
    std::vector<Hash256> ids;
    (void)decode_inventory(bytes, ids, err);
    std::vector<Transaction> txs;
    (void)decode_blocktx_response(bytes, txs, err);
    uint64_t req_height = 0;
    std::vector<uint32_t> req_indices;
    (void)decode_blocktx_request(bytes, req_height, req_indices, err);
    SparseMerkleTree smt;
    (void)smt.deserialize(bytes, err);
    SparseMerkleTree::Proof proof;
    (void)smt.deserialize_proof(bytes, proof, err);
    SnapshotManifest manifest;
    (void)parse_snapshot_manifest(bytes, manifest, err);
}

int main() {
    Bytes valid = [] {
        Transaction tx;
        tx.version = 1;
        tx.chain_id = 2;
        TxInput in;
        in.previous.txid.fill(1);
        in.previous.index = 0;
        in.sig_algorithm = SignatureAlgorithm::kEd25519Legacy;
        in.sig_hash_type = kSigHashAll;
        in.signature.assign(64, 2);
        in.public_key.assign(32, 3);
        tx.inputs.push_back(in);
        TxOutput out;
        out.value = 100;
        out.locking_script = {1, 2, 3, 4};
        tx.outputs.push_back(out);
        return tx.serialize_full();
    }();

    const int iterations = 200000;
    for (int i = 0; i < iterations; ++i) {
        size_t len = static_cast<size_t>(rng() % 2048);
        Bytes bytes(len);
        for (auto& b : bytes) b = static_cast<uint8_t>(rng());
        exercise(bytes);

        if ((i % 4) == 0) {
            Bytes mutated = valid;
            for (int j = 0; j < 8; ++j) {
                if (mutated.empty()) break;
                size_t pos = static_cast<size_t>(rng() % mutated.size());
                mutated[pos] ^= static_cast<uint8_t>(rng());
            }
            if ((rng() & 1) && !mutated.empty()) mutated.resize(rng() % mutated.size());
            exercise(mutated);
        }
    }
    std::printf("fuzz iterations=%d done\n", iterations);
    return 0;
}
