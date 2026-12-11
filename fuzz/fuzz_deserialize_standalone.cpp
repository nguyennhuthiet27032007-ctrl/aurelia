#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <vector>

#include "coins/sparse_merkle.h"
#include "consensus/params.h"
#include "kernel/chainstate.h"
#include "net/net.h"
#include "net/protocol.h"
#include "node/snapshot_manifest.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "wallet/store.h"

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
    // F66 additions (mirror of fuzz_deserialize.cpp).
    {
        WalletKey wallet;
        (void)parse_wallet_bytes(bytes, wallet, err);
    }
    {
        Bytes decoded;
        (void)decode_auth2_pubkey_message(bytes, decoded, err);
        (void)decode_auth2_sig_message(bytes, decoded, err);
    }
    {
        RpcRequestHead head;
        (void)parse_rpc_request_head(std::string(bytes.begin(), bytes.end()), head);
    }
    {
        ChainState chain(regtest_params());
        std::string cerr;
        if (chain.initialize(cerr)) {
            Block candidate;
            if (candidate.deserialize(bytes)) {
                std::string aerr;
                (void)chain.accept_block(candidate, 2000000000ULL, aerr);
            }
        }
    }
}

int main(int argc, char** argv) {
    // Optional corpus replay: argv[1] = directory of seed files, each fed
    // through exercise() once before the mutation loop (F66 corpus).
    if (argc > 1) {
        std::error_code ec;
        int corpus_files = 0;
        for (const auto& entry : std::filesystem::directory_iterator(argv[1], ec)) {
            if (!entry.is_regular_file()) continue;
            std::ifstream in(entry.path(), std::ios::binary);
            Bytes bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            exercise(bytes);
            ++corpus_files;
        }
        std::printf("corpus files replayed=%d\n", corpus_files);
    }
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
