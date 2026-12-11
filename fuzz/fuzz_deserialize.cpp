#include <cstddef>
#include <cstdint>
#include <string>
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
    // F66: wallet file parser, AUTH2 phase parsers, RPC request head.
    {
        aurelia::WalletKey wallet;
        (void)aurelia::parse_wallet_bytes(bytes, wallet, err);
    }
    {
        aurelia::Bytes decoded;
        (void)aurelia::decode_auth2_pubkey_message(bytes, decoded, err);
        (void)aurelia::decode_auth2_sig_message(bytes, decoded, err);
    }
    {
        aurelia::RpcRequestHead head;
        (void)aurelia::parse_rpc_request_head(
            std::string(reinterpret_cast<const char*>(data), size), head);
    }
    // F66: accept_block state transition on a fresh regtest chain (genesis
    // only). Regtest's max target makes the PoW gate pass for arbitrary
    // hashes, so mutated blocks reach tx/state validation — the reachable
    // surface a peer can actually exercise with well-framed blocks.
    {
        aurelia::ChainState chain(aurelia::regtest_params());
        std::string cerr;
        if (chain.initialize(cerr)) {
            aurelia::Block candidate;
            if (candidate.deserialize(bytes)) {
                std::string aerr;
                (void)chain.accept_block(candidate, 2000000000ULL, aerr);
            }
        }
    }
    return 0;
}
