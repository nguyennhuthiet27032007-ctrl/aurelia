// Adversarial peer tool (F66 campaign): connects to a real Aurelia serve
// node over TCP, completes the real AUTH2 handshake with its own throwaway
// identity, then delivers ONE crafted block (per mode). The honest node
// must reject every mode except `validblock`.
//
// Modes:
//   validblock     well-formed block extending the advertised tip (control)
//   badtarget      target = expected/2 with valid PoW for that target
//   badpow         target = expected/2 without meeting it
//   badmerkle      corrupted merkle root (PoW ground over the corrupt root)
//   badts_past     timestamp far in the past (<= median time past)
//   badts_future   timestamp far in the future (> now + max_future)
//   unknownparent  previous_hash = 0 (parent not in index)
//   badtxcount     header tx_count lies about the transaction list
//
// Usage: adversarial_peer <mode> <host> <port> [identity_file]
// Exit: 0 = crafted message sent (acceptance is judged by the controller
// via observer sync, not here), 2 = connect/handshake/send failure.
#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>

#include <sodium.h>

#include "consensus/chainwork.h"
#include "consensus/params.h"
#include "consensus/subsidy.h"
#include "crypto/hash.h"
#include "crypto/signature.h"
#include "kernel/chainstate.h"
#include "mining/miner.h"
#include "net/net.h"
#include "primitives/block.h"
#include "script/script.h"

using namespace aurelia;

int main(int argc, char** argv) {
    if (argc < 4) {
        std::cerr << "usage: adversarial_peer <mode> <host> <port> [identity_file]\n";
        return 2;
    }
    const std::string mode = argv[1];
    const std::string host = argv[2];
    const uint16_t port = static_cast<uint16_t>(std::stoul(argv[3]));
    const std::string identity_path =
        argc >= 5 ? argv[4] : "build/adversarial_identity.dat";
    const ConsensusParams& params = regtest_params();
    std::string err;

    Bytes my_pub, my_sec;
    if (!node_identity_load_or_create(identity_path, my_pub, my_sec, err)) {
        std::cerr << "identity: " << err << "\n";
        return 2;
    }
    ensure_crypto_init();
    HelloPayload local;
    local.chain_id = params.chain_id;
    local.version = 7;
    local.height = 0;
    local.tip_hash.fill(0);
    randombytes_buf(&local.nonce, sizeof(local.nonce));
    local.genesis_hash = genesis_hash_for(params);

    TcpConnection conn;
    if (!conn.connect_to(host, port, err)) {
        std::cerr << "connect: " << err << "\n";
        return 2;
    }
    HelloPayload remote;
    if (!perform_hello(conn, local, remote, err)) {
        std::cerr << "handshake rejected: " << err << "\n";
        return 2;
    }
    std::cout << "handshake ok: remote height=" << remote.height
              << " tip=" << hex_encode(remote.tip_hash).substr(0, 16) << "...\n";

    auto kp = signature_generate_keypair(SignatureAlgorithm::kEd25519Legacy);
    if (!kp) {
        std::cerr << "keygen failed\n";
        return 2;
    }
    const Bytes locking =
        make_p2sig_locking_script(SignatureAlgorithm::kEd25519Legacy, kp->public_key);
    const uint32_t height = remote.height + 1;
    const uint64_t now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());

    Block block;
    block.header.version = 1;
    block.header.previous_hash = remote.tip_hash;
    block.header.timestamp = now;
    block.header.target = params.initial_target; // == expected on regtest pre-2016
    block.header.nonce = 0;
    block.transactions.push_back(
        make_coinbase(params, height, locking, subsidy_at_height(params, height)));
    block.header.tx_count = static_cast<uint32_t>(block.transactions.size());

    if (mode == "badtarget" || mode == "badpow") {
        block.header.target =
            biguint_to_target(target_to_biguint(max_target()) / BigUInt(2));
    } else if (mode == "badts_past") {
        block.header.timestamp = 1000000000ULL;
    } else if (mode == "badts_future") {
        block.header.timestamp = now + 30ULL * 24 * 3600;
    } else if (mode == "unknownparent") {
        block.header.previous_hash.fill(0);
    } else if (mode == "badtxcount") {
        block.header.tx_count += 1;
    }
    block.header.merkle_root = block.merkle_root_from_transactions();
    if (mode == "badmerkle") {
        block.header.merkle_root[0] ^= 0xFF;
    }

    if (mode == "badpow") {
        // Find a nonce that does NOT meet the stated target.
        for (uint64_t n = 0; n < 1000000; ++n) {
            block.header.nonce = n;
            if (!hash_meets_target(block.header.hash(), block.header.target)) break;
        }
    } else {
        bool found = false;
        for (uint64_t n = 0; n < 4000000 && !found; ++n) {
            block.header.nonce = n;
            found = hash_meets_target(block.header.hash(), block.header.target);
        }
        if (!found) {
            std::cerr << "nonce grind exhausted\n";
            return 2;
        }
    }

    if (!send_net_message(conn, NetMessageType::kBlock, block.serialize(), err)) {
        std::cerr << "send block: " << err << "\n";
        return 2;
    }
    std::cout << "sent crafted block mode=" << mode << " height=" << height
              << " hash=" << hex_encode(block.header.hash()).substr(0, 16) << "...\n";
    conn.close();
    return 0;
}
