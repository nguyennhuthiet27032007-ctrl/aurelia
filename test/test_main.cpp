#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "consensus/biguint.h"
#include "consensus/chainwork.h"
#include "consensus/params.h"
#include "consensus/subsidy.h"
#include "consensus/validation.h"
#include "crypto/ml_dsa.h"
#include "crypto/slh_dsa.h"
#include "crypto/hash.h"
#include "crypto/signature.h"
#include "kernel/chainstate.h"
#include "coins/utxo_accumulator.h"
#include "coins/sparse_merkle.h"
#include "node/snapshot_manifest.h"
#include "mining/gpu_miner.h"
#include "crypto/ct.h"
#include "crypto/ring.h"
#include "mining/miner.h"
#include "mempool/txmempool.h"
#include "net/iblt.h"
#include "net/sync_tuning.h"
#include "net/sync_scheduler.h"
#include "net/protocol.h"
#include "node/blockstorage.h"
#include "rpc/server.h"
#include "net/net.h"
#include <leveldb/db.h>
#include "util/serialize.h"
#include <chrono>
#include <functional>
#include <limits>
#include <stdexcept>
#include <thread>
#include "node/context.h"
#include "node/doctor.h"
#include "primitives/block.h"
#include "primitives/merkle.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "util/bytes.h"
#include "util/serialize.h"
#include "wallet/store.h"
#include "wallet/wallet.h"

using namespace aurelia;

static int failures = 0;
static int checks = 0;

#define CHECK(cond) do { ++checks; if (!(cond)) { ++failures; std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << " " << #cond << "\n"; } } while (0)

static const ConsensusParams& params() { return regtest_params(); }
static constexpr uint64_t kNow = 2000000000ULL;

static uint64_t timestamp_for(const ChainState& chain, uint32_t height) {
    const Block* genesis = chain.ancestor_at_height(0);
    uint64_t base = genesis ? genesis->header.timestamp : 1735689600ULL;
    return base + params().block_interval_seconds * height;
}

static bool accept(ChainState& chain, const Block& block, std::string* err = nullptr) {
    std::string e;
    bool ok = chain.accept_block(block, kNow, e);
    if (!ok) std::cerr << "accept failed: " << e << "\n";
    if (err) *err = e;
    return ok;
}

static bool mine_and_accept(ChainState& chain, const Bytes& locking_script,
                            const std::vector<Transaction>& txs = {}, uint64_t* nonce_out = nullptr) {
    uint32_t height = chain.height() + 1;
    Block block;
    std::string err;
    if (!mine_block(params(), chain, locking_script, txs, timestamp_for(chain, height), 0, 1000000,
                    block, err)) {
        std::cerr << "mine failed: " << err << "\n";
        return false;
    }
    if (nonce_out) *nonce_out = block.header.nonce;
    return accept(chain, block, &err);
}

static void test_serialization() {
    Transaction tx;
    tx.version = 1;
    tx.chain_id = params().chain_id;
    TxInput in;
    in.previous.txid.fill(0x11);
    in.previous.index = 3;
    in.sequence = 0xfffffffe;
    in.sig_algorithm = SignatureAlgorithm::kEd25519Legacy;
    in.sig_hash_type = kSigHashAll;
    in.signature = {1, 2, 3};
    in.public_key = {4, 5, 6};
    tx.inputs.push_back(in);
    TxOutput out;
    out.value = 123456789;
    out.locking_script = {0xaa, 0xbb, 0xcc};
    tx.outputs.push_back(out);
    tx.lock_time = 42;

    Bytes full = tx.serialize_full();
    Transaction decoded;
    CHECK(decoded.deserialize_full(full));
    CHECK(decoded.txid() == tx.txid());
    CHECK(decoded.inputs[0].signature == tx.inputs[0].signature);
    CHECK(decoded.inputs[0].public_key == tx.inputs[0].public_key);
    CHECK(decoded.outputs[0].value == tx.outputs[0].value);

    Bytes truncated(full.begin(), full.end() - 1);
    Transaction bad;
    CHECK(!bad.deserialize_full(truncated));

    Bytes noncanon{0xfd, 0x05, 0x00};
    try {
        Reader r(noncanon);
        (void)r.varint();
        CHECK(false);
    } catch (const SerializeError&) {
        CHECK(true);
    }
}

static void test_merkle() {
    std::vector<Hash256> ids(3);
    for (size_t i = 0; i < ids.size(); ++i) ids[i].fill(static_cast<uint8_t>(i + 1));
    Hash512 root = merkle_root(ids);
    CHECK(!is_zero(root));
    CHECK(merkle_root(ids) == root);
    std::vector<Hash256> ids2 = ids;
    ids2.push_back([] { Hash256 x; x.fill(9); return x; }());
    CHECK(merkle_root(ids2) != merkle_root(ids));
    std::vector<Hash256> dup = {ids[0], ids[1], ids[2], ids[2]};
    CHECK(merkle_root(dup) == root);
    // F53 single-pass checked root must agree with the (mutated, root) pair
    // on arbitrary lists, including mutated ones (CVE-2012-2459 shapes).
    for (size_t n = 1; n <= 9; ++n) {
        std::vector<Hash256> list(n);
        for (size_t i = 0; i < n; ++i) list[i].fill(static_cast<uint8_t>(i * 7 + 1));
        Hash512 checked_root{};
        const bool ok = merkle_root_checked(list, checked_root);
        CHECK(ok == !merkle_is_mutated(list));
        if (ok) CHECK(checked_root == merkle_root(list));
        // Mutated twin: duplicate the last element.
        std::vector<Hash256> mut = list;
        mut.push_back(list.back());
        Hash512 mroot{};
        const bool mok = merkle_root_checked(mut, mroot);
        CHECK(mok == !merkle_is_mutated(mut));
        if (mok) CHECK(mroot == merkle_root(mut));
    }
    {
        Hash512 checked_root{};
        CHECK(merkle_root_checked({}, checked_root));
        CHECK(checked_root == zero_hash512());
    }
}

static void test_deep_reorg() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto a = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto b = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(a && b);
    // Linear chain: 3 easy blocks.
    for (int i = 0; i < 3; ++i) CHECK(mine_and_accept(chain, a->locking_script));
    CHECK(chain.height() == 3);

    // Side chain shares the same first block, then overtakes by length:
    // every block must carry the branch-expected target (F64-01), so a
    // same-height "harder target" shortcut no longer exists — more work
    // now requires a genuinely longer/heavier valid chain.
    ChainState builder(params());
    CHECK(builder.initialize(err));
    // Share block 1 by value: re-mining it on builder would usually but not
    // always produce the identical block (the parallel nonce search may
    // pick a different winning nonce at the regtest target), silently
    // forking the two chains at height 1 and flaking the accepts below.
    const Block* shared_first = chain.ancestor_at_height(1);
    CHECK(shared_first != nullptr);
    CHECK(accept(builder, *shared_first));
    std::vector<Block> side_blocks;
    for (uint32_t h = 2; h <= 5; ++h) {
        Block block = create_block(params(), builder, b->locking_script, {}, timestamp_for(builder, h));
        bool found = false;
        for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
            block.header.nonce = nonce;
            found = hash_meets_target(block.header.hash(), block.header.target);
        }
        CHECK(found);
        CHECK(accept(builder, block));
        side_blocks.push_back(block);
    }
    CHECK(builder.height() == 5);

    for (const auto& block : side_blocks) CHECK(accept(chain, block));
    CHECK(chain.height() == 5);
    CHECK(chain.utxo().size() == 5); // first coinbase + 4 side coinbases
    int b_coins = 0;
    for (const auto& [op, c] : chain.utxo().coins()) {
        if (c.locking_script == b->locking_script) ++b_coins;
    }
    CHECK(b_coins == 4);
}

static void test_wallet_address() {
    auto key = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(key.has_value());
    std::string addr = encode_address(key->algorithm, key->keypair.public_key);
    CHECK(addr.size() == 80);
    SignatureAlgorithm alg = SignatureAlgorithm::kNone;
    Bytes commitment;
    CHECK(decode_address(addr, alg, commitment));
    CHECK(alg == key->algorithm);
    CHECK(commitment == public_key_commitment(key->algorithm, key->keypair.public_key, kScriptCommitmentLen));
    std::string bad = addr;
    bad[10] = (bad[10] == '0') ? '1' : '0';
    CHECK(!decode_address(bad, alg, commitment));
    // F50: addresses are bound to their network prefix. A testnet-prefixed
    // address decodes only as testnet and is rejected as mainnet/regtest
    // (and vice versa), so funds cannot be aimed at the wrong network by
    // pasting an address from another chain.
    std::string taddr = encode_address(key->algorithm, key->keypair.public_key,
                                       testnet_params().address_prefix);
    CHECK(taddr.substr(0, 4) == testnet_params().address_prefix);
    CHECK(decode_address(taddr, alg, commitment, testnet_params().address_prefix));
    CHECK(!decode_address(taddr, alg, commitment, mainnet_params().address_prefix));
    CHECK(!decode_address(taddr, alg, commitment, regtest_params().address_prefix));
    CHECK(!decode_address(addr, alg, commitment, testnet_params().address_prefix));
    auto tkey = create_wallet_key(SignatureAlgorithm::kEd25519Legacy,
                                  testnet_params().address_prefix);
    CHECK(tkey.has_value());
    CHECK(tkey->address.substr(0, 4) == testnet_params().address_prefix);
    CHECK(decode_address(tkey->address, alg, commitment, testnet_params().address_prefix));
}

static void test_biguint() {
    BigUInt zero;
    CHECK(zero.is_zero());
    BigUInt one(1);
    BigUInt max_bytes = BigUInt::from_bytes_be(std::vector<uint8_t>(64, 0xff));
    CHECK(max_bytes.bit_length() == 512);
    Bytes round = max_bytes.to_bytes_be(64);
    CHECK(round.size() == 64 && round[0] == 0xff && round[63] == 0xff);
    CHECK(BigUInt::from_bytes_be(round) == max_bytes);

    BigUInt a = BigUInt::from_bytes_be(std::vector<uint8_t>{0, 0, 0, 0, 0, 0, 0, 1}); // 2^56? actually BE bytes -> 1? check below
    BigUInt b(1000);
    BigUInt c = a.add(b);
    CHECK(c.sub(b) == a);
    BigUInt prod = b.mul(BigUInt(7));
    CHECK(prod.divmod(BigUInt(7)).first == b);
    auto dm = max_bytes.divmod(BigUInt::from_bytes_be(std::vector<uint8_t>(32, 0xff)));
    CHECK(dm.first >= BigUInt(1));
    CHECK(dm.second < BigUInt::from_bytes_be(std::vector<uint8_t>(32, 0xff)));

    auto from_u128 = [](unsigned __int128 v) {
        Bytes b(16, 0);
        for (int i = 0; i < 16; ++i) b[15 - i] = static_cast<uint8_t>(v >> (8 * i));
        return BigUInt::from_bytes_be(b);
    };
    uint64_t state = 0x123456789abcdefULL;
    auto next = [&]() {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return state;
    };
    for (int i = 0; i < 200; ++i) {
        unsigned __int128 x = ((unsigned __int128)next() << 64) | next();
        unsigned __int128 y = (((unsigned __int128)next() << 64) | next()) | 1;
        x &= ((((unsigned __int128)1) << 127) - 1);
        y &= ((((unsigned __int128)1) << 127) - 1);
        if (y == 0) y = 1;
        BigUInt bx = from_u128(x), by = from_u128(y);
        if (x >= y) CHECK(bx.sub(by) == from_u128(x - y));
        CHECK(bx.add(by) == from_u128(x + y));
        CHECK(bx.divmod(by).first == from_u128(x / y));
        CHECK(bx.divmod(by).second == from_u128(x % y));

        uint64_t mx = next() | 1, my = (next() | 1) + 1;
        BigUInt bmx(mx), bmy(my);
        CHECK(bmx.mul(bmy) == from_u128((unsigned __int128)mx * my));
    }
}

static void test_subsidy() {
    CHECK(subsidy_at_height(params(), 0) == 0);
    uint64_t n = params().emission_blocks;
    CHECK(cumulative_issuance(params(), n) == params().total_supply_units);
    CHECK(cumulative_issuance(params(), n + 1) == params().total_supply_units);
    CHECK(subsidy_at_height(params(), n + 1) == 0);
    uint64_t sum = 0;
    for (uint64_t h = 1; h <= 1000; ++h) sum += subsidy_at_height(params(), h);
    CHECK(sum == cumulative_issuance(params(), 1000));
    CHECK(cumulative_issuance(params(), 1) > 0);
}

static void test_pow_target() {
    Target t = max_target();
    Hash512 h{};
    CHECK(hash_meets_target(h, t));
    h.fill(0xff);
    CHECK(hash_meets_target(h, t));
    Target half = biguint_to_target(target_to_biguint(max_target()) / BigUInt(2));
    Hash512 high{};
    high.fill(0xff);
    CHECK(!hash_meets_target(high, half));
    Target zero{};
    CHECK(target_is_zero(zero));
    CHECK(clamp_target(mainnet_params(), BigUInt(1)) == mainnet_params().min_target);
    CHECK(clamp_target(mainnet_params(), target_to_biguint(max_target())) == mainnet_params().pow_limit);
    // Chain-id selection is strict: known ids resolve, everything else is
    // rejected (nullptr) instead of falling through to mainnet parameters.
    CHECK(select_params(mainnet_params().chain_id) == &mainnet_params());
    CHECK(select_params(regtest_params().chain_id) == &regtest_params());
    CHECK(select_params(testnet_params().chain_id) == &testnet_params());
    CHECK(select_params(0) == nullptr);
    CHECK(select_params(4) == nullptr);
    CHECK(select_params(9999) == nullptr);
    CHECK(params_by_network_name("mainnet") == &mainnet_params());
    CHECK(params_by_network_name("testnet") == &testnet_params());
    CHECK(params_by_network_name("regtest") == &regtest_params());
    CHECK(params_by_network_name("bogus") == nullptr);
    CHECK(params_by_network_name("") == nullptr);
    // F50 network identity separation: every network has distinct chain id,
    // framing magic and genesis hash; testnet also has its own prefix.
    CHECK(mainnet_params().network_magic != testnet_params().network_magic);
    CHECK(mainnet_params().network_magic != regtest_params().network_magic);
    CHECK(testnet_params().network_magic != regtest_params().network_magic);
    CHECK(testnet_params().address_prefix != mainnet_params().address_prefix);
    CHECK(testnet_params().chain_id != mainnet_params().chain_id);
    CHECK(genesis_hash_for(mainnet_params()) != genesis_hash_for(testnet_params()));
    CHECK(genesis_hash_for(mainnet_params()) != genesis_hash_for(regtest_params()));
    CHECK(genesis_hash_for(testnet_params()) != genesis_hash_for(regtest_params()));
    // Launched identities are pinned: mainnet/regtest genesis must never drift.
    CHECK(hex_encode(genesis_hash_for(regtest_params())) ==
          "226f65f57ba8aa9c758aca5488752b9601584916e75487c8fa2da923d618c269c582d4d00e0a4061c879c5dd4fa5fe0896fdfcc93d657a1b10ce3c179648bff1");
    CHECK(hex_encode(genesis_hash_for(mainnet_params())) ==
          "416a18538376fc0361369a192e44ed5de7e2b68a08949ffa6c096f5f5b134a1f11c37d95bfd78a41e6e458b03e3dcb28aa2986a94b63610b7f95d3dd14a04a8a");
}

static void test_chain_mine() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    CHECK(chain.height() == 0);
    auto wallet = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(wallet.has_value());
    CHECK(mine_and_accept(chain, wallet->locking_script));
    CHECK(chain.height() == 1);
    CHECK(chain.utxo().size() == 1);
    CHECK(total_issued_after(params(), 1) == subsidy_at_height(params(), 1));
    for (int i = 0; i < 5; ++i) CHECK(mine_and_accept(chain, wallet->locking_script));
    CHECK(chain.height() == 6);
}

static OutPoint first_coinbase_outpoint(const Block& block) {
    return OutPoint{block.transactions[0].txid(), 0};
}

static Transaction make_transfer(const ConsensusParams& p, const Coin& coin, const OutPoint& prev,
                                  const Bytes& to_script, uint64_t amount, const KeyPair& key) {
    Transaction tx;
    tx.version = kTxVersion1;
    tx.chain_id = p.chain_id;
    TxInput in;
    in.previous = prev;
    in.sequence = 0;
    tx.inputs.push_back(in);
    TxOutput out;
    out.value = amount;
    out.locking_script = to_script;
    tx.outputs.push_back(out);
    std::string err;
    CHECK(sign_transaction_input(p, tx, 0, coin, key));
    (void)err;
    return tx;
}

static void test_spend_after_maturity() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob);

    Block first;
    CHECK(mine_block(params(), chain, alice->locking_script, {}, timestamp_for(chain, 1), 0, 1000000,
                     first, err));
    CHECK(accept(chain, first));
    OutPoint cb = first_coinbase_outpoint(first);
    const Coin* coin = chain.utxo().get(cb);
    CHECK(coin != nullptr);

    // Immature spend must fail.
    Transaction early = make_transfer(params(), *coin, cb, bob->locking_script, coin->value / 2, alice->keypair);
    std::string verr;
    CHECK(!validate_transaction(params(), early, chain.utxo(), chain.height() + 1, verr));

    for (uint32_t h = chain.height() + 1; h <= params().coinbase_maturity_blocks + 1; ++h) {
        CHECK(mine_and_accept(chain, alice->locking_script));
    }
    coin = chain.utxo().get(cb);
    CHECK(coin != nullptr);
    uint64_t amount = coin->value / 2;
    Transaction tx = make_transfer(params(), *coin, cb, bob->locking_script, amount, alice->keypair);
    CHECK(validate_transaction(params(), tx, chain.utxo(), chain.height() + 1, verr));
    CHECK(mine_and_accept(chain, bob->locking_script, {tx}));
    const Coin* spent = chain.utxo().get(cb);
    CHECK(spent == nullptr);
    bool found_bob = false;
    for (const auto& [op, c] : chain.utxo().coins()) {
        if (c.locking_script == bob->locking_script) found_bob = true;
    }
    CHECK(found_bob);
}

static void test_invalid_blocks() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w);
    Block good;
    CHECK(mine_block(params(), chain, w->locking_script, {}, timestamp_for(chain, 1), 0, 1000000, good, err));

    Block bad_merkle = good;
    bad_merkle.header.merkle_root.fill(0x55);
    std::string e1;
    CHECK(!accept(chain, bad_merkle, &e1));

    Block bad_time = good;
    bad_time.header.timestamp = chain.tip().header.timestamp;
    std::string e2;
    CHECK(!accept(chain, bad_time, &e2));

    Block bad_target = good;
    bad_target.header.target.fill(0);
    std::string e3;
    CHECK(!accept(chain, bad_target, &e3));

    Block over = good;
    over.transactions[0].outputs[0].value += 1;
    over.header.merkle_root = over.merkle_root_from_transactions();
    std::string e4;
    CHECK(!accept(chain, over, &e4));

    Block two_cb = good;
    two_cb.transactions.push_back(two_cb.transactions[0]);
    two_cb.header.tx_count = static_cast<uint32_t>(two_cb.transactions.size());
    two_cb.header.merkle_root = two_cb.merkle_root_from_transactions();
    std::string e5;
    CHECK(!accept(chain, two_cb, &e5));

    CHECK(accept(chain, good));
    CHECK(chain.height() == 1);
}

static void test_ml_dsa() {
    CHECK(signature_algorithm_supported(SignatureAlgorithm::kMlDsa65));
    CHECK(signature_public_key_size(SignatureAlgorithm::kMlDsa65) == ml_dsa_65::kPublicKeyBytes);
    CHECK(signature_size(SignatureAlgorithm::kMlDsa65) == ml_dsa_65::kSignatureBytes);
    auto kp = signature_generate_keypair(SignatureAlgorithm::kMlDsa65);
    CHECK(kp.has_value());
    CHECK(kp->public_key.size() == ml_dsa_65::kPublicKeyBytes);
    CHECK(kp->secret_key.size() == ml_dsa_65::kSecretKeyBytes);
    Bytes msg = {'a', 'u', 'r', 'e', 'l', 'i', 'a'};
    Bytes sig;
    CHECK(signature_sign(kp->algorithm, kp->secret_key, msg, sig));
    CHECK(sig.size() == ml_dsa_65::kSignatureBytes);
    CHECK(signature_verify(kp->algorithm, kp->public_key, msg, sig));
    Bytes tampered = sig;
    tampered[0] ^= 0x01;
    CHECK(!signature_verify(kp->algorithm, kp->public_key, msg, tampered));
    Bytes other_msg = msg;
    other_msg.push_back('!');
    CHECK(!signature_verify(kp->algorithm, kp->public_key, other_msg, sig));
    // Seeded keygen must be deterministic for seed-derived wallets.
    uint8_t seed[ml_dsa_65::kSeedBytes];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = static_cast<uint8_t>(i * 7 + 1);
    Bytes pk1, sk1, pk2, sk2;
    CHECK(ml_dsa_65_keygen_from_seed(seed, pk1, sk1));
    CHECK(ml_dsa_65_keygen_from_seed(seed, pk2, sk2));
    CHECK(pk1 == pk2);
    CHECK(sk1 == sk2);
    // F67-03: seeded keys sign/verify; cross-seed verification fails; the
    // public key for this fixed seed is pinned by digest (FIPS 204
    // KeyGen_internal(xi) is fully deterministic across implementations).
    {
        Bytes sig;
        CHECK(ml_dsa_65_sign(sk1, msg, sig));
        CHECK(ml_dsa_65_verify(pk1, msg, sig));
        uint8_t seed_b[ml_dsa_65::kSeedBytes];
        std::memcpy(seed_b, seed, sizeof(seed_b));
        seed_b[0] ^= 0xFF;
        Bytes pk_b, sk_b;
        CHECK(ml_dsa_65_keygen_from_seed(seed_b, pk_b, sk_b));
        CHECK(pk_b != pk1);
        CHECK(!ml_dsa_65_verify(pk_b, msg, sig));
        // Pinned FIPS 204 KeyGen_internal vector for seed[i]=i*7+1: any
        // correct ML-DSA-65 implementation must derive this public key.
        CHECK(hex_encode(sha3_256(pk1)) ==
              "16d248ccc3ca9f97663c2e51e91c5f9419014b1345c07a074a0e27c3eba50636");
    }
}

static void test_slh_dsa() {
    CHECK(signature_algorithm_supported(SignatureAlgorithm::kSlhDsa));
    CHECK(signature_public_key_size(SignatureAlgorithm::kSlhDsa) == slh_dsa::kPublicKeyBytes);
    CHECK(signature_size(SignatureAlgorithm::kSlhDsa) == slh_dsa::kSignatureBytes);
    auto kp = signature_generate_keypair(SignatureAlgorithm::kSlhDsa);
    CHECK(kp.has_value());
    CHECK(kp->public_key.size() == slh_dsa::kPublicKeyBytes);
    CHECK(kp->secret_key.size() == slh_dsa::kSecretKeyBytes);
    Bytes msg = {'a', 'u', 'r', 'e', 'l', 'i', 'a'};
    Bytes sig;
    CHECK(signature_sign(kp->algorithm, kp->secret_key, msg, sig));
    CHECK(sig.size() == slh_dsa::kSignatureBytes);
    CHECK(signature_verify(kp->algorithm, kp->public_key, msg, sig));
    Bytes tampered = sig;
    tampered[0] ^= 0x01;
    CHECK(!signature_verify(kp->algorithm, kp->public_key, msg, tampered));
    Bytes other_msg = msg;
    other_msg.push_back('!');
    CHECK(!signature_verify(kp->algorithm, kp->public_key, other_msg, sig));
    // Size-mismatched keys and signatures must be rejected before any crypto runs.
    Bytes short_pk = kp->public_key;
    short_pk.pop_back();
    CHECK(!signature_verify(kp->algorithm, short_pk, msg, sig));
    Bytes short_sig = sig;
    short_sig.pop_back();
    CHECK(!signature_verify(kp->algorithm, kp->public_key, msg, short_sig));
    // Seeded keygen must be deterministic for seed-derived wallets.
    uint8_t seed[slh_dsa::kSeedBytes];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = static_cast<uint8_t>(i * 11 + 3);
    Bytes pk1, sk1, pk2, sk2;
    CHECK(slh_dsa_keygen_from_seed(seed, pk1, sk1));
    CHECK(slh_dsa_keygen_from_seed(seed, pk2, sk2));
    CHECK(pk1 == pk2);
    CHECK(sk1 == sk2);
    CHECK(pk1.size() == slh_dsa::kPublicKeyBytes);
    Bytes seed_sig;
    CHECK(signature_sign(SignatureAlgorithm::kSlhDsa, sk1, msg, seed_sig));
    CHECK(signature_verify(SignatureAlgorithm::kSlhDsa, pk1, msg, seed_sig));
    // Keys of a different algorithm must not be accepted by this backend.
    CHECK(!signature_verify(SignatureAlgorithm::kSlhDsa, kp->public_key, msg,
                            Bytes(slh_dsa::kSignatureBytes, 0)));
}

static void test_signature_tamper() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(mine_and_accept(chain, alice->locking_script));
    for (uint32_t h = chain.height() + 1; h <= params().coinbase_maturity_blocks + 1; ++h) {
        CHECK(mine_and_accept(chain, alice->locking_script));
    }
    // Find alice's mature coinbase.
    const Coin* coin = nullptr;
    OutPoint prev;
    for (const auto& [op, c] : chain.utxo().coins()) {
        if (c.locking_script == alice->locking_script && c.coinbase) { coin = &c; prev = op; break; }
    }
    CHECK(coin != nullptr);
    Transaction tx = make_transfer(params(), *coin, prev, bob->locking_script, coin->value - 1, alice->keypair);
    Transaction bad_type = tx;
    bad_type.inputs[0].sig_hash_type = 0x02;
    std::string verr;
    CHECK(!validate_transaction(params(), bad_type, chain.utxo(), chain.height() + 1, verr));
    // Tamper signature after signing.
    CHECK(!tx.inputs[0].signature.empty());
    tx.inputs[0].signature[0] ^= 0x01;
    CHECK(!validate_transaction(params(), tx, chain.utxo(), chain.height() + 1, verr));
    // F53 cache hardening: oversized signature/key material bypasses the
    // cache and is rejected by the exact-size checks in the verify path.
    {
        Bytes big_sig = tx.inputs[0].signature;
        big_sig.insert(big_sig.end(), 4096, 0xaa);
        CHECK(!signature_verify(tx.inputs[0].sig_algorithm, tx.inputs[0].public_key,
                                Bytes{1, 2, 3}, big_sig));
        Bytes big_pk = tx.inputs[0].public_key;
        big_pk.insert(big_pk.end(), 128, 0xbb);
        CHECK(!signature_verify(tx.inputs[0].sig_algorithm, big_pk, Bytes{1, 2, 3},
                                tx.inputs[0].signature));
    }
}


static void test_mempool_conflict() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(mine_and_accept(chain, alice->locking_script));
    for (uint32_t h = chain.height() + 1; h <= params().coinbase_maturity_blocks + 1; ++h) {
        CHECK(mine_and_accept(chain, alice->locking_script));
    }
    const Coin* coin = nullptr;
    OutPoint prev;
    for (const auto& [op, c] : chain.utxo().coins()) {
        if (c.locking_script == alice->locking_script && c.coinbase) { coin = &c; prev = op; break; }
    }
    CHECK(coin != nullptr);
    Transaction tx1 = make_transfer(params(), *coin, prev, bob->locking_script, 1, alice->keypair);
    Transaction tx2 = make_transfer(params(), *coin, prev, bob->locking_script, 2, alice->keypair);
    TxMempool pool;
    CHECK(pool.add(tx1, err));
    CHECK(!pool.add(tx2, err));
}

static void test_duplicate_inputs() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(mine_and_accept(chain, alice->locking_script));
    for (uint32_t h = chain.height() + 1; h <= params().coinbase_maturity_blocks + 1; ++h) {
        CHECK(mine_and_accept(chain, alice->locking_script));
    }
    const Coin* coin = nullptr;
    OutPoint prev;
    for (const auto& [op, c] : chain.utxo().coins()) {
        if (c.locking_script == alice->locking_script && c.coinbase) { coin = &c; prev = op; break; }
    }
    CHECK(coin != nullptr);

    Transaction tx;
    tx.version = kTxVersion1;
    tx.chain_id = params().chain_id;
    for (int i = 0; i < 2; ++i) {
        TxInput in;
        in.previous = prev;
        in.sequence = 0;
        tx.inputs.push_back(in);
    }
    TxOutput out;
    out.value = coin->value;
    out.locking_script = bob->locking_script;
    tx.outputs.push_back(out);
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        CHECK(sign_transaction_input(params(), tx, i, *coin, alice->keypair));
    }
    std::string verr;
    CHECK(!validate_transaction(params(), tx, chain.utxo(), chain.height() + 1, verr));

    Transaction bad_script;
    bad_script.version = kTxVersion1;
    bad_script.chain_id = params().chain_id;
    TxInput bin;
    bin.previous = prev;
    bin.sequence = 0;
    bad_script.inputs.push_back(bin);
    TxOutput bout;
    bout.value = coin->value - 1;
    bout.locking_script = {0x01, 0x01, 0x00, 0x00}; // p2sig header with zero commitment len
    bad_script.outputs.push_back(bout);
    CHECK(sign_transaction_input(params(), bad_script, 0, *coin, alice->keypair));
    CHECK(!validate_transaction(params(), bad_script, chain.utxo(), chain.height() + 1, verr));
}

static void test_reorg() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto a = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto b = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto c = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(a && b && c);
    CHECK(mine_and_accept(chain, a->locking_script));
    Hash512 base_tip = chain.tip_hash();

    // Linear child with normal (easy) target.
    Block linear;
    CHECK(mine_block(params(), chain, a->locking_script, {}, timestamp_for(chain, 2), 0, 1000000, linear, err));
    CHECK(accept(chain, linear));
    CHECK(chain.height() == 2);
    Hash512 linear_tip = chain.tip_hash();

    // Equal-work side block must not reorg.
    ChainState side_chain(params());
    CHECK(side_chain.initialize(err));
    // Same shared-block-1 pattern as above: do not re-mine block 1 here.
    const Block* shared_base = chain.ancestor_at_height(1);
    CHECK(shared_base != nullptr);
    CHECK(accept(side_chain, *shared_base));
    Block easy_side = create_block(params(), side_chain, b->locking_script, {}, timestamp_for(side_chain, 2));
    CHECK(accept(chain, easy_side));
    CHECK(chain.tip_hash() == linear_tip);
    CHECK(chain.height() == 2);

    // F64-01 regression: a same-parent block whose header target deviates
    // from the branch-expected difficulty target must be REJECTED even
    // though its PoW satisfies its own stated target. (Before the fix this
    // crafted block was accepted and reorged the tip by fiat.)
    Block side = create_block(params(), side_chain, c->locking_script, {}, timestamp_for(side_chain, 2));
    Target half_work_target = biguint_to_target(target_to_biguint(max_target()) / BigUInt(2));
    side.header.target = half_work_target;
    side.header.merkle_root = side.merkle_root_from_transactions();
    bool found = false;
    for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
        side.header.nonce = nonce;
        found = hash_meets_target(side.header.hash(), side.header.target);
    }
    CHECK(found);
    std::string terr;
    CHECK(!accept(chain, side, &terr));
    CHECK(terr.find("target") != std::string::npos);
    CHECK(chain.tip_hash() == linear_tip);
    CHECK(chain.height() == 2);
    CHECK(chain.utxo().size() == 2);
    const Coin* coin = nullptr;
    for (const auto& [outpoint, coin_ref] : chain.utxo().coins()) {
        if (coin_ref.locking_script == a->locking_script) coin = &coin_ref;
    }
    CHECK(coin != nullptr); // linear-tip coinbase still there; no reorg happened
    (void)base_tip;
}

static void test_expected_target_enforcement() {
    // F64-01 regression: difficulty retarget is consensus-enforced.
    // (a) Non-boundary height: any deviation from the parent target fails.
    // (b) Retarget boundary (custom interval=2): carrying the parent target
    //     across the boundary — what a non-enforcing miner would do — fails;
    //     the retargeted value succeeds.
    auto key = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(key.has_value());
    std::string err;
    {
        ChainState chain(params());
        CHECK(chain.initialize(err));
        CHECK(mine_and_accept(chain, key->locking_script)); // height 1, target = max
        Block bad = create_block(params(), chain, key->locking_script, {}, timestamp_for(chain, 2));
        bad.header.target = biguint_to_target(target_to_biguint(max_target()) / BigUInt(2));
        bool found = false;
        for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
            bad.header.nonce = nonce;
            found = hash_meets_target(bad.header.hash(), bad.header.target);
        }
        CHECK(found); // valid PoW for its stated target, still must be rejected
        std::string aerr;
        CHECK(!accept(chain, bad, &aerr));
        CHECK(aerr.find("target") != std::string::npos);
        CHECK(chain.height() == 1);
    }
    {
        ConsensusParams p = regtest_params();
        p.difficulty_interval_blocks = 2;
        ChainState chain(p);
        CHECK(chain.initialize(err));
        Block b1;
        CHECK(mine_block(p, chain, key->locking_script, {}, timestamp_for(chain, 1), 0, 1000000, b1, err));
        CHECK(accept(chain, b1));
        // F68 ASERT: on-time spacing keeps the target at the anchor value
        // at every height (no boundary jump). A tampered target (max/2)
        // must fail even with valid PoW for that stated target.
        Block bad = create_block(p, chain, key->locking_script, {}, timestamp_for(chain, 2));
        CHECK(bad.header.target == max_target());
        bad.header.target = biguint_to_target(target_to_biguint(max_target()) / BigUInt(2));
        {
            bool found = false;
            for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
                bad.header.nonce = nonce;
                found = hash_meets_target(bad.header.hash(), bad.header.target);
            }
            CHECK(found);
        }
        std::string aerr;
        CHECK(!accept(chain, bad, &aerr));
        CHECK(aerr.find("target") != std::string::npos);
        // The correctly retargeted block (as the miner builds it) succeeds.
        Block good = create_block(p, chain, key->locking_script, {}, timestamp_for(chain, 2));
        bool found = false;
        for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
            good.header.nonce = nonce;
            found = hash_meets_target(good.header.hash(), good.header.target);
        }
        CHECK(found);
        CHECK(accept(chain, good));
        CHECK(chain.height() == 2);
    }
}

// F65: blocks produced by the reference miner across multiple retarget
// boundaries remain valid under the enforced rule, and a from-genesis
// replay (sync) accepts the identical historical block sequence.
static void test_historical_compat_boundaries() {
    auto key = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(key.has_value());
    ConsensusParams p = regtest_params();
    p.difficulty_interval_blocks = 3;
    std::string err;
    ChainState chain(p);
    CHECK(chain.initialize(err));
    std::vector<Block> history;
    for (uint32_t h = 1; h <= 10; ++h) {
        Block b;
        CHECK(mine_block(p, chain, key->locking_script, {}, timestamp_for(chain, h), 0, 1000000, b, err));
        if (h % 3 == 0 && h >= 3) {
            // Miner-produced boundary block carries exactly the retarget.
            const Block* anchor = chain.ancestor_at_height(h - 3);
            const Block* parent = chain.ancestor_at_height(h - 1);
            CHECK(anchor != nullptr && parent != nullptr);
            Target expected = asert_next_target(p, anchor->header.target, anchor->header.timestamp,
                                                h - 3, parent->header.timestamp, h - 1, 96);
            CHECK(b.header.target == expected);
        }
        CHECK(accept(chain, b));
        history.push_back(b);
    }
    CHECK(chain.height() == 10);
    // From-genesis replay of the same historical blocks: all accepted.
    ChainState replay(p);
    CHECK(replay.initialize(err));
    for (const auto& b : history) CHECK(accept(replay, b));
    CHECK(replay.height() == 10);
    CHECK(replay.tip_hash() == chain.tip_hash());
    CHECK(replay.utxo().size() == chain.utxo().size());
}

// F65: reorg that starts before a retarget boundary and ends after it;
// branch-relative expected targets decide the fork blocks' validity, and
// chainwork (incl. the retargeted fork) decides the tip.
static void test_reorg_across_boundary() {
    auto ka = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto kb = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(ka.has_value() && kb.has_value());
    ConsensusParams p = regtest_params();
    p.difficulty_interval_blocks = 2;
    std::string err;
    ChainState chain(p);
    CHECK(chain.initialize(err));
    const uint64_t base = chain.ancestor_at_height(0)->header.timestamp;
    for (uint32_t h = 1; h <= 5; ++h) {
        Block b;
        CHECK(mine_block(p, chain, ka->locking_script, {}, timestamp_for(chain, h), 0, 1000000, b, err));
        CHECK(accept(chain, b));
    }
    CHECK(chain.height() == 5);
    const Hash512 main_tip = chain.tip_hash();
    // Fork from height 2 with fast timestamps: at the h4 boundary its
    // observed span clamps to span/4, retargeting 4x harder than main.
    ChainState builder(p);
    CHECK(builder.initialize(err));
    for (uint32_t h = 1; h <= 2; ++h) CHECK(accept(builder, *chain.ancestor_at_height(h)));
    std::vector<Block> fork;
    const uint64_t fork_ts[4] = {base + 1320, base + 1440, base + 1560, base + 1680};
    for (int i = 0; i < 4; ++i) {
        Block b = create_block(p, builder, kb->locking_script, {}, fork_ts[i]);
        bool found = false;
        for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
            b.header.nonce = nonce;
            found = hash_meets_target(b.header.hash(), b.header.target);
        }
        CHECK(found);
        CHECK(accept(builder, b));
        fork.push_back(b);
    }
    CHECK(builder.height() == 6);
    // F68 ASERT semantics: with a 96-block halflife, a handful of fast
    // fork blocks barely moves the target, so every block here carries
    // work ~= 1 (genesis=1): main cum at h5 = 6; fork shares h1,h2 (cum 3)
    // and reaches 6 at h5' (tie — main tip kept) and 7 at h6' (reorg).
    // The reorg across the epoch boundary is decided by length/chainwork,
    // with branch-relative ASERT targets matching on both paths.
    CHECK(accept(chain, fork[0]));
    CHECK(chain.tip_hash() == main_tip);
    CHECK(accept(chain, fork[1]));
    CHECK(chain.tip_hash() == main_tip);
    CHECK(accept(chain, fork[2]));
    CHECK(chain.tip_hash() == main_tip);
    CHECK(accept(chain, fork[3]));
    CHECK(chain.tip_hash() == fork[3].header.hash());
    CHECK(chain.height() == 6);
    int b_coins = 0, a_coins = 0;
    for (const auto& [op, c] : chain.utxo().coins()) {
        if (c.locking_script == kb->locking_script) ++b_coins;
        if (c.locking_script == ka->locking_script) ++a_coins;
    }
    CHECK(b_coins == 4); // fork h3'..h6'
    CHECK(a_coins == 2); // shared h1..h2
    CHECK(chain.utxo().size() == 6);
}

// F65/F68: snapshot-anchor behavior under ASERT.
// ASERT's exponential anchor adjustment is anchor-invariant in continuous
// math; with 1/8-bit quantization the expected target from a genesis
// anchor vs a snapshot anchor can differ by one eighth-step. Pinned here
// with 2x-fast spacing (240s vs 480s target spacing):
//  * snapshot at h95: block 96 targets coincide -> cross-accept.
//  * snapshot at h119: targets first differ at h145 (full: floor(144/24)=6
//    eighths; snapshot-anchored: 4 + floor(25/24)=5) -> mutual rejection.
static void test_snapshot_anchor_fallback() {
    auto key = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto key2 = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(key.has_value() && key2.has_value());
    ConsensusParams p = regtest_params(); // epoch 2016 (default)
    const uint64_t G = p.genesis_timestamp;
    auto ts_at = [&](uint32_t h) { return G + 240ULL * h; };
    std::string err;
    ChainState full(p);
    CHECK(full.initialize(err));
    std::vector<Block> blocks;
    Block snap_block[2];
    BigUInt snap_work[2];
    CoinsView snap_utxo[2];
    const uint32_t snap_h[2] = {95, 119};
    for (uint32_t h = 1; h <= 145; ++h) {
        Block b;
        CHECK(mine_block(p, full, key->locking_script, {}, ts_at(h), 0, 1000000, b, err));
        CHECK(accept(full, b));
        blocks.push_back(b);
        if (h == snap_h[0] || h == snap_h[1]) {
            const int idx = (h == snap_h[0]) ? 0 : 1;
            snap_block[idx] = b;
            snap_work[idx] = full.tip_chainwork();
            snap_utxo[idx] = full.utxo();
        }
    }
    // Equality case: snapshot at 95, block 96 targets coincide and the
    // full block is accepted by the snapshot chain (distinct coinbase
    // script on the snapshot-mined twin keeps the blocks different).
    {
        ChainState snap(p);
        CHECK(snap.initialize_from_snapshot(95, snap_block[0], snap_work[0], snap_utxo[0], RevealedKeys{}, err));
        Block snap96;
        CHECK(mine_block(p, snap, key2->locking_script, {}, ts_at(96), 0, 1000000, snap96, err));
        CHECK(snap96.header.target == blocks[95].header.target); // equal expected targets
        std::string aerr;
        CHECK(snap.accept_block(blocks[95], kNow, aerr));
    }
    // Divergence case: snapshot at 119. Full-chain exponent at height h is
    // floor((h-1)/24) eighths; snapshot-anchored exponent is
    // 4 + floor((h-120)/24). Targets agree through h120 and split at h121
    // (full steps to 5, snapshot still 4). NOTE: independently mined
    // blocks need not be byte-identical (parallel nonce search), so the
    // cross-rejection checks use crafted blocks with a SHARED parent and
    // the other side's target (re-ground nonce), isolating the target rule.
    {
        ChainState snap(p);
        CHECK(snap.initialize_from_snapshot(119, snap_block[1], snap_work[1], snap_utxo[1], RevealedKeys{}, err));
        Block snap120, snap121;
        for (uint32_t h = 120; h <= 121; ++h) {
            Block b;
            CHECK(mine_block(p, snap, key->locking_script, {}, ts_at(h), 0, 1000000, b, err));
            CHECK(accept(snap, b));
            if (h == 120) snap120 = b;
            if (h == 121) snap121 = b;
        }
        CHECK(snap120.header.target == blocks[119].header.target); // agree at 120
        CHECK(!(snap121.header.target == blocks[120].header.target)); // split at 121
        auto regrind = [](Block& blk) {
            bool found = false;
            for (uint64_t nonce = 0; nonce < 4000000 && !found; ++nonce) {
                blk.header.nonce = nonce;
                found = hash_meets_target(blk.header.hash(), blk.header.target);
            }
            return found;
        };
        Block cross_a = snap121;
        cross_a.header.previous_hash = blocks[119].header.hash();
        cross_a.header.target = snap121.header.target; // snapshot-side target: full must reject
        cross_a.transactions[0].outputs[0].locking_script = key2->locking_script; // distinct hash
        cross_a.header.merkle_root = cross_a.merkle_root_from_transactions();
        CHECK(regrind(cross_a));
        std::string aerr;
        CHECK(!accept(full, cross_a, &aerr)); // full tip is blocks[120]; parent is its parent — still target-checked first? no: parent must be known: blocks[119] is in full index
        CHECK(aerr.find("target") != std::string::npos);
        Block cross_b = blocks[120];
        cross_b.header.previous_hash = snap120.header.hash();
        cross_b.header.target = blocks[120].header.target; // full-chain target: snap must reject
        cross_b.transactions[0].outputs[0].locking_script = key2->locking_script; // distinct hash
        cross_b.header.merkle_root = cross_b.merkle_root_from_transactions();
        CHECK(regrind(cross_b));
        aerr.clear();
        CHECK(!accept(snap, cross_b, &aerr));
        CHECK(aerr.find("target") != std::string::npos);
    }
}

// F65: restart in the middle of a fork (side block persisted, reorg not yet
// taken), then a post-restart block extending the fork across a retarget
// boundary completes the reorg from the reopened storage.
static void test_restart_mid_reorg() {
    auto ka = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto kb = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(ka.has_value() && kb.has_value());
    ConsensusParams p = regtest_params();
    p.difficulty_interval_blocks = 2;
    const char* path = "build/test_f65_restart.aub";
    auto cleanup = [&] {
        std::error_code ec;
        std::filesystem::remove_all(path, ec); // LevelDB directory itself
        for (const char* suffix : {".mmr", ".mmr.tmp", ".mmr.bak", ".smt", ".smt.tmp",
                                   ".smt.bak", ".peers", ".snapshot", ".snapshot.tmp", ".snapshot.bak"}) {
            std::filesystem::remove(std::string(path) + suffix, ec);
        }
    };
    cleanup();
    std::string err;
    Block spend_block, fork_block;
    Hash512 h4_hash;
    {
        NodeContext node(p);
        CHECK(node.initialize_with_storage(path, err));
        for (uint32_t h = 1; h <= 4; ++h) {
            Block b;
            CHECK(mine_block(p, node.chain(), ka->locking_script, {}, timestamp_for(node.chain(), h),
                             0, 1000000, b, err));
            CHECK(node.accept_block_persist(b, kNow, err));
        }
        h4_hash = node.chain().tip_hash();
        CHECK(mine_block(p, node.chain(), ka->locking_script, {}, timestamp_for(node.chain(), 5),
                         0, 1000000, spend_block, err));
        // Fork sibling at h5 built on a rolled-back copy (parent = h4).
        ChainState copy = node.chain();
        CHECK(copy.rollback_to_hash(h4_hash));
        fork_block = create_block(p, copy, kb->locking_script, {}, timestamp_for(copy, 5));
        bool found = false;
        for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
            fork_block.header.nonce = nonce;
            found = hash_meets_target(fork_block.header.hash(), fork_block.header.target);
        }
        CHECK(found);
        CHECK(node.accept_block_persist(spend_block, kNow, err)); // tip h5
        CHECK(node.accept_block_persist(fork_block, kNow, err));  // side block persisted
        CHECK(node.chain().tip_hash() == spend_block.header.hash());
    }
    // Restart: reopen from the same storage; tip must still be spend_block.
    {
        NodeContext node(p);
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 5);
        CHECK(node.chain().tip_hash() == spend_block.header.hash());
        // Extend the fork: copy chain, forget+re-accept fork block after
        // rolling back to h4 (fork block is already indexed from replay).
        ChainState copy = node.chain();
        CHECK(copy.rollback_to_hash(h4_hash));
        CHECK(copy.forget_block(fork_block.header.hash()));
        CHECK(accept(copy, fork_block));
        Block fork_child = create_block(p, copy, kb->locking_script, {},
                                        timestamp_for(copy, copy.height() + 1));
        bool found = false;
        for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
            fork_child.header.nonce = nonce;
            found = hash_meets_target(fork_child.header.hash(), fork_child.header.target);
        }
        CHECK(found);
        // fork_child crosses the h6 retarget boundary on the fork branch;
        // accepting it must reorg the reopened node onto the fork.
        CHECK(node.accept_block_persist(fork_child, kNow, err));
        CHECK(node.chain().height() == 6);
        CHECK(node.chain().tip_hash() == fork_child.header.hash());
        CHECK(node.chain().utxo().size() == 6);
        int b_coins = 0;
        for (const auto& [op, c] : node.chain().utxo().coins()) {
            if (c.locking_script == kb->locking_script) ++b_coins;
        }
        CHECK(b_coins == 2); // fork h5 + fork h6 coinbases
    }
    cleanup();
}

static void test_wallet_store() {
    const char* path = "build/test_wallet.dat";
    std::remove(path);
    auto key = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(key.has_value());
    std::string err;
    CHECK(save_wallet(*key, path, err));
    WalletKey loaded;
    CHECK(load_wallet(path, loaded, err));
    CHECK(loaded.address == key->address);
    CHECK(loaded.algorithm == key->algorithm);
    CHECK(loaded.locking_script == key->locking_script);
    CHECK(loaded.keypair.public_key == key->keypair.public_key);
    CHECK(loaded.keypair.secret_key == key->keypair.secret_key);
    std::remove(path);
    // F61: a wallet file with a truncated public key is rejected at load
    // (exact-size validation per algorithm), not deferred to signing time.
    {
        auto k2 = create_wallet_key(SignatureAlgorithm::kMlDsa65);
        CHECK(k2.has_value());
        CHECK(save_wallet(*k2, path, err));
        std::ifstream in(path, std::ios::binary);
        std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        in.close();
        const size_t pub_pos = text.find("pub=");
        CHECK(pub_pos != std::string::npos);
        const size_t line_end = text.find('\n', pub_pos);
        CHECK(line_end != std::string::npos);
        text.erase(line_end - 20, 20); // truncate pubkey hex by 10 bytes
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << text;
        out.close();
        WalletKey bad;
        CHECK(!load_wallet(path, bad, err));
        std::remove(path);
    }
    // F64-02: truncated secret key, mismatched secret/public pair, and an
    // out-of-uint16 algorithm value are all rejected at load.
    {
        auto rewrite_field = [](const char* file, const std::string& prefix,
                                const std::string& replacement) {
            std::ifstream in(file, std::ios::binary);
            std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            in.close();
            const size_t pos = text.find(prefix);
            if (pos == std::string::npos) return false;
            const size_t end = text.find('\n', pos);
            if (end == std::string::npos) return false;
            text.replace(pos, end - pos, prefix + replacement);
            std::ofstream out(file, std::ios::binary | std::ios::trunc);
            out << text;
            return static_cast<bool>(out);
        };
        auto mldsa = create_wallet_key(SignatureAlgorithm::kMlDsa65);
        CHECK(mldsa.has_value());
        WalletKey bad;
        // Truncated secret key (drop 10 bytes of hex).
        CHECK(save_wallet(*mldsa, path, err));
        {
            std::ifstream in(path, std::ios::binary);
            std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            in.close();
            const size_t sec_pos = text.find("sec=");
            CHECK(sec_pos != std::string::npos);
            const size_t line_end = text.find('\n', sec_pos);
            CHECK(line_end != std::string::npos);
            text.erase(line_end - 20, 20);
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            out << text;
            out.close();
        }
        CHECK(!load_wallet(path, bad, err));
        std::remove(path);
        // Algorithm value overflowing uint16_t must not alias a valid alg.
        CHECK(save_wallet(*mldsa, path, err));
        CHECK(rewrite_field(path, "alg=", "65538")); // 65538 & 0xffff == kMlDsa65
        CHECK(!load_wallet(path, bad, err));
        std::remove(path);
        // Secret key from a different keypair (valid size, wrong pair).
        auto other = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
        auto mine = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
        CHECK(other.has_value() && mine.has_value());
        CHECK(save_wallet(*mine, path, err));
        CHECK(rewrite_field(path, "sec=", hex_encode(other->keypair.secret_key)));
        CHECK(!load_wallet(path, bad, err));
        std::remove(path);
    }
    // F65: a wallet file in the pre-F64 on-disk format (generated by the
    // F62-era binary; the format is unchanged) still loads under the new
    // validation, and saved secret-bearing files are owner-only on POSIX.
    {
        const char* vector_text =
            "AURWALLET1\n"
            "alg=1\n"
            "pub=0179318e75973f0862f110abfa03b8180bf5aeaa6ec4422cf543256667f1d1bb\n"
            "sec=e55aa537780527dc9872be16b9a3f404d60001f55fb0dd32cf03772a5068c2f"
            "20179318e75973f0862f110abfa03b8180bf5aeaa6ec4422cf543256667f1d1bb\n"
            "locking=01010020ec10c0af99a3cb90b0e11eadf3174dab651d456e5f9d6ecabfd74dd78807fc38\n"
            "address=aur10001ec10c0af99a3cb90b0e11eadf3174dab651d456e5f9d6ecabfd74dd78807fc38b20d6d50\n";
        {
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            out << vector_text;
        }
        WalletKey vec;
        CHECK(load_wallet(path, vec, err));
        CHECK(vec.algorithm == SignatureAlgorithm::kEd25519Legacy);
        CHECK(vec.address == "aur10001ec10c0af99a3cb90b0e11eadf3174dab651d456e5f9d6ecabfd74dd78807fc38b20d6d50");
        // Round-trip through the current writer preserves loadability.
        CHECK(save_wallet(vec, path, err));
        WalletKey vec2;
        CHECK(load_wallet(path, vec2, err));
        CHECK(vec2.keypair.secret_key == vec.keypair.secret_key);
#ifndef _WIN32
        const auto perms = std::filesystem::status(path).permissions();
        CHECK((perms & std::filesystem::perms::group_all) == std::filesystem::perms::none);
        CHECK((perms & std::filesystem::perms::others_all) == std::filesystem::perms::none);
        // Node identity file: owner-only as well (F64-03).
        const char* idpath = "build/test_f65_identity.dat";
        std::remove(idpath);
        Bytes id_pub, id_sec;
        CHECK(node_identity_load_or_create(idpath, id_pub, id_sec, err));
        const auto id_perms = std::filesystem::status(idpath).permissions();
        CHECK((id_perms & std::filesystem::perms::group_all) == std::filesystem::perms::none);
        CHECK((id_perms & std::filesystem::perms::others_all) == std::filesystem::perms::none);
        std::remove(idpath);
#endif
        std::remove(path);
    }
}

static void test_wallet_encrypted() {
    const char* path = "build/test_wallet_enc.dat";
    std::remove(path);
    auto key = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(key.has_value());
    std::string err;
    CHECK(save_wallet_encrypted(*key, path, "correct horse", err));
    WalletKey loaded;
    CHECK(load_wallet_encrypted(path, "correct horse", loaded, err));
    CHECK(loaded.address == key->address);
    CHECK(loaded.locking_script == key->locking_script);
    CHECK(loaded.keypair.secret_key == key->keypair.secret_key);
    CHECK(!load_wallet_encrypted(path, "wrong", loaded, err));
    const char* bad = "build/test_wallet_bad.dat";
    {
        std::ofstream out(bad, std::ios::binary | std::ios::trunc);
        out << "AURENC1\nsalt=00\nnonce=00\nct=00\n";
    }
    CHECK(!load_wallet_encrypted(bad, "correct horse", loaded, err));
    std::remove(bad);
    std::remove(path);
}

static void test_net_protocol() {
    HelloPayload hello;
    hello.chain_id = 2;
    hello.version = kNetVersion;
    hello.height = 7;
    hello.tip_hash.fill(0x11);
    hello.nonce = 12345;
    Bytes hello_bytes = encode_hello(hello);
    HelloPayload decoded;
    CHECK(decode_hello(hello_bytes, decoded));
    CHECK(decoded.chain_id == hello.chain_id && decoded.height == hello.height && decoded.nonce == hello.nonce);
    CHECK(decoded.tip_hash == hello.tip_hash);
    // Genesis-aware hello (F50): genesis round-trips; a legacy hello without
    // the genesis field decodes with zero genesis (rejected later, at the
    // network-validation layer in perform_hello).
    hello.genesis_hash = genesis_hash_for(regtest_params());
    hello_bytes = encode_hello(hello);
    CHECK(decode_hello(hello_bytes, decoded));
    CHECK(decoded.genesis_hash == hello.genesis_hash);
    {
        Bytes legacy(hello_bytes.begin(), hello_bytes.end() - 64);
        HelloPayload legacy_decoded;
        CHECK(decode_hello(legacy, legacy_decoded));
        CHECK(legacy_decoded.genesis_hash == Hash512{});
        CHECK(legacy_decoded.chain_id == hello.chain_id);
    }

    Block block;
    block.header.version = kBlockVersion1;
    block.header.previous_hash.fill(0x22);
    block.header.merkle_root.fill(0x33);
    block.header.timestamp = 1000;
    block.header.target = regtest_params().pow_limit;
    block.header.nonce = 0;
    block.header.tx_count = 0;
    Bytes payload = encode_block_payload(block);
    Bytes msg = encode_message(NetMessageType::kBlock, payload);
    NetMessage out;
    std::string err;
    CHECK(decode_message(msg, out, err));
    CHECK(out.type == NetMessageType::kBlock);
    Block decoded_block;
    CHECK(decode_block_payload(out.payload, decoded_block));
    CHECK(decoded_block.header.timestamp == block.header.timestamp);
    CHECK(decoded_block.header.previous_hash == block.header.previous_hash);

    msg.back() ^= 0x01;
    CHECK(!decode_message(msg, out, err));

    Bytes bad = msg;
    bad[0] ^= 0xff;
    CHECK(!decode_message(bad, out, err));

    // Length-field lies (F57 adversarial): header claims a payload length
    // that does not match the actual bytes, or exceeds the hard cap.
    {
        Bytes good = encode_message(NetMessageType::kPing, payload);
        Bytes liar = good;
        liar[10] = static_cast<uint8_t>(liar[10] + 5);
        CHECK(!decode_message(liar, out, err));
        Bytes huge = good;
        const uint32_t over = kMaxNetPayload + 1;
        huge[10] = static_cast<uint8_t>(over & 0xff);
        huge[11] = static_cast<uint8_t>((over >> 8) & 0xff);
        huge[12] = static_cast<uint8_t>((over >> 16) & 0xff);
        huge[13] = static_cast<uint8_t>((over >> 24) & 0xff);
        CHECK(!decode_message(huge, out, err));
        Bytes truncated(good.begin(), good.begin() + 10);
        CHECK(!decode_message(truncated, out, err));
    }

    // Per-network framing magic (F50): a message framed for one network must
    // not decode under another network's magic, and must round-trip under
    // its own.
    {
        Bytes reg_msg = encode_message(NetMessageType::kPing, payload, kRegtestMagic);
        NetMessage rout;
        std::string rerr;
        CHECK(decode_message(reg_msg, rout, rerr, kRegtestMagic));
        CHECK(!decode_message(reg_msg, rout, rerr, kMainnetMagic));
        CHECK(!decode_message(reg_msg, rout, rerr, kTestnetMagicProposed));
        Bytes test_msg = encode_message(NetMessageType::kPing, payload, kTestnetMagicProposed);
        CHECK(decode_message(test_msg, rout, rerr, kTestnetMagicProposed));
        CHECK(!decode_message(test_msg, rout, rerr, kRegtestMagic));
    }

    // Compact blocks (F53): round-trip, reconstruction from a partial
    // mempool, missing-index reporting, and ambiguity safety.
    {
        auto dummy_tx = [](uint8_t seed) {
            Transaction tx;
            tx.version = kTxVersion1;
            tx.chain_id = regtest_params().chain_id;
            TxInput in;
            in.previous.txid.fill(seed);
            in.previous.index = 0;
            tx.inputs.push_back(in);
            TxOutput out;
            out.value = 1000 + seed;
            out.locking_script = Bytes{0x51, 0xac};
            tx.outputs.push_back(out);
            return tx;
        };
        Block cblock;
        cblock.header.version = kBlockVersion1;
        cblock.header.previous_hash.fill(0x42);
        cblock.header.timestamp = 5000;
        cblock.header.target = regtest_params().pow_limit;
        cblock.header.tx_count = 6;
        cblock.transactions.push_back(dummy_tx(0xC0)); // coinbase position
        for (uint8_t i = 1; i <= 5; ++i) cblock.transactions.push_back(dummy_tx(i));
        CompactBlock cb;
        CHECK(build_compact_block(cblock, cb));
        CHECK(cb.short_ids.size() == 5);
        CHECK(cb.short_ids[0] == compact_short_id(cblock.transactions[1].txid()));
        const Bytes encoded = encode_compact_block_payload(cb);
        CompactBlock decoded_cb;
        std::string cerr;
        CHECK(decode_compact_block_payload(encoded, decoded_cb, cerr));
        CHECK(decoded_cb.header.hash() == cblock.header.hash());
        CHECK(decoded_cb.coinbase.txid() == cblock.transactions[0].txid());
        CHECK(decoded_cb.short_ids == cb.short_ids);
        // Full reconstruction from available transactions.
        std::vector<Transaction> available(cblock.transactions.begin() + 1,
                                           cblock.transactions.end());
        std::vector<std::optional<Transaction>> filled;
        std::vector<uint32_t> missing;
        CHECK(reconstruct_compact_block(decoded_cb, available, filled, missing));
        CHECK(missing.empty());
        Block assembled;
        std::vector<Transaction> filled_txs;
        for (auto& f : filled) filled_txs.push_back(*f);
        CHECK(assemble_compact_block(decoded_cb, filled_txs, assembled));
        CHECK(assembled.serialize() == cblock.serialize());
        // Partial mempool: positions 2 and 4 missing -> reported by index.
        std::vector<Transaction> partial = {cblock.transactions[1], cblock.transactions[3],
                                            cblock.transactions[5]};
        CHECK(reconstruct_compact_block(decoded_cb, partial, filled, missing));
        CHECK((missing == std::vector<uint32_t>{2, 4}));
        for (uint32_t idx : missing) filled[idx] = cblock.transactions[idx];
        filled_txs.clear();
        for (auto& f : filled) filled_txs.push_back(*f);
        CHECK(assemble_compact_block(decoded_cb, filled_txs, assembled));
        CHECK(assembled.serialize() == cblock.serialize());
        // Tampered short id -> that position is requested by index instead.
        CompactBlock tampered = decoded_cb;
        tampered.short_ids[0][0] ^= 0xff;
        CHECK(reconstruct_compact_block(tampered, available, filled, missing));
        CHECK((missing == std::vector<uint32_t>{1}));
        // Duplicated short id inside the compact block -> both positions
        // missing (ambiguity is never guessed).
        CompactBlock dup_cb = decoded_cb;
        dup_cb.short_ids[1] = dup_cb.short_ids[0];
        CHECK(reconstruct_compact_block(dup_cb, available, filled, missing));
        CHECK((missing == std::vector<uint32_t>{1, 2}));
        // Malformed payloads fail closed.
        CHECK(!decode_compact_block_payload(Bytes(encoded.begin(), encoded.end() - 8),
                                            decoded_cb, cerr));
        CHECK(!decode_compact_block_payload(Bytes{1, 2, 3}, decoded_cb, cerr));
        // BlockTx request/response round-trip + truncation rejection.
        const Bytes req = encode_blocktx_request(77, {2, 4});
        uint64_t req_height = 0;
        std::vector<uint32_t> req_indices;
        CHECK(decode_blocktx_request(req, req_height, req_indices, cerr));
        CHECK(req_height == 77);
        CHECK((req_indices == std::vector<uint32_t>{2, 4}));
        const Bytes resp = encode_blocktx_response({cblock.transactions[2], cblock.transactions[4]});
        std::vector<Transaction> resp_txs;
        CHECK(decode_blocktx_response(resp, resp_txs, cerr));
        CHECK(resp_txs.size() == 2);
        CHECK(resp_txs[0].txid() == cblock.transactions[2].txid());
        CHECK(resp_txs[1].txid() == cblock.transactions[4].txid());
        CHECK(!decode_blocktx_response(Bytes(resp.begin(), resp.end() - 3), resp_txs, cerr));
        // Compact header tx_count tampering is rejected at decode.
        {
            Bytes tampered = encode_compact_block_payload(cb);
            tampered[212] ^= 0x01; // tx_count first byte (header wire offset 212)
            CompactBlock tmp_cb;
            CHECK(!decode_compact_block_payload(tampered, tmp_cb, cerr));
        }
        // Inventory with a lying count / truncated body is rejected.
        {
            const Bytes inv = encode_inventory({cblock.transactions[1].txid(),
                                                cblock.transactions[2].txid()});
            std::vector<Hash256> ids;
            CHECK(decode_inventory(inv, ids, cerr));
            CHECK(ids.size() == 2);
            CHECK(!decode_inventory(Bytes(inv.begin(), inv.end() - 10), ids, cerr));
            Bytes lie = inv;
            lie[0] = 7;
            CHECK(!decode_inventory(lie, ids, cerr));
        }
    }
}

static void set_env_portable(const char* name, const char* value) {
#ifdef _WIN32
    _putenv_s(name, value ? value : "");
#else
    if (value) {
        setenv(name, value, 1);
    } else {
        unsetenv(name);
    }
#endif
}

static void test_peer_auth_helpers() {
    // Node identity load-or-create persists a stable ML-DSA-65 keypair, and
    // the AUTH2 signature primitive roundtrips with those keys.
    const char* id_path = "build/test_node_identity.dat";
    const char* trust_path = "build/test_node_trust.txt";
    {
        // Windows AV/indexing can briefly lock just-written files; retry the
        // cleanup a few times instead of trusting a single remove_all.
        auto cleanup_file = [](const char* p) {
            std::error_code ec;
            for (int attempt = 0; attempt < 5; ++attempt) {
                std::filesystem::remove_all(p, ec);
                if (!ec) break;
                ec.clear();
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
        };
        cleanup_file(id_path);
        cleanup_file(trust_path);
    }
    Bytes pub1, sec1, pub2, sec2;
    std::string err;
    CHECK(node_identity_load_or_create(id_path, pub1, sec1, err));
    CHECK(pub1.size() == signature_public_key_size(SignatureAlgorithm::kMlDsa65));
    CHECK(sec1.size() == ml_dsa_65::kSecretKeyBytes);
    CHECK(node_identity_load_or_create(id_path, pub2, sec2, err));
    CHECK(pub1 == pub2);
    CHECK(sec1 == sec2);
    const Bytes msg = {1, 2, 3, 4};
    Bytes sig;
    CHECK(signature_sign(SignatureAlgorithm::kMlDsa65, sec1, msg, sig));
    CHECK(signature_verify(SignatureAlgorithm::kMlDsa65, pub1, msg, sig));
    Bytes tampered_sig = sig;
    tampered_sig[0] ^= 0x01;
    CHECK(!signature_verify(SignatureAlgorithm::kMlDsa65, pub1, msg, tampered_sig));
    // TOFU learns a new pin; strict accepts pinned keys and rejects unknown.
    CHECK(peer_trust_check(trust_path, pub1, 1, err));
    CHECK(peer_trust_check(trust_path, pub1, 2, err));
    auto other = signature_generate_keypair(SignatureAlgorithm::kMlDsa65);
    CHECK(other.has_value());
    if (other) {
        CHECK(!peer_trust_check(trust_path, other->public_key, 2, err));
        CHECK(peer_trust_check(trust_path, other->public_key, 1, err));
        CHECK(peer_trust_check(trust_path, other->public_key, 2, err));
    }
    {
        // Windows AV/indexing can briefly lock just-written files; retry the
        // cleanup a few times instead of trusting a single remove_all.
        auto cleanup_file = [](const char* p) {
            std::error_code ec;
            for (int attempt = 0; attempt < 5; ++attempt) {
                std::filesystem::remove_all(p, ec);
                if (!ec) break;
                ec.clear();
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
        };
        cleanup_file(id_path);
        cleanup_file(trust_path);
    }
}

static void test_rpc_plain_refused() {
    // Without TLS certificate/key and without AURELIA_RPC_ALLOW_PLAIN=1,
    // RpcServer must refuse to serve plaintext (returns 1 before listening).
    set_env_portable("AURELIA_RPC_TLS_CERT", nullptr);
    set_env_portable("AURELIA_RPC_TLS_KEY", nullptr);
    set_env_portable("AURELIA_RPC_ALLOW_PLAIN", nullptr);
    NodeContext node(params());
    std::string err;
    CHECK(node.initialize(err));
    RpcServer server(node);
    CHECK(server.run(18661, err) == 1);
    CHECK(err.find("plaintext") != std::string::npos);
}

static void test_difficulty_vectors() {
    // Independent vectors derived directly from the AUR-DIFF-1 formula in
    // doc/CONSENSUS.md: span = 2016*600; observed clamped to [span/4, span*4];
    // next = anchor * observed / span, then clamped to [min_target, pow_limit].
    const ConsensusParams& reg = params();
    const uint64_t span =
        static_cast<uint64_t>(reg.difficulty_interval_blocks) * reg.block_interval_seconds;
    CHECK(span == 967680ULL); // 2016 * 480 (F68 interval)
    const Target anchor = max_target(); // regtest pow_limit == initial_target == max
    Target expected_half{};
    expected_half.fill(0xff);
    expected_half[0] = 0x7f; // floor((2^512-1)/2) = 2^511-1
    Target expected_quarter{};
    expected_quarter.fill(0xff);
    expected_quarter[0] = 0x3f; // floor((2^512-1)/4) = 2^510-1
    CHECK(retarget_target(reg, anchor, 1000000, 1000000 + span) == anchor);
    CHECK(retarget_target(reg, anchor, 1000000, 1000000 + span / 2) == expected_half);
    CHECK(retarget_target(reg, anchor, 1000000, 1000000 + span * 4) == anchor); // clamp to pow_limit
    CHECK(retarget_target(reg, anchor, 1000000, 1000000) == expected_quarter);  // observed 0 -> span/4
    CHECK(retarget_target(reg, anchor, 1000000, 1000000 + span / 4) == expected_quarter);
    // Mainnet minimum-target floor: retargeting down from the floor stays there.
    const ConsensusParams& main = mainnet_params();
    CHECK(retarget_target(main, main.min_target, 0, span / 4) == main.min_target);
    // Zero span (degenerate params) returns the anchor unchanged.
    ConsensusParams zero_span = reg;
    zero_span.difficulty_interval_blocks = 0;
    CHECK(retarget_target(zero_span, anchor, 0, 999999) == anchor);
    // Repeated quarter-span retargets divide the target by 4 each step:
    // after 5 steps the anchor (2^512-1) becomes floor((2^512-1)/1024) = 2^502-1.
    {
        Target cur = anchor;
        Target expected1024{};
        expected1024.fill(0xff);
        expected1024[0] = 0x00;
        expected1024[1] = 0x3f;
        for (int i = 0; i < 5; ++i) {
            cur = retarget_target(reg, cur, 2000000, 2000000 + span / 4);
        }
        CHECK(cur == expected1024);
    }
}

static void test_consensus_edges() {
    // BigUInt arithmetic guards: underflow and division by zero must throw,
    // not wrap (consensus code paths rely on these never silently succeeding).
    {
        bool threw = false;
        try {
            (void)BigUInt(1).sub(BigUInt(2));
        } catch (const std::underflow_error&) {
            threw = true;
        }
        CHECK(threw);
        threw = false;
        try {
            (void)BigUInt(1).divmod(BigUInt(0));
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);
    }
    // PoW boundary: hash == target meets target (<=), hash above does not.
    {
        Target t;
        t.fill(0xff);
        t[0] = 0x7f;
        Hash512 h{};
        std::copy(t.begin(), t.end(), h.begin());
        CHECK(hash_meets_target(h, t));
        h[0] = 0x80;
        CHECK(!hash_meets_target(h, t));
    }
    // Supply extremes.
    CHECK(cumulative_issuance(params(), std::numeric_limits<uint64_t>::max()) ==
          params().total_supply_units);
    CHECK(subsidy_at_height(params(), params().emission_blocks) > 0);
    // Median-time-past: even window uses the upper median (index n/2).
    CHECK(median_time_past({100, 200, 300, 400}, 4) == 300);
    CHECK(median_time_past({400, 100, 300, 200}, 4) == 300);
    CHECK(median_time_past({}, 11) == 0);
    CHECK(median_time_past({42}, 11) == 42);

    // Rejected manipulations on a fresh chain (regtest PoW passes trivially,
    // so these isolate the non-PoW rules).
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice.has_value() && bob.has_value());
    Block good;
    CHECK(mine_block(params(), chain, alice->locking_script, {}, timestamp_for(chain, 1), 0,
                     1000000, good, err));

    Block future = good;
    future.header.timestamp = kNow + params().max_future_block_time_seconds + 1;
    std::string e_future;
    CHECK(!accept(chain, future, &e_future));
    CHECK(e_future.find("future") != std::string::npos);

    Block bad_pow = good;
    bad_pow.header.target = Target{};
    bad_pow.header.target[63] = 1; // minimum positive target: mined hash exceeds it
    std::string e_pow;
    CHECK(!accept(chain, bad_pow, &e_pow));

    // Fund alice to maturity, then try to spend the same coin twice in one block.
    CHECK(accept(chain, good));
    for (uint32_t h = chain.height() + 1; h <= params().coinbase_maturity_blocks + 1; ++h) {
        CHECK(mine_and_accept(chain, alice->locking_script));
    }
    const Coin* coin = nullptr;
    OutPoint prev;
    for (const auto& [op, c] : chain.utxo().coins()) {
        // Earliest alice coinbase: map order is by outpoint, not height, and
        // a later coinbase would still be immature at the spend height.
        if (c.locking_script == alice->locking_script && c.coinbase &&
            (!coin || c.height < coin->height)) {
            coin = &c;
            prev = op;
        }
    }
    CHECK(coin != nullptr);
    if (!coin) return;
    Transaction tx1 = make_transfer(params(), *coin, prev, bob->locking_script, 1, alice->keypair);
    Transaction tx2 =
        make_transfer(params(), *coin, prev, bob->locking_script, 2, alice->keypair);
    Block dbl;
    CHECK(mine_block(params(), chain, alice->locking_script, {tx1, tx2},
                     timestamp_for(chain, chain.height() + 1), 0, 1000000, dbl, err));
    std::string e_dbl;
    CHECK(!accept(chain, dbl, &e_dbl));
    // The single, non-conflicting spend still validates afterwards.
    std::string verr;
    CHECK(validate_transaction(params(), tx1, chain.utxo(), chain.height() + 1, verr));

    // The same transaction twice in one block is also a double-spend.
    Block dup;
    CHECK(mine_block(params(), chain, alice->locking_script, {tx1, tx1},
                     timestamp_for(chain, chain.height() + 1), 0, 1000000, dup, err));
    std::string e_dup;
    CHECK(!accept(chain, dup, &e_dup));

    // Mempool must reject the conflicting spend while accepting the first.
    TxMempool pool;
    CHECK(pool.add(tx1, err));
    CHECK(!pool.add(tx2, err));
}

static void test_mempool_expiry() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice.has_value() && bob.has_value());
    CHECK(mine_and_accept(chain, alice->locking_script));
    for (uint32_t h = chain.height() + 1; h <= params().coinbase_maturity_blocks + 1; ++h) {
        CHECK(mine_and_accept(chain, alice->locking_script));
    }
    const Coin* coin = nullptr;
    OutPoint prev;
    for (const auto& [op, c] : chain.utxo().coins()) {
        if (c.locking_script == alice->locking_script && c.coinbase &&
            (!coin || c.height < coin->height)) {
            coin = &c;
            prev = op;
        }
    }
    CHECK(coin != nullptr);
    if (!coin) return;
    Transaction tx1 = make_transfer(params(), *coin, prev, bob->locking_script, 1, alice->keypair);
    Transaction tx2 = make_transfer(params(), *coin, prev, bob->locking_script, 2, alice->keypair);
    TxMempool pool;
    CHECK(pool.add(tx1, err));
    CHECK(!pool.add(tx2, err)); // still conflicting while tx1 is fresh
    const auto cutoff = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    CHECK(pool.purge_expired(cutoff) == 1);
    CHECK(pool.empty());
    CHECK(pool.add(tx2, err)); // expired conflict no longer blocks
}

static void test_orphan_block() {
    // Builder chain mines two blocks; the child is offered to the node first
    // (unknown parent -> orphan pool), then the parent lands and the retry
    // accepts the orphan automatically.
    ChainState builder(params());
    std::string err;
    CHECK(builder.initialize(err));
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w.has_value());
    Block b1, b2;
    CHECK(mine_block(params(), builder, w->locking_script, {}, timestamp_for(builder, 1), 0,
                     1000000, b1, err));
    CHECK(builder.accept_block(b1, kNow, err));
    CHECK(mine_block(params(), builder, w->locking_script, {}, timestamp_for(builder, 2), 0,
                     1000000, b2, err));
    CHECK(builder.accept_block(b2, kNow, err));

    NodeContext node(params());
    CHECK(node.initialize(err));
    CHECK(!node.accept_block(b2, kNow, err)); // unknown parent -> orphan pool
    CHECK(node.chain().height() == 0);
    CHECK(node.accept_block(b1, kNow, err)); // retry accepts the orphan
    CHECK(node.chain().height() == 2);
    CHECK(node.chain().tip_hash() == b2.header.hash());
}

static void test_orphan_persist() {
    // Regression (F47): an orphan accepted via the retry inside
    // accept_block must be persisted along with its parent. Previously only
    // the top-level block was written, so a later child block was stored
    // without its parent and restart replay failed permanently with
    // "unknown parent block" (node bricked). Found live in the F45
    // 3-miner soak: node C stopped restarting after a fork-aware sync
    // fetched a block it already held on a side branch.
    ChainState builder(params());
    std::string err;
    CHECK(builder.initialize(err));
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w.has_value());
    Block b1, b2, b3;
    CHECK(mine_block(params(), builder, w->locking_script, {}, timestamp_for(builder, 1), 0,
                     1000000, b1, err));
    CHECK(builder.accept_block(b1, kNow, err));
    CHECK(mine_block(params(), builder, w->locking_script, {}, timestamp_for(builder, 2), 0,
                     1000000, b2, err));
    CHECK(builder.accept_block(b2, kNow, err));
    CHECK(mine_block(params(), builder, w->locking_script, {}, timestamp_for(builder, 3), 0,
                     1000000, b3, err));
    CHECK(builder.accept_block(b3, kNow, err));

    const char* path = "build/test_orphan_persist.aub";
    { std::error_code ec; std::filesystem::remove_all(path, ec); }
    {
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        CHECK(!node.accept_block_persist(b2, kNow, err)); // orphan: unknown parent, not persisted
        CHECK(node.accept_block_persist(b1, kNow, err));  // retry accepts b2; b2 must persist too
        CHECK(node.chain().height() == 2);
        CHECK(node.chain().tip_hash() == b2.header.hash());
        CHECK(node.accept_block_persist(b3, kNow, err));  // child of the retry-accepted orphan
        CHECK(node.chain().height() == 3);
        CHECK(node.chain().tip_hash() == b3.header.hash());
    }
    {   // Restart: replay must find every parent and reach the same tip.
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 3);
        CHECK(node.chain().tip_hash() == b3.header.hash());
        // Re-accepting an already-known block reports duplicate (sync
        // callers treat this as non-fatal).
        CHECK(!node.accept_block_persist(b2, kNow, err));
        CHECK(err.find("duplicate") != std::string::npos);
    }
    { std::error_code ec; std::filesystem::remove_all(path, ec); }
}

static void test_utxo_accumulator() {
    // F52 research prototype: MMR membership/spent proofs, determinism,
    // tamper rejection, checkpoint rollback, and rebuild-from-coins-view
    // equivalence with incremental appends in canonical (map) order.
    auto make_op = [](uint32_t i) {
        OutPoint op;
        op.txid.fill(static_cast<uint8_t>(i * 37 + 11));
        op.txid[0] = static_cast<uint8_t>(i & 0xff);
        op.txid[1] = static_cast<uint8_t>((i >> 8) & 0xff);
        op.index = i % 5;
        return op;
    };
    auto make_coin = [](uint32_t i) {
        Coin c;
        c.value = 1000 + i * 12345;
        c.locking_script = Bytes{0x51, static_cast<uint8_t>(i & 0xff), 0xac};
        c.height = i;
        c.coinbase = (i % 3 == 0);
        return c;
    };
    UtxoAccumulator acc;
    for (uint32_t i = 0; i < 100; ++i) {
        acc.append_utxo(make_op(i), make_coin(i));
        if (i == 49) acc.checkpoint(50);
    }
    acc.checkpoint(100);
    const Hash512 root100 = acc.utxo_root();
    CHECK(acc.utxo_count() == 100);
    // Determinism: a second accumulator fed the same order agrees.
    UtxoAccumulator same;
    for (uint32_t i = 0; i < 100; ++i) same.append_utxo(make_op(i), make_coin(i));
    CHECK(same.utxo_root() == root100);
    // Membership proofs verify for present leaves (sampled incl. edges).
    for (uint32_t i : {0u, 1u, 2u, 7u, 31u, 63u, 64u, 99u}) {
        UtxoAccumulator::Proof proof;
        CHECK(acc.proof_for_utxo(make_op(i), make_coin(i), proof));
        CHECK(UtxoAccumulator::verify_membership(root100, proof, false));
        CHECK(!UtxoAccumulator::verify_membership(root100, proof, true));
    }
    // Tampered coin and absent outpoint have no valid proof.
    {
        Coin bad = make_coin(7);
        bad.value += 1;
        UtxoAccumulator::Proof proof;
        CHECK(!acc.proof_for_utxo(make_op(7), bad, proof));
        CHECK(!acc.proof_for_utxo(make_op(500), make_coin(500), proof));
        CHECK(acc.proof_for_utxo(make_op(7), make_coin(7), proof));
        UtxoAccumulator::Proof forged = proof;
        forged.leaf_hash[0] ^= 0xff;
        CHECK(!UtxoAccumulator::verify_membership(root100, forged, false));
        forged = proof;
        forged.path[0][0] ^= 0xff;
        CHECK(!UtxoAccumulator::verify_membership(root100, forged, false));
    }
    // Spent-set proofs are family-separated by domain.
    for (uint32_t i = 0; i < 10; ++i) acc.append_spent(make_op(i));
    const Hash512 spent_root = acc.spent_root();
    CHECK(acc.spent_count() == 10);
    {
        UtxoAccumulator::Proof proof;
        CHECK(acc.proof_for_spent(make_op(3), proof));
        CHECK(UtxoAccumulator::verify_membership(spent_root, proof, true));
        CHECK(!UtxoAccumulator::verify_membership(spent_root, proof, false));
        CHECK(!acc.proof_for_spent(make_op(50), proof));
    }
    // Rollback to height 50 restores the earlier root and drops later leaves.
    CHECK(acc.rollback_to_height(50));
    CHECK(acc.utxo_count() == 50);
    CHECK(acc.utxo_root() != root100);
    {
        UtxoAccumulator fifty;
        for (uint32_t i = 0; i < 50; ++i) fifty.append_utxo(make_op(i), make_coin(i));
        CHECK(acc.utxo_root() == fifty.utxo_root());
        UtxoAccumulator::Proof proof;
        CHECK(!acc.proof_for_utxo(make_op(75), make_coin(75), proof));
        CHECK(acc.proof_for_utxo(make_op(49), make_coin(49), proof));
        CHECK(UtxoAccumulator::verify_membership(acc.utxo_root(), proof, false));
    }
    CHECK(!acc.rollback_to_height(999));
    // Rebuild-from-view equals incremental appends in canonical map order.
    CoinsView view;
    for (uint32_t i = 0; i < 100; ++i) view.add(make_op(i), make_coin(i));
    UtxoAccumulator rebuilt;
    rebuilt.rebuild(view);
    UtxoAccumulator incremental;
    for (const auto& [op, coin] : view.coins()) incremental.append_utxo(op, coin);
    CHECK(rebuilt.utxo_root() == incremental.utxo_root());
    CHECK(rebuilt.utxo_count() == 100);
    CHECK(rebuilt.spent_count() == 0);
}

static void test_snapshot_manifest() {
    // F55: snapshot manifest binds height/block/roots/counts; checksum
    // detects corruption, cryptographic roots detect state tampering, and
    // verification compares every field against live chain state.
    const char* path = "build/test_snapman.aub";
    const std::string mpath = std::string(path) + ".snapshot";
    auto cleanup = [&] {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        for (const char* suffix : {"", ".tmp", ".bak"}) {
            std::filesystem::remove(std::string(path) + ".mmr" + suffix, ec);
            std::filesystem::remove(std::string(path) + ".smt" + suffix, ec);
            std::filesystem::remove(mpath + suffix, ec);
        }
        std::filesystem::remove(std::string(path) + ".peers", ec);
    };
    cleanup();
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w.has_value());
    std::string err;
    OutPoint first_coinbase;
    {
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        for (uint32_t h = 1; h <= 3; ++h) {
            Block b;
            CHECK(mine_block(params(), node.chain(), w->locking_script, {},
                             timestamp_for(node.chain(), h), 0, 1000000, b, err));
            CHECK(node.accept_block_persist(b, kNow, err));
            if (h == 1) first_coinbase = OutPoint{b.transactions[0].txid(), 0};
        }
        CHECK(node.snapshot_tip(err)); // also writes .mmr/.smt/.snapshot
        SnapshotManifest m;
        CHECK(read_snapshot_manifest_file(mpath, m, err));
        CHECK(m.version == 1);
        CHECK(m.network_name == "regtest");
        CHECK(m.chain_id == params().chain_id);
        CHECK(m.height == 3);
        CHECK(m.block_hash == node.chain().tip_hash());
        CHECK(m.utxo_count == 3);
        CHECK(m.smt_root == node.smt_root());
        CHECK(m.mmr_utxo_root == node.utxo_accumulator_root(false));
        CHECK(node.verify_snapshot_manifest(m, err));
        {   // Unsupported manifest version is rejected even with a valid checksum.
            SnapshotManifest v2 = m;
            v2.version = 2;
            SnapshotManifest parsed;
            CHECK(!parse_snapshot_manifest(serialize_snapshot_manifest(v2), parsed, err));
            CHECK(err.find("version") != std::string::npos);
        }
        // SMT proof for a live coin verifies against the manifest root.
        SparseMerkleTree::Proof proof;
        CHECK(node.smt_proof_for_outpoint(first_coinbase, proof));
        CHECK(proof.present);
        CHECK(SparseMerkleTree::verify(m.smt_root, proof));
        // Tamper height but fix the checksum: parse succeeds, cryptographic
        // comparison against live state fails on the height field.
        {
            std::ifstream in(mpath, std::ios::binary);
            std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            const size_t hpos = text.find("height=");
            CHECK(hpos != std::string::npos);
            text[hpos + 7] = static_cast<char>(text[hpos + 7] + 1);
            const size_t sum_pos = text.rfind("\nchecksum=");
            CHECK(sum_pos != std::string::npos);
            const std::string body = text.substr(0, sum_pos + 1);
            const Hash256 sum = sha3_256(Bytes(body.begin(), body.end()));
            const std::string fixed = body + "checksum=" + hex_encode(sum) + "\n";
            std::ofstream out(mpath, std::ios::binary | std::ios::trunc);
            out << fixed;
        }
        {
            SnapshotManifest tampered;
            CHECK(read_snapshot_manifest_file(mpath, tampered, err)); // checksum valid again
            CHECK(tampered.height == 4);
            CHECK(!node.verify_snapshot_manifest(tampered, err));
            CHECK(err.find("height") != std::string::npos);
        }
        // Restore a valid manifest for the restart check below.
        CHECK(node.write_current_snapshot_manifest(err));
    }
    {
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        SnapshotManifest m;
        CHECK(read_snapshot_manifest_file(mpath, m, err));
        CHECK(node.verify_snapshot_manifest(m, err));
        CHECK(node.smt_root() == m.smt_root); // persisted SMT adopted after restart
    }
    {   // Corrupt the persisted SMT: restart must rebuild it from the live
        // UTXO set and land on exactly the manifest root (no silent trust).
        const std::string smt_file = std::string(path) + ".smt";
        std::fstream f(smt_file, std::ios::binary | std::ios::in | std::ios::out);
        CHECK(f.good());
        f.seekp(30);
        const char x = static_cast<char>(0xff);
        f.write(&x, 1);
        f.close();
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        SnapshotManifest m;
        CHECK(read_snapshot_manifest_file(mpath, m, err));
        CHECK(node.smt_root() == m.smt_root);
        CHECK(node.verify_snapshot_manifest(m, err));
    }
    cleanup();
}

// F67-02: fast-path vs manual-validation equivalence. The same crafted
// blocks are run through (1) ChainState::accept_block on a copy (tip
// fast path / reorg path) and (2) validate_block manually over the same
// parent view with post_view materialization. Verdicts must agree
// exactly, and on acceptance the resulting UTXO sets must be identical.
static void test_fastpath_equivalence() {
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto carol = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob && carol);
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    Coin mature_coin;
    OutPoint mature_prev;
    Coin fresh_coin;
    OutPoint fresh_prev;
    for (uint32_t h = 1; h <= 105; ++h) {
        Block b;
        CHECK(mine_block(params(), chain, alice->locking_script, {}, timestamp_for(chain, h),
                         0, 1000000, b, err));
        CHECK(accept(chain, b));
        if (h == 1) {
            mature_coin = Coin{b.transactions[0].outputs[0].value, b.transactions[0].outputs[0].locking_script, h, true};
            mature_prev = OutPoint{b.transactions[0].txid(), 0};
        }
        if (h == 105) {
            fresh_coin = Coin{b.transactions[0].outputs[0].value, b.transactions[0].outputs[0].locking_script, h, true};
            fresh_prev = OutPoint{b.transactions[0].txid(), 0};
        }
    }
    const uint32_t H = chain.height();
    CHECK(H == 105);
    auto mtp_for = [&](const ChainState& c, uint32_t parent_h) {
        std::vector<uint64_t> ts;
        for (uint32_t h = parent_h;; --h) {
            ts.push_back(c.ancestor_at_height(h)->header.timestamp);
            if (h == 0 || ts.size() >= params().mtp_blocks) break;
        }
        std::reverse(ts.begin(), ts.end());
        return median_time_past(ts, params().mtp_blocks);
    };
    auto coins_equal = [](const CoinsView& x, const CoinsView& y) {
        if (x.size() != y.size()) return false;
        for (const auto& [op, coin] : x.coins()) {
            const Coin* other = y.get(op);
            if (!other || other->value != coin.value ||
                other->locking_script != coin.locking_script || other->height != coin.height ||
                other->coinbase != coin.coinbase) return false;
        }
        return true;
    };
    int case_no = 0;
    auto run_case = [&](const Block& blk, bool expect_ok) {
        ++case_no;
        ChainState copy = chain;
        std::string e1;
        const bool v1 = copy.accept_block(blk, kNow, e1);
        CoinsView post;
        std::string e2;
        const bool v2 = validate_block(params(), blk, chain.utxo(), H + 1, mtp_for(chain, H),
                                       kNow, e2, &post);
        if (v1 != v2 || v1 != expect_ok) {
            std::cerr << "equivalence mismatch case " << case_no << ": fast=" << v1
                      << " manual=" << v2 << " expect=" << expect_ok
                      << " e1=" << e1 << " e2=" << e2 << "\n";
        }
        CHECK(v1 == v2);
        CHECK(v1 == expect_ok);
        if (v1 && v2) CHECK(coins_equal(copy.utxo(), post));
    };
    auto block_with = [&](const std::vector<Transaction>& txs) {
        return create_block(params(), chain, alice->locking_script, txs, timestamp_for(chain, H + 1));
    };
    Transaction tx1 = make_transfer(params(), mature_coin, mature_prev, bob->locking_script,
                                    1000, alice->keypair);
    run_case(block_with({tx1}), true);                                            // 1 valid spend
    {   // 2 same-block chained spend (tx2 spends tx1's output)
        Coin c2{1000, bob->locking_script, H + 1, false};
        Transaction tx2 = make_transfer(params(), c2, OutPoint{tx1.txid(), 0},
                                        alice->locking_script, 900, bob->keypair);
        run_case(block_with({tx1, tx2}), true);
    }
    {   // 3 double-spend inside block (conflicting second spend)
        Transaction tx1b = make_transfer(params(), mature_coin, mature_prev,
                                         carol->locking_script, 1000, alice->keypair);
        run_case(block_with({tx1, tx1b}), false);
    }
    {   // 4 duplicate input within one tx
        Transaction dup = tx1;
        dup.inputs.push_back(tx1.inputs[0]);
        run_case(block_with({dup}), false);
    }
    {   // 5 immature coinbase spend (fresh coinbase at H)
        Transaction imm = make_transfer(params(), fresh_coin, fresh_prev, bob->locking_script,
                                        1000, alice->keypair);
        run_case(block_with({imm}), false);
    }
    {   // 6 bad signature byte
        Transaction bad = tx1;
        bad.inputs[0].signature[3] ^= 0xFF;
        run_case(block_with({bad}), false);
    }
    {   // 7 wrong chain_id (resigned so only the chain check can fire)
        Transaction wrong = tx1;
        wrong.chain_id = 999;
        CHECK(sign_transaction_input(params(), wrong, 0, mature_coin, alice->keypair));
        run_case(block_with({wrong}), false);
    }
    {   // 8 outputs exceed inputs
        Transaction infl = make_transfer(params(), mature_coin, mature_prev, bob->locking_script,
                                         mature_coin.value + 1, alice->keypair);
        run_case(block_with({infl}), false);
    }
    {   // 9 extra zero-value output (valid)
        Transaction z = tx1;
        TxOutput extra;
        extra.value = 0;
        extra.locking_script = bob->locking_script;
        z.outputs.push_back(extra);
        CHECK(sign_transaction_input(params(), z, 0, mature_coin, alice->keypair));
        run_case(block_with({z}), true);
    }
    {   // 10 coinbase overclaim by 1 (merkle recomputed, PoW trivial on regtest)
        Block blk = block_with({tx1});
        blk.transactions[0].outputs[0].value += 1;
        blk.header.merkle_root = blk.merkle_root_from_transactions();
        run_case(blk, false);
    }
    {   // 11 bad merkle root
        Block blk = block_with({tx1});
        blk.header.merkle_root[0] ^= 0xFF;
        run_case(blk, false);
    }
    // 12 reorg path: side block at height H (parent H-1), valid and invalid.
    for (int variant = 0; variant < 2; ++variant) {
        ChainState rolled = chain;
        const Hash512 hprev = chain.ancestor_at_height(H - 1)->header.hash();
        CHECK(rolled.rollback_to_hash(hprev));
        Transaction side_tx = (variant == 0)
            ? make_transfer(params(), mature_coin, mature_prev, bob->locking_script, 1500, alice->keypair)
            : Transaction{};
        if (variant == 1) {
            side_tx = make_transfer(params(), mature_coin, mature_prev, bob->locking_script, 1500, alice->keypair);
            side_tx.inputs[0].signature[5] ^= 0xFF;
        }
        Block side = create_block(params(), rolled, carol->locking_script, {side_tx},
                                  timestamp_for(rolled, H));
        const bool expect_ok = variant == 0;
        ChainState copy = chain;
        std::string e1;
        const bool v1 = copy.accept_block(side, kNow, e1);
        CoinsView post;
        std::string e2;
        const bool v2 = validate_block(params(), side, rolled.utxo(), H, mtp_for(chain, H - 1),
                                       kNow, e2, &post);
        if (v1 != v2 || v1 != expect_ok) {
            std::cerr << "equivalence mismatch reorg variant " << variant
                      << ": reorg=" << v1 << " manual=" << v2 << " e1=" << e1 << " e2=" << e2 << "\n";
        }
        CHECK(v1 == v2);
        CHECK(v1 == expect_ok);
        // Equal-work side block never displaces the tip in either path.
        CHECK(copy.tip_hash() == chain.tip_hash());
    }
    CHECK(case_no == 11);
}

// F67-04: selfish-mining publication economics, modeled over REAL
// ChainState acceptance (blocks are created by the reference miner and
// accepted through the real accept path; only the mining lottery is
// modeled). Strategy variant: publish all private blocks whenever the
// private chain is strictly ahead; on an equal-height race publish the
// competing block and abandon the private fork (gamma=0 propagation:
// honest tip wins ties). Work per block is constant on regtest, so
// chainwork == length and rewards are counted from canonical coinbases.
static void test_selfish_mining_model() {
    struct Rng {
        uint64_t s;
        uint64_t next() {
            s += 0x9e3779b97f4a7c15ULL;
            uint64_t z = s;
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
            z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
            return z ^ (z >> 31);
        }
        double uniform() { return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0); }
    };
    auto kh = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto ks = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(kh && ks);
    auto run = [&](double selfish_share, bool selfish_strategy, uint64_t seed) {
        Rng rng{seed};
        std::string err;
        ChainState honest(params());
        CHECK(honest.initialize(err));
        ChainState selfish = honest;
        uint32_t fork_h = 0;
        auto publish_private = [&]() {
            for (uint32_t h = fork_h + 1; h <= selfish.height(); ++h) {
                const Block* b = selfish.ancestor_at_height(h);
                if (b) CHECK(accept(honest, *b));
            }
            selfish = honest;
            fork_h = honest.height();
        };
        for (int round = 0; round < 400; ++round) {
            const bool s_wins = rng.uniform() < selfish_share;
            if (!s_wins) {
                Block b = create_block(params(), honest, kh->locking_script, {},
                                       timestamp_for(honest, honest.height() + 1));
                CHECK(accept(honest, b));
                if (selfish.find_block(b.header.previous_hash)) {
                    std::string e2;
                    (void)selfish.accept_block(b, kNow, e2);
                }
                if (selfish_strategy && selfish.height() + 1 == honest.height()) {
                    // Honest chain caught up to within one: publish the
                    // competing private block at this height (gamma=0 tie:
                    // honest tip is kept), then abandon the private fork.
                    const Block* priv = selfish.ancestor_at_height(honest.height());
                    if (priv) {
                        std::string e2;
                        (void)honest.accept_block(*priv, kNow, e2); // side block, loses tie (gamma=0)
                    }
                    selfish = honest;
                    fork_h = honest.height();
                }
            } else {
                Block b = create_block(params(), selfish, ks->locking_script, {},
                                       timestamp_for(selfish, selfish.height() + 1));
                CHECK(accept(selfish, b));
                if (!selfish_strategy) {
                    CHECK(accept(honest, b));
                }
                // Selfish strategy: withhold. Publish only when the honest
                // chain has caught up to within one block (handled in the
                // honest-win branch) — never merely for being ahead by one.
            }
            if (selfish.tip_hash() == honest.tip_hash()) fork_h = honest.height();
        }
        if (selfish_strategy && selfish.height() > honest.height()) publish_private();
        size_t h_coins = 0, s_coins = 0;
        for (const auto& [op, coin] : honest.utxo().coins()) {
            if (!coin.coinbase) continue;
            if (coin.locking_script == ks->locking_script) ++s_coins;
            if (coin.locking_script == kh->locking_script) ++h_coins;
        }
        const double total = static_cast<double>(h_coins + s_coins);
        return total > 0 ? static_cast<double>(s_coins) / total : 0.0;
    };
    for (double share : {0.25, 0.33, 0.40, 0.45}) {
        const double honest_r = run(share, false, 12345);
        const double selfish_r = run(share, true, 12345);
        std::cerr << "selfish-model share=" << share << " honest_reward=" << honest_r
                  << " selfish_reward=" << selfish_r << "\n";
        // Baseline sanity: publish-always reward tracks hash share.
        CHECK(std::abs(honest_r - share) < 0.08);
        if (share == 0.25) {
            // With gamma=0 propagation, minority selfish mining must not
            // beat honest mining at 25% (classic threshold ~1/3).
            CHECK(selfish_r <= honest_r + 0.03);
        }
    }
}

// F67-06: snapshot + prune + restart at storage level, incl. the F65-01
// anchor-fallback divergence pinned against full-history replay.
static void test_persist_prune_restart() {
    ConsensusParams p = regtest_params(); // epoch 2016; custom 240s spacing below
    const char* path = "build/test_f67_prune.aub";
    auto cleanup = [&] {
        std::error_code ec;
        std::filesystem::remove_all(path, ec); // LevelDB directory itself
        for (const char* suffix : {".mmr", ".mmr.tmp", ".mmr.bak", ".smt", ".smt.tmp",
                                   ".smt.bak", ".peers", ".snapshot"}) {
            std::filesystem::remove(std::string(path) + suffix, ec);
        }
    };
    cleanup();
    auto key = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto key2 = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(key.has_value() && key2.has_value());
    const uint64_t G = p.genesis_timestamp;
    auto ts_at = [&](uint32_t h) { return G + 240ULL * h; }; // 2x-fast chain
    std::string err;
    std::vector<Block> history;
    Hash512 tip211;
    size_t utxo211 = 0;
    {
        NodeContext node(p);
        CHECK(node.initialize_with_storage(path, err));
        for (uint32_t h = 1; h <= 211; ++h) {
            Block b;
            CHECK(mine_block(p, node.chain(), key->locking_script, {}, ts_at(h),
                             0, 1000000, b, err));
            CHECK(node.accept_block_persist(b, kNow, err));
            history.push_back(b);
        }
        tip211 = node.chain().tip_hash();
        utxo211 = node.chain().utxo().size();
        CHECK(node.snapshot_tip(err));
        CHECK(node.prune_below_height(205, err));
    }
    std::vector<Block> post_blocks;
    {
        NodeContext node(p);
        CHECK(node.initialize_with_storage(path, err)); // exercises F67-01 manifest gate
        CHECK(node.chain().height() == 211);
        CHECK(node.chain().tip_hash() == tip211);
        CHECK(node.chain().utxo().size() == utxo211);
        // Post-snapshot mining to h300 at the same 2x-fast spacing. With
        // retained headers seeded at reopen, the reopened node's ASERT
        // anchor chain is exact (genesis anchor), so its targets must
        // match the full-history reference at every height (F65-01 fix).
        for (uint32_t h = 212; h <= 300; ++h) {
            Block b;
            CHECK(mine_block(p, node.chain(), key->locking_script, {}, ts_at(h),
                             0, 1000000, b, err));
            CHECK(node.accept_block_persist(b, kNow, err));
            post_blocks.push_back(b);
        }
        CHECK(node.chain().height() == 300);
        CHECK(node.chain().utxo().size() == 300);
        // F68 header retention: pre-snapshot headers are indexed (anchor/MTP
        // walks exact), but rollback/reorg into them is refused.
        const Block* hdr100 = node.chain().ancestor_at_height(100);
        CHECK(hdr100 != nullptr);
        CHECK(!node.chain().rollback_to_hash(hdr100->header.hash()));
        {
            ChainState ref199(p);
            CHECK(ref199.initialize(err));
            for (uint32_t i = 0; i < 199; ++i) CHECK(accept(ref199, history[i]));
            Block side = create_block(p, ref199, key2->locking_script, {}, ts_at(200));
            {
                bool found = false;
                for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
                    side.header.nonce = nonce;
                    found = hash_meets_target(side.header.hash(), side.header.target);
                }
                CHECK(found);
            }
            std::string serr;
            CHECK(!node.chain().accept_block(side, kNow, serr));
            CHECK(serr.find("snapshot horizon") != std::string::npos);
        }
    }
    {
        ChainState reference(p);
        CHECK(reference.initialize(err));
        for (const auto& b : history) CHECK(accept(reference, b));
        CHECK(reference.tip_hash() == tip211);
        for (const auto& b : post_blocks) CHECK(accept(reference, b));
        CHECK(reference.height() == 300);
        CHECK(reference.tip_hash() == post_blocks.back().header.hash());
        // F65-01 RESOLVED at storage level: retained headers give the
        // reopened node the exact genesis anchor, so its ASERT targets
        // match the full-history reference at every height.
    }
    cleanup();
}

// F68: randomized differential testing fast-vs-manual validation.
static void test_differential_randomized() {
    struct Rng {
        uint64_t s;
        uint64_t next() {
            s += 0x9e3779b97f4a7c15ULL;
            uint64_t z = s;
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
            z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
            return z ^ (z >> 31);
        }
        uint64_t below(uint64_t n) { return n ? next() % n : 0; }
        bool chance(uint64_t pct) { return below(100) < pct; }
    };
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto carol = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob && carol);
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    Coin mature_coin;
    OutPoint mature_prev;
    Coin fresh_coin;
    OutPoint fresh_prev;
    for (uint32_t h = 1; h <= 105; ++h) {
        Block b;
        CHECK(mine_block(params(), chain, alice->locking_script, {}, timestamp_for(chain, h),
                         0, 1000000, b, err));
        CHECK(accept(chain, b));
        if (h == 1) {
            mature_coin = Coin{b.transactions[0].outputs[0].value, b.transactions[0].outputs[0].locking_script, h, true};
            mature_prev = OutPoint{b.transactions[0].txid(), 0};
        }
        if (h == 105) {
            fresh_coin = Coin{b.transactions[0].outputs[0].value, b.transactions[0].outputs[0].locking_script, h, true};
            fresh_prev = OutPoint{b.transactions[0].txid(), 0};
        }
    }
    const uint32_t H = chain.height();
    auto mtp_for = [&](const ChainState& c, uint32_t parent_h) {
        std::vector<uint64_t> ts;
        for (uint32_t h = parent_h;; --h) {
            ts.push_back(c.ancestor_at_height(h)->header.timestamp);
            if (h == 0 || ts.size() >= params().mtp_blocks) break;
        }
        std::reverse(ts.begin(), ts.end());
        return median_time_past(ts, params().mtp_blocks);
    };
    auto coins_equal = [](const CoinsView& x, const CoinsView& y) {
        if (x.size() != y.size()) return false;
        for (const auto& [op, coin] : x.coins()) {
            const Coin* other = y.get(op);
            if (!other || other->value != coin.value ||
                other->locking_script != coin.locking_script || other->height != coin.height ||
                other->coinbase != coin.coinbase) return false;
        }
        return true;
    };
    const Bytes scripts[3] = {alice->locking_script, bob->locking_script, carol->locking_script};
    Rng rng{0xF66001ULL};
    int accepted = 0, rejected = 0;
    for (int iter = 0; iter < 200; ++iter) {
        const bool use_fresh = rng.chance(15);
        const Coin& coin = use_fresh ? fresh_coin : mature_coin;
        const OutPoint& prev = use_fresh ? fresh_prev : mature_prev;
        const uint64_t amt = 1 + rng.below(coin.value + 1000);
        Transaction tx = make_transfer(params(), coin, prev, scripts[rng.below(3)], amt, alice->keypair);
        std::vector<Transaction> txs{tx};
        if (rng.chance(25)) {
            tx = make_transfer(params(), coin, prev, bob->locking_script, amt, alice->keypair);
            txs[0] = tx;
            Coin c2{amt, bob->locking_script, H + 1, false};
            Transaction tx2 = make_transfer(params(), c2, OutPoint{tx.txid(), 0},
                                            alice->locking_script, amt > 1 ? amt - 1 : 1, bob->keypair);
            txs.push_back(tx2);
        }
        switch (rng.below(8)) {
            case 0: break;
            case 1: txs[0].inputs[0].signature[3] ^= 0xFF; break;
            case 2: txs[0].inputs.push_back(txs[0].inputs[0]); break;
            case 3: txs[0].chain_id = 999; CHECK(sign_transaction_input(params(), txs[0], 0, coin, alice->keypair)); break;
            case 4: txs[0].outputs[0].value += 1; CHECK(sign_transaction_input(params(), txs[0], 0, coin, alice->keypair)); break;
            case 5: {
                TxOutput extra; extra.value = 0; extra.locking_script = bob->locking_script;
                txs[0].outputs.push_back(extra);
                CHECK(sign_transaction_input(params(), txs[0], 0, coin, alice->keypair));
                break;
            }
            case 6: txs[0].version = 2; break;
            case 7: txs[0].lock_time = 7; break;
            default: break;
        }
        Block blk = create_block(params(), chain, alice->locking_script, txs, timestamp_for(chain, H + 1));
        if (rng.chance(5)) blk.header.merkle_root[0] ^= 0xFF;
        if (rng.chance(5)) blk.header.timestamp = 1000000000ULL;
        ChainState copy = chain;
        std::string e1;
        const bool v1 = copy.accept_block(blk, kNow, e1);
        CoinsView post;
        std::string e2;
        const bool v2 = validate_block(params(), blk, chain.utxo(), H + 1, mtp_for(chain, H),
                                       kNow, e2, &post);
        if (v1 != v2) {
            std::cerr << "differential mismatch iter=" << iter << " fast=" << v1
                      << " manual=" << v2 << " e1=" << e1 << " e2=" << e2 << "\n";
        }
        CHECK(v1 == v2);
        if (v1 && v2) {
            ++accepted;
            CHECK(coins_equal(copy.utxo(), post));
        } else {
            ++rejected;
        }
    }
    std::cerr << "differential randomized: accepted=" << accepted << " rejected=" << rejected << "\n";
    CHECK(accepted > 20);
    CHECK(rejected > 50);
}

// F68: ASERT-style prototype (not wired into consensus). Exact-power cases
// must be bit-exact; fractional case bounds-checked.
static void test_asert_prototype() {
    ConsensusParams p = regtest_params();
    const uint64_t SP = p.block_interval_seconds;
    const BigUInt anchor_big = target_to_biguint(max_target()) / BigUInt(4);
    const Target anchor = biguint_to_target(anchor_big);
    const uint64_t t0 = 1000000;
    CHECK(asert_next_target(p, anchor, t0, 0, t0 + 96 * SP, 96, 96) == anchor);
    {
        Target slow = asert_next_target(p, anchor, t0, 0, t0 + 96 * SP + 96 * SP, 96, 96);
        CHECK(slow == biguint_to_target(anchor_big.mul_small(2)));
    }
    {
        Target fast = asert_next_target(p, anchor, t0, 0, t0 + 48 * SP, 96, 96);
        const BigUInt f = target_to_biguint(fast);
        CHECK(f < anchor_big);
        CHECK(f.mul_small(2) > anchor_big);
        const BigUInt lhs = f.mul(f).mul_small(2);
        const BigUInt rhs = anchor_big.mul(anchor_big);
        CHECK(lhs.mul_small(10) > rhs.mul_small(9));
        CHECK(lhs.mul_small(10) < rhs.mul_small(11));
    }
    {
        Target extreme = asert_next_target(p, anchor, t0, 0, t0, 9600, 96);
        const BigUInt e = target_to_biguint(extreme);
        CHECK(!target_is_zero(extreme));
        CHECK(e.mul_small(16) <= anchor_big);
    }
    {
        ConsensusParams pz = p;
        pz.block_interval_seconds = 0;
        CHECK(asert_next_target(pz, anchor, t0, 0, t0 + 1000, 10, 96) == anchor);
    }
}

// F68: mempool fee statistics priced against a UTXO view.
static void test_mempool_fee_stats() {
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob);
    for (uint32_t h = 1; h <= 102; ++h) CHECK(mine_and_accept(chain, alice->locking_script));
    std::vector<std::pair<OutPoint, Coin>> coins;
    for (const auto& [op, c] : chain.utxo().coins()) {
        if (c.locking_script == alice->locking_script && c.coinbase) coins.push_back({op, c});
        if (coins.size() == 2) break;
    }
    CHECK(coins.size() == 2);
    TxMempool pool;
    Transaction tx1 = make_transfer(params(), coins[0].second, coins[0].first, bob->locking_script,
                                    coins[0].second.value - 1000, alice->keypair);
    Transaction tx2 = make_transfer(params(), coins[1].second, coins[1].first, bob->locking_script,
                                    coins[1].second.value - 777, alice->keypair);
    CHECK(pool.add(tx1, err));
    CHECK(pool.add(tx2, err));
    Coin ghost{5000, alice->locking_script, 1, false};
    OutPoint ghost_prev;
    ghost_prev.txid.fill(0xAB);
    ghost_prev.index = 3;
    Transaction tx3 = make_transfer(params(), ghost, ghost_prev, bob->locking_script, 4000, alice->keypair);
    CHECK(pool.add(tx3, err));
    auto stats = pool.fee_stats(chain.utxo());
    CHECK(stats.count == 2);
    CHECK(stats.skipped_missing_inputs == 1);
    CHECK(stats.total_fees == 1777);
    auto rate = [](const Transaction& tx, uint64_t fee) {
        // F69: fee rates are denominated per weight-KB, not per serialized KB.
        return fee * 1024 / tx.weight();
    };
    const uint64_t r1 = rate(tx1, 1000), r2 = rate(tx2, 777);
    CHECK(stats.min_fee_per_kb == std::min(r1, r2));
    CHECK(stats.max_fee_per_kb == std::max(r1, r2));
    CHECK(stats.median_fee_per_kb == std::max(r1, r2));
    // F68 fee estimation: tiny budget -> highest rate; huge target -> lowest.
    CHECK(pool.estimate_fee_per_kb(chain.utxo(), 1, 1) == std::max(r1, r2));
    CHECK(pool.estimate_fee_per_kb(chain.utxo(), 10, 100000) == std::min(r1, r2));
    CHECK(TxMempool().estimate_fee_per_kb(chain.utxo(), 6, 1000000) == 0);
    // F68 anti-flood policy: below the load threshold any fee passes;
    // above it, low fee-rate transactions are rejected, high fee-rate pass.
    {
        CoinsView view;
        Coin big{100000, alice->locking_script, 1, false};
        OutPoint big_prev;
        big_prev.txid.fill(0xCD);
        big_prev.index = 0;
        view.add(big_prev, big);
        auto mk_tx = [&](uint64_t out_value) {
            Transaction t;
            t.version = kTxVersion1;
            t.chain_id = params().chain_id;
            TxInput in;
            in.previous = big_prev;
            t.inputs.push_back(in);
            TxOutput o;
            o.value = out_value;
            o.locking_script = bob->locking_script;
            t.outputs.push_back(o);
            return t;
        };
        TxMempool pool2;
        std::string ferr;
        Transaction low = mk_tx(99900);   // fee 100
        Transaction high = mk_tx(1000);   // fee 99000
        CHECK(pool2.fee_admissible(low, view, TxMempool::kFeeLoadBytes - 1, ferr));
        CHECK(!pool2.fee_admissible(low, view, TxMempool::kFeeLoadBytes + 1, ferr));
        CHECK(ferr.find("fee") != std::string::npos);
        CHECK(pool2.fee_admissible(high, view, TxMempool::kFeeLoadBytes + 1, ferr));
    }
}

// F69: PQ capacity — aggregate same-key signing, witness-discount block
// weight, and the fast PoW searcher being identical to the canonical hash.
static void test_f69_pq_capacity() {
    auto alice = create_wallet_key(SignatureAlgorithm::kMlDsa65);
    auto bob = create_wallet_key(SignatureAlgorithm::kMlDsa65);
    CHECK(alice && bob);

    // --- Sha3512Prefix must equal one-shot hashing ---
    {
        Sha3512Prefix ph;
        ph.reset(reinterpret_cast<const uint8_t*>("abc"), 3);
        Hash512 got = ph.digest_with_suffix(reinterpret_cast<const uint8_t*>("def"), 3);
        Bytes abcdef = {'a', 'b', 'c', 'd', 'e', 'f'};
        CHECK(got == sha3_512(abcdef));
        const uint8_t* suffix = reinterpret_cast<const uint8_t*>("xyz");
        ph.reset(reinterpret_cast<const uint8_t*>(""), 0);
        CHECK(ph.digest_with_suffix(suffix, 3) ==
              sha3_512(Bytes{'x', 'y', 'z'}));
    }

    // --- PowSearcher must equal canonical BlockHeader::hash() verdicts ---
    {
        BlockHeader h;
        h.version = kBlockVersion1;
        h.previous_hash.fill(0x11);
        h.merkle_root.fill(0x22);
        h.timestamp = 123456789;
        h.tx_count = 3;
        h.target = max_target();
        PowSearcher ps(h);
        for (uint64_t n : {0ULL, 1ULL, 2ULL, 63ULL, 64ULL, 1000000ULL, ~0ULL}) {
            CHECK(ps.try_nonce(n)); // max target: every hash meets it
        }
        // Boundary: target exactly equal to the canonical hash meets (<=),
        // target minus one does not.
        {
            // The miner-shaped split (216-byte prefix + 12-byte suffix)
            // must reproduce the canonical header hash exactly.
            BlockHeader hd = h;
            hd.nonce = 42;
            Bytes ser = hd.serialize();
            Sha3512Prefix ph;
            Bytes prefix;
            const char* dom = "AUR-BLOCK-v1";
            prefix.insert(prefix.end(), dom, dom + 12);
            prefix.insert(prefix.end(), ser.begin(), ser.begin() + 204);
            ph.reset(prefix.data(), prefix.size());
            CHECK(ph.digest_with_suffix(ser.data() + 204, 12) == hd.hash());
        }
        BlockHeader h2 = h;
        h2.nonce = 42;
        const Hash512 dig = h2.hash();
        // NOTE: target==digest cannot be staged through a header (the
        // target field is itself hashed), so equality semantics are
        // checked on hash_meets_target directly.
        CHECK(hash_meets_target(dig, dig));
        Target below = dig;
        for (int i = 63; i >= 0; --i) {
            if (below[static_cast<size_t>(i)] > 0) {
                below[static_cast<size_t>(i)]--;
                break;
            }
            below[static_cast<size_t>(i)] = 0xff;
        }
        CHECK(!hash_meets_target(dig, below));
        // Mid-range target: verdicts agree with the canonical path.
        BlockHeader h3 = h;
        h3.target.fill(0xff);
        h3.target[0] = 0x0f; // ~1/16 of hashes meet this: many true verdicts
        PowSearcher ps_mid(h3);
        int positives = 0;
        for (uint64_t n = 0; n < 500; ++n) {
            BlockHeader hn = h3;
            hn.nonce = n;
            const bool canon = hash_meets_target(hn.hash(), hn.target);
            if (canon) ++positives;
            CHECK(ps_mid.try_nonce(n) == canon);
        }
        CHECK(positives > 0);
    }

    // --- Chain setup: 205 blocks to alice (100+ mature coinbases) ---
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    for (int i = 0; i < 205; ++i) {
        Block b = create_block(params(), chain, alice->locking_script, {},
                               chain.tip().header.timestamp + params().block_interval_seconds);
        CHECK(chain.accept_block(b, 0, err));
    }
    std::vector<std::pair<OutPoint, Coin>> alice_coins;
    for (const auto& [op, c] : chain.utxo().coins()) {
        // Mature at the upcoming spend height only.
        if (c.locking_script == alice->locking_script &&
            c.height + params().coinbase_maturity_blocks <= chain.height() + 1) {
            alice_coins.push_back({op, c});
        }
    }
    CHECK(alice_coins.size() >= 100);

    auto build_spend = [&](const std::vector<size_t>& idx, uint64_t fee) {
        Transaction tx;
        tx.version = kTxVersion1;
        tx.chain_id = params().chain_id;
        uint64_t total = 0;
        for (size_t i : idx) {
            TxInput in;
            in.previous = alice_coins[i].first;
            tx.inputs.push_back(in);
            total += alice_coins[i].second.value;
        }
        TxOutput out;
        out.value = total - fee;
        out.locking_script = bob->locking_script;
        tx.outputs.push_back(out);
        return tx;
    };

    // Aggregate-signed 3-input spend validates; per-input twin also does.
    Transaction agg = build_spend({0, 1, 2}, 1000);
    std::vector<Coin> agg_coins = {alice_coins[0].second, alice_coins[1].second,
                                   alice_coins[2].second};
    CHECK(sign_transaction_aggregate(params(), agg, agg_coins, alice->keypair));
    CHECK(agg.inputs[0].sig_hash_type == kSigHashAggregate);
    CHECK(agg.inputs[1].signature.empty() && agg.inputs[1].public_key.empty());
    CHECK(agg.inputs[2].signature.empty() && agg.inputs[2].public_key.empty());
    const uint32_t spend_h = chain.height() + 1;
    CHECK(validate_transaction(params(), agg, chain.utxo(), spend_h, err));

    Transaction twin = build_spend({0, 1, 2}, 1000);
    for (size_t i = 0; i < 3; ++i) {
        CHECK(sign_transaction_input(params(), twin, i, alice_coins[i].second, alice->keypair));
    }
    CHECK(validate_transaction(params(), twin, chain.utxo(), spend_h, err));
    // One signature+pubkey instead of three: weight drops ~3x on witness.
    CHECK(agg.weight() < twin.weight() * 2 / 3);
    CHECK(agg.serialized_size() < twin.serialized_size() * 2 / 3);
    // Weight formula: 4*stripped + witness, always >= serialized size.
    CHECK(twin.weight() == 4 * twin.stripped_size() + twin.witness_size());
    CHECK(twin.weight() > twin.serialized_size());
    CHECK(agg.weight() > agg.serialized_size());

    // Tampering with outputs after aggregate signing breaks the signature.
    {
        Transaction bad = agg;
        bad.outputs[0].value += 1;
        CHECK(!validate_transaction(params(), bad, chain.utxo(), spend_h, err));
    }
    // Witness on a later aggregate input is rejected (shape).
    {
        Transaction bad = agg;
        bad.inputs[1].signature = {0x01};
        CHECK(!validate_transaction(params(), bad, chain.utxo(), spend_h, err));
    }
    // Transplanting the aggregate signature onto a different coin set fails.
    {
        Transaction bad = build_spend({0, 1, 3}, 1000);
        bad.inputs[0] = agg.inputs[0];
        for (size_t i = 1; i < bad.inputs.size(); ++i) bad.inputs[i] = agg.inputs[i];
        CHECK(!validate_transaction(params(), bad, chain.utxo(), spend_h, err));
    }
    // Mixed-key coin set: pointing input 2 at a bob coin must be rejected
    // (different locking script).
    {
        Block bb = create_block(params(), chain, bob->locking_script, {},
                                chain.tip().header.timestamp + params().block_interval_seconds);
        CHECK(chain.accept_block(bb, 0, err));
        std::optional<OutPoint> bob_op;
        for (const auto& [op, c] : chain.utxo().coins()) {
            if (c.locking_script == bob->locking_script) bob_op = op;
        }
        CHECK(bob_op.has_value());
        Transaction bad = agg;
        bad.inputs[2].previous = *bob_op;
        CHECK(!validate_transaction(params(), bad, chain.utxo(), chain.height() + 1, err));
    }
    // AGG marker on a non-first input of an ordinary spend is rejected.
    {
        Transaction bad = twin;
        bad.inputs[1].sig_hash_type = kSigHashAggregate;
        CHECK(!validate_transaction(params(), bad, chain.utxo(), spend_h, err));
    }
    // Aggregate tx is mempool-admissible and confirms in a block.
    {
        TxMempool pool;
        CHECK(pool.add(agg, err));
        CHECK(mine_and_accept(chain, alice->locking_script, std::vector<Transaction>{agg}));
    }

    // --- Block weight enforcement distinguishes weight from raw bytes ---
    {
        // 20 per-input spends of mature coinbases not spent by the agg tx.
        std::set<Hash256> agg_spent;
        for (const auto& in : agg.inputs) agg_spent.insert(in.previous.txid);
        std::vector<Transaction> spends;
        for (uint32_t h = 1; spends.size() < 20 && h <= chain.height(); ++h) {
            const Block* cb = chain.ancestor_at_height(h);
            if (!cb || agg_spent.count(cb->transactions[0].txid())) continue;
            CHECK(cb != nullptr);
            Coin coin{cb->transactions[0].outputs[0].value,
                      cb->transactions[0].outputs[0].locking_script, h, true};
            Transaction tx;
            tx.version = kTxVersion1;
            tx.chain_id = params().chain_id;
            TxInput in;
            in.previous = OutPoint{cb->transactions[0].txid(), 0};
            tx.inputs.push_back(in);
            TxOutput out;
            out.value = coin.value - 1000;
            out.locking_script = bob->locking_script;
            tx.outputs.push_back(out);
            CHECK(sign_transaction_input(params(), tx, 0, coin, alice->keypair));
            spends.push_back(tx);
        }
        Block big = create_block(params(), chain, alice->locking_script, spends,
                                 chain.tip().header.timestamp + params().block_interval_seconds);
        size_t total_w = 0, total_s = 0;
        for (const auto& tx : big.transactions) {
            total_w += tx.weight();
            total_s += tx.serialized_size();
        }
        CHECK(total_w > total_s);
        const uint32_t height = chain.height() + 1;
        // Default regtest ceiling (16 MiWU) accepts and the block confirms.
        CHECK(validate_block(params(), big, chain.utxo(), height, 0, 0, err));
        // A ceiling between serialized bytes and weight accepts under the
        // old byte rule but must reject under the weight rule.
        ConsensusParams tight = params();
        tight.max_block_weight = total_s + (total_w - total_s) / 2;
        CHECK(tight.max_block_weight >= total_s && tight.max_block_weight < total_w);
        CHECK(!validate_block(tight, big, chain.utxo(), height, 0, 0, err));
        CHECK(err.find("weight") != std::string::npos);
        CHECK(accept(chain, big));
    }
}

// F70: revealed-key omission — after a key's first on-chain spend, later
// spends may omit the 1,952 B public key; the branch index decides.
static void test_f70_revealed_keys() {
    auto alice = create_wallet_key(SignatureAlgorithm::kMlDsa65);
    auto bob = create_wallet_key(SignatureAlgorithm::kMlDsa65);
    CHECK(alice && bob);
    ParsedLockingScript alice_script;
    CHECK(parse_p2sig_locking_script(alice->locking_script, alice_script));

    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    for (int i = 0; i < 205; ++i) {
        Block b = create_block(params(), chain, alice->locking_script, {},
                               chain.tip().header.timestamp + params().block_interval_seconds);
        CHECK(chain.accept_block(b, 0, err));
    }
    auto mature_alice_coins = [&](const ChainState& c) {
        std::vector<std::pair<OutPoint, Coin>> out;
        for (const auto& [op, coin] : c.utxo().coins()) {
            if (coin.locking_script == alice->locking_script &&
                coin.height + params().coinbase_maturity_blocks <= c.height() + 1) {
                out.push_back({op, coin});
            }
        }
        return out;
    };
    auto coins = mature_alice_coins(chain);
    CHECK(coins.size() >= 100);
    auto spend_from = [&](const std::pair<OutPoint, Coin>& oc, uint64_t fee) {
        Transaction tx;
        tx.version = kTxVersion1;
        tx.chain_id = params().chain_id;
        TxInput in;
        in.previous = oc.first;
        tx.inputs.push_back(in);
        TxOutput out;
        out.value = oc.second.value - fee;
        out.locking_script = bob->locking_script;
        tx.outputs.push_back(out);
        return tx;
    };

    // First spend carries the pubkey and reveals the key on chain.
    Transaction tx1 = spend_from(coins[0], 1000);
    CHECK(sign_transaction_input(params(), tx1, 0, coins[0].second, alice->keypair));
    CHECK(!tx1.inputs[0].public_key.empty());
    CHECK(chain.revealed_keys().empty());
    CHECK(mine_and_accept(chain, alice->locking_script, std::vector<Transaction>{tx1}));
    {
        auto it = chain.revealed_keys().find(alice_script.commitment);
        CHECK(it != chain.revealed_keys().end());
        if (it != chain.revealed_keys().end()) {
            CHECK(it->second == alice->keypair.public_key);
        }
    }

    // Second spend (different coin, same key) omits the pubkey entirely.
    Transaction tx2 = spend_from(coins[1], 1000);
    CHECK(sign_transaction_input(params(), tx2, 0, coins[1].second, alice->keypair,
                                 &chain.revealed_keys()));
    CHECK(tx2.inputs[0].public_key.empty());
    CHECK(tx2.weight() < tx1.weight());
    CHECK(validate_transaction(params(), tx2, chain.utxo(), chain.height() + 1, err,
                               &chain.revealed_keys()));
    // Without the branch index the same tx is rejected, as is an index
    // binding the commitment to the WRONG public key.
    CHECK(!validate_transaction(params(), tx2, chain.utxo(), chain.height() + 1, err));
    {
        RevealedKeys bogus{{alice_script.commitment, bob->keypair.public_key}};
        CHECK(!validate_transaction(params(), tx2, chain.utxo(), chain.height() + 1, err, &bogus));
    }
    CHECK(mine_and_accept(chain, alice->locking_script, std::vector<Transaction>{tx2}));

    // Intra-transaction reveal: input 0 carries the key, input 1 omits
    // it — valid against an empty (but supplied) branch index.
    {
        auto fresh = mature_alice_coins(chain);
        CHECK(fresh.size() >= 2);
        Transaction tx;
        tx.version = kTxVersion1;
        tx.chain_id = params().chain_id;
        uint64_t total = 0;
        for (int i = 0; i < 2; ++i) {
            TxInput in;
            in.previous = fresh[static_cast<size_t>(i)].first;
            tx.inputs.push_back(in);
            total += fresh[static_cast<size_t>(i)].second.value;
        }
        TxOutput out;
        out.value = total - 1000;
        out.locking_script = bob->locking_script;
        tx.outputs.push_back(out);
        CHECK(sign_transaction_input(params(), tx, 0, fresh[0].second, alice->keypair));
        CHECK(sign_transaction_input(params(), tx, 1, fresh[1].second, alice->keypair));
        tx.inputs[1].public_key.clear();
        RevealedKeys empty_index;
        CHECK(validate_transaction(params(), tx, chain.utxo(), chain.height() + 1, err,
                                   &empty_index));
        // Intra-tx reveal is self-contained: valid even with no branch
        // index at all (every validator reaches the same verdict).
        CHECK(validate_transaction(params(), tx, chain.utxo(), chain.height() + 1, err));
    }

    // Aggregate spend with omitted signer pubkey (key already revealed).
    {
        auto fresh = mature_alice_coins(chain);
        CHECK(fresh.size() >= 2);
        Transaction tx;
        tx.version = kTxVersion1;
        tx.chain_id = params().chain_id;
        std::vector<Coin> spent;
        uint64_t total = 0;
        for (int i = 0; i < 2; ++i) {
            TxInput in;
            in.previous = fresh[static_cast<size_t>(i)].first;
            tx.inputs.push_back(in);
            spent.push_back(fresh[static_cast<size_t>(i)].second);
            total += fresh[static_cast<size_t>(i)].second.value;
        }
        TxOutput out;
        out.value = total - 1000;
        out.locking_script = bob->locking_script;
        tx.outputs.push_back(out);
        CHECK(sign_transaction_aggregate(params(), tx, spent, alice->keypair,
                                         &chain.revealed_keys()));
        CHECK(tx.inputs[0].public_key.empty());
        CHECK(validate_transaction(params(), tx, chain.utxo(), chain.height() + 1, err,
                                   &chain.revealed_keys()));
        CHECK(mine_and_accept(chain, alice->locking_script, std::vector<Transaction>{tx}));
    }

    // Fork determinism: on a branch where the key was NOT yet revealed,
    // the omitted-pubkey spend is invalid; after the revealing spend
    // lands on that same branch, it becomes valid.
    {
        ChainState fork(params());
        CHECK(fork.initialize(err));
        for (int i = 0; i < 205; ++i) {
            Block b = create_block(params(), fork, alice->locking_script, {},
                                   fork.tip().header.timestamp +
                                       params().block_interval_seconds);
            CHECK(fork.accept_block(b, 0, err));
        }
        auto fcoins = mature_alice_coins(fork);
        CHECK(fcoins.size() >= 2);
        Transaction omit_tx = spend_from(fcoins[1], 1000);
        CHECK(sign_transaction_input(params(), omit_tx, 0, fcoins[1].second, alice->keypair));
        omit_tx.inputs[0].public_key.clear();
        Block early = create_block(params(), fork, alice->locking_script, {omit_tx},
                                   fork.tip().header.timestamp +
                                       params().block_interval_seconds);
        CHECK(!fork.accept_block(early, 0, err));
        CHECK(err.find("not revealed") != std::string::npos);
        // Reveal on this branch, then the omitted spend confirms.
        Transaction reveal_tx = spend_from(fcoins[0], 1000);
        CHECK(sign_transaction_input(params(), reveal_tx, 0, fcoins[0].second, alice->keypair));
        Block b206 = create_block(params(), fork, alice->locking_script, {reveal_tx},
                                  fork.tip().header.timestamp +
                                      params().block_interval_seconds);
        CHECK(fork.accept_block(b206, 0, err));
        Block b207 = create_block(params(), fork, alice->locking_script, {omit_tx},
                                  fork.tip().header.timestamp +
                                      params().block_interval_seconds);
        CHECK(fork.accept_block(b207, 0, err));
    }

    // Snapshot v3 round-trips the revealed-key index.
    {
        const char* path = "build/test_f70_snap.aub";
        { std::error_code ec; std::filesystem::remove_all(path, ec); }
        BlockStorage st;
        CHECK(st.open(path, true, err, params().chain_id));
        BlockHeader hdr = chain.tip().header;
        CHECK(st.store_utxo_snapshot(0, hdr, chain.tip_chainwork(), chain.utxo(),
                                     chain.revealed_keys(), err));
        uint64_t idx = 0;
        BlockHeader h2;
        BigUInt w2;
        CoinsView loaded;
        RevealedKeys loaded_revealed;
        CHECK(st.load_utxo_snapshot(idx, h2, w2, loaded, loaded_revealed, err));
        CHECK(loaded_revealed == chain.revealed_keys());
        st.close();
        { std::error_code ec; std::filesystem::remove_all(path, ec); }
    }
}

// F71: GPU PoW search agreement with the canonical CPU hash. Skipped
// (vacuously) on hosts without a usable OpenCL GPU — CI included.
// F81: pool share accounting helpers — share_target_for byte mapping,
// meets_share_target boundary, PowSearcher/GPU target override equivalence.
static void test_f81_pool_shares() {
    // share_target_for: max target -> first 62 bytes 0xff, last two zero.
    {
        Target st = share_target_for(max_target());
        for (size_t i = 0; i < 62; ++i) CHECK(st[i] == 0xff);
        CHECK(st[62] == 0 && st[63] == 0);
    }
    // Zero stays zero.
    {
        Target z{};
        CHECK(share_target_for(z) == z);
    }
    // Mid target with known bytes shifts left 16 bits: byte i <- old i+2.
    {
        Target t{};
        for (size_t i = 0; i < t.size(); ++i) t[i] = static_cast<uint8_t>(i);
        Target st = share_target_for(t);
        for (size_t i = 0; i + 2 < st.size(); ++i) CHECK(st[i] == t[i + 2]);
        CHECK(st[62] == 0 && st[63] == 0);
    }
    // Boundary: hash == share target meets; share target + 1 does not.
    {
        Target block_t{};
        for (size_t i = 0; i < block_t.size(); ++i)
            block_t[i] = static_cast<uint8_t>(0x10 + i);
        Hash512 at = share_target_for(block_t);
        CHECK(meets_share_target(at, block_t));
        Hash512 above = at;
        for (int i = 63; i >= 0; --i) {
            if (above[static_cast<size_t>(i)] < 0xff) {
                ++above[static_cast<size_t>(i)];
                break;
            }
            above[static_cast<size_t>(i)] = 0;
        }
        CHECK(!meets_share_target(above, block_t));
        // And a hash exactly at the block target does NOT meet the share
        // target (shares are strictly harder than the boundary above? no:
        // share target >= block target after <<16 except wrap; here the
        // block target's top bytes make share_target > block target, so a
        // hash at the block target DOES meet the share target).
        CHECK(meets_share_target(block_t, block_t));
    }
    // PowSearcher::try_nonce_with_target must equal the canonical verdict.
    {
        BlockHeader h;
        h.version = kBlockVersion1;
        h.previous_hash.fill(0x33);
        h.merkle_root.fill(0x44);
        h.timestamp = 123456789;
        h.tx_count = 1;
        h.target = max_target();
        h.target[0] = 0x0f;
        h.target[1] = 0x00;
        h.target[2] = 0x00;
        PowSearcher ps(h);
        const Target share_t = share_target_for(h.target);
        for (uint64_t n = 0; n < 500; ++n) {
            BlockHeader hn = h;
            hn.nonce = n;
            const Hash512 dig = hn.hash();
            CHECK(ps.try_nonce_with_target(n, share_t) ==
                  hash_meets_target(dig, share_t));
            CHECK(ps.try_nonce_with_target(n, h.target) ==
                  hash_meets_target(dig, h.target));
            CHECK(ps.try_nonce(n) == ps.try_nonce_with_target(n, h.target));
        }
    }
    // GPU override search (when a GPU is present): found nonce must meet
    // the compare target canonically under the ORIGINAL header.
    if (gpu_miner_available()) {
        BlockHeader h;
        h.version = kBlockVersion1;
        h.previous_hash.fill(0x55);
        h.merkle_root.fill(0x66);
        h.timestamp = 987654321;
        h.tx_count = 1;
        h.target.fill(0xff);
        h.target[0] = 0x00;
        h.target[1] = 0x00; // ~2M attempts expected
        const Target share_t = share_target_for(h.target);
        uint64_t fn = 0;
        const bool found = gpu_search_range_for_target(h, share_t, 0, 8000000, nullptr, &fn);
        if (found) {
            BlockHeader hn = h;
            hn.nonce = fn;
            CHECK(hash_meets_target(hn.hash(), share_t));
            CHECK(hn.target == h.target);
        }
    }
}

// F81: SyncChunkScheduler retry semantics (claim order, retry priority,
// attempt exhaustion, hand-back, worker retirement, done).
static void test_f81_sync_scheduler() {
    SyncChunkScheduler sch;
    sch.init(100, 199, 2); // chunks start 100,116,...,196
    uint64_t h0 = 0;
    CHECK(sch.claim(h0, true) && h0 == 100);
    CHECK(sch.claim(h0, true) && h0 == 116);
    // Fail chunk 100 once: requeued, no abort; next claim retries it first.
    CHECK(!sch.chunk_failed(100));
    CHECK(sch.claim(h0, true) && h0 == 100);
    // Hand-back (foreign height cap) does not consume an attempt.
    sch.chunk_handed_back(100);
    CHECK(sch.claim(h0, true) && h0 == 100);
    sch.chunk_succeeded(100);
    sch.chunk_succeeded(116);
    CHECK(sch.failures.empty());
    // Claim rest; retries exhausted at max_attempts (3) aborts the round.
    CHECK(sch.claim(h0, true) && h0 == 132);
    CHECK(!sch.chunk_failed(132));
    CHECK(sch.claim(h0, true) && h0 == 132);
    CHECK(!sch.chunk_failed(132));
    CHECK(sch.claim(h0, true) && h0 == 132);
    CHECK(sch.chunk_failed(132));
    CHECK(sch.aborted);
    CHECK(!sch.claim(h0, true));

    // Worker retirement: last live worker retiring with work outstanding aborts.
    SyncChunkScheduler sch2;
    sch2.init(0, 47, 2);
    CHECK(sch2.claim(h0, true) && h0 == 0);
    CHECK(!sch2.chunk_failed(0)); // requeued for the other worker
    sch2.worker_retired();        // 1 live remains
    CHECK(!sch2.aborted);
    sch2.worker_retired();        // 0 live, chunk 0 retry + rest outstanding
    CHECK(sch2.aborted);

    // done() only when everything claimed and settled.
    SyncChunkScheduler sch3;
    sch3.init(0, 31, 1); // chunks 0, 16
    CHECK(!sch3.done());
    CHECK(sch3.claim(h0, true) && h0 == 0);
    CHECK(!sch3.done());
    sch3.chunk_succeeded(0);
    CHECK(!sch3.done());
    CHECK(sch3.claim(h0, true) && h0 == 16);
    sch3.chunk_succeeded(16);
    CHECK(sch3.done());
    CHECK(!sch3.claim(h0, true));
    // Buffer-bound gating: allow_new=false blocks fresh claims but not retries.
    SyncChunkScheduler sch4;
    sch4.init(0, 31, 2);
    CHECK(sch4.claim(h0, true) && h0 == 0);
    CHECK(!sch4.chunk_failed(0));
    CHECK(sch4.claimable(false));
    CHECK(sch4.claim(h0, false) && h0 == 0);
    sch4.chunk_succeeded(0);
    CHECK(!sch4.claimable(false)); // next chunk 16 exists but allow_new=false
    CHECK(sch4.claimable(true));
}

static void test_f71_gpu_miner() {
    if (!gpu_miner_available()) return;
    BlockHeader h;
    h.version = kBlockVersion1;
    h.previous_hash.fill(0x33);
    h.merkle_root.fill(0x44);
    h.timestamp = 123456789;
    h.tx_count = 2;
    h.target.fill(0xff);
    h.target[0] = 0x00;
    h.target[1] = 0x00; // ~1/65536 hashes meet this
    uint64_t found_nonce = 0;
    CHECK(gpu_search_range(h, 0, 2000000, nullptr, &found_nonce));
    {
        BlockHeader hn = h;
        hn.nonce = found_nonce;
        CHECK(hash_meets_target(hn.hash(), h.target));
    }
    // Unreachable target: full small range scans clean.
    BlockHeader hz = h;
    hz.target.fill(0x00);
    uint64_t dummy = 0;
    CHECK(!gpu_search_range(hz, 0, 100000, nullptr, &dummy));
    // Pre-set abort flag: no scan, immediate false.
    std::atomic<bool> abort_flag{true};
    CHECK(!gpu_search_range(h, 0, 100000, &abort_flag, &dummy));
    // Sub-range starting past the first solution still finds a valid one
    // (or none) — either way any reported nonce must verify canonically.
    if (gpu_search_range(h, 5000000, 3000000, nullptr, &found_nonce)) {
        BlockHeader hn = h;
        hn.nonce = found_nonce;
        CHECK(found_nonce >= 5000000);
        CHECK(hash_meets_target(hn.hash(), h.target));
    }
}

// F72: ancestor-feerate package selection (CPFP) + dynamic base fee.
static void test_f72_fee_market() {
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob);
    CoinsView view;
    Coin c1{1000000, alice->locking_script, 1, false};
    OutPoint p1;
    p1.txid.fill(0x11);
    p1.index = 0;
    view.add(p1, c1);
    Coin c2{1000000, alice->locking_script, 1, false};
    OutPoint p2;
    p2.txid.fill(0x22);
    p2.index = 0;
    view.add(p2, c2);
    auto mk = [&](const OutPoint& prev, uint64_t out_value, const Bytes& script) {
        Transaction t;
        t.version = kTxVersion1;
        t.chain_id = params().chain_id;
        TxInput in;
        in.previous = prev;
        t.inputs.push_back(in);
        TxOutput o;
        o.value = out_value;
        o.locking_script = script;
        t.outputs.push_back(o);
        return t;
    };
    // Measure unsigned weights (value-independent), then tune fees:
    // parent ~free, child pays heavily (CPFP), standalone pays medium.
    const size_t wP = mk(p1, 999999, bob->locking_script).weight();
    Transaction probe_parent = mk(p1, 999999, bob->locking_script);
    const size_t wC = mk(OutPoint{probe_parent.txid(), 0}, 1, alice->locking_script).weight();
    const size_t wM = mk(p2, 999999, bob->locking_script).weight();
    const uint64_t fee_parent = 100;
    const uint64_t fee_child = 300 * wC;
    const uint64_t fee_mid = 100 * wM;
    Transaction parent = mk(p1, 1000000 - fee_parent, bob->locking_script);
    Transaction child = mk(OutPoint{parent.txid(), 0}, (1000000 - fee_parent) - fee_child,
                           alice->locking_script);
    Transaction mid = mk(p2, 1000000 - fee_mid, bob->locking_script);
    CHECK(parent.weight() == wP && child.weight() == wC && mid.weight() == wM);
    TxMempool pool;
    std::string err;
    CHECK(pool.add(mid, err));
    CHECK(pool.add(child, err));
    CHECK(pool.add(parent, err));
    // Package (parent+child) feerate beats the standalone tx: the whole
    // package is mined first, parent before child (CPFP).
    auto sel = pool.select_for_block(view, 10);
    CHECK(sel.size() == 3);
    if (sel.size() == 3) {
        CHECK(sel[0].txid() == parent.txid());
        CHECK(sel[1].txid() == child.txid());
        CHECK(sel[2].txid() == mid.txid());
    }
    // Packages are atomic: with room for 1, the 2-tx package is skipped
    // whole and the fitting standalone tx is selected instead.
    auto sel1 = pool.select_for_block(view, 1);
    CHECK(sel1.size() == 1 && sel1[0].txid() == mid.txid());

    // Dynamic base fee: seeded by full blocks, decays on empty ones,
    // floors admission + estimation while active.
    TxMempool pool2;
    CHECK(pool2.base_fee_per_kb() == 0);
    Transaction low = mk(p1, 999999, bob->locking_script); // fee 1
    CHECK(pool2.fee_admissible(low, view, 1000, err));
    pool2.on_block_connected(1000000, 1000000);
    const uint64_t b1 = pool2.base_fee_per_kb();
    CHECK(b1 == TxMempool::kMinFeePerKbUnderLoad);
    pool2.on_block_connected(1000000, 1000000);
    CHECK(pool2.base_fee_per_kb() > b1);
    CHECK(!pool2.fee_admissible(low, view, 1000, err));
    CHECK(err.find("base fee") != std::string::npos);
    const uint64_t b2 = pool2.base_fee_per_kb();
    pool2.on_block_connected(0, 1000000);
    CHECK(pool2.base_fee_per_kb() < b2);
    for (int i = 0; i < 200; ++i) pool2.on_block_connected(0, 1000000);
    CHECK(pool2.base_fee_per_kb() == 0);
    CHECK(pool2.fee_admissible(low, view, 1000, err));
    pool2.on_block_connected(1000000, 1000000); // re-seed
    CHECK(pool2.base_fee_per_kb() > 0);
    CHECK(pool2.estimate_fee_per_kb(view, 6, 1000000) == pool2.base_fee_per_kb());
    CHECK(pool2.fee_stats(view).base_fee_per_kb == pool2.base_fee_per_kb());
}

// F73: IBLT sketch reconciliation — exact difference recovery when the
// sketch is sized for it, clean failure (fallback signal) when not.
static void test_f73_iblt() {
    auto mkid = [](uint64_t s) {
        Hash256 id;
        uint64_t x = s;
        for (int i = 0; i < 4; ++i) {
            x += 0x9e3779b97f4a7c15ULL;
            uint64_t z = x;
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
            z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
            z ^= z >> 31;
            std::memcpy(id.data() + i * 8, &z, 8);
        }
        return id;
    };
    std::vector<Hash256> resp; // responder set: ids 0..999
    for (uint64_t i = 0; i < 1000; ++i) resp.push_back(mkid(i));
    std::vector<Hash256> req; // requester: shares 0..989, own 5000..5036
    for (uint64_t i = 0; i < 990; ++i) req.push_back(mkid(i));
    for (uint64_t i = 0; i < 37; ++i) req.push_back(mkid(5000 + i));

    const size_t cells = iblt_cells_for(resp.size(), req.size());
    CHECK(cells >= 512 && cells <= 262144);
    {
        IbltSketch sk = iblt_build(resp, cells);
        iblt_subtract(sk, req);
        std::vector<Hash256> rec;
        CHECK(iblt_decode(sk, rec));
        std::set<Hash256> expected;
        for (uint64_t i = 990; i < 1000; ++i) expected.insert(mkid(i));
        CHECK(std::set<Hash256>(rec.begin(), rec.end()) == expected);
    }
    // Identical sets: clean decode, nothing recovered.
    {
        IbltSketch sk = iblt_build(resp, cells);
        iblt_subtract(sk, resp);
        std::vector<Hash256> rec;
        CHECK(iblt_decode(sk, rec));
        CHECK(rec.empty());
    }
    // Undersized sketch: peeling stalls → false (caller falls back).
    {
        IbltSketch sk = iblt_build(resp, 8);
        iblt_subtract(sk, req);
        std::vector<Hash256> rec;
        CHECK(!iblt_decode(sk, rec));
    }
    // Wire round-trip + truncation rejection.
    {
        Bytes wire = encode_iblt_sketch(iblt_build(resp, 64));
        IbltSketch back;
        std::string e;
        CHECK(decode_iblt_sketch(wire, back, e));
        CHECK(back.cells.size() == 64);
        Bytes trunc = wire;
        trunc.pop_back();
        IbltSketch bad;
        CHECK(!decode_iblt_sketch(trunc, bad, e));
        Bytes tampered = wire;
        tampered[20] ^= 0xff; // inside first cell's key_sum
        IbltSketch tam;
        CHECK(decode_iblt_sketch(tampered, tam, e)); // parses (no checksum by design)
        iblt_subtract(tam, resp);
        std::vector<Hash256> rec;
        CHECK(!iblt_decode(tam, rec)); // residue remains → fallback
    }
    // F79 adaptive sync sizing (pure functions).
    CHECK(adaptive_pipeline_window(-1) == 8);
    CHECK(adaptive_pipeline_window(0.1) == 2);
    CHECK(adaptive_pipeline_window(10) == 4);
    CHECK(adaptive_pipeline_window(50) == 20);
    CHECK(adaptive_pipeline_window(500) == 32);
    CHECK(adaptive_worker_count(50, 100) == 5);
    CHECK(adaptive_worker_count(0.1, 10000) == 1);
    CHECK(adaptive_worker_count(500, 10000) == 8);
    CHECK(adaptive_worker_count(50, 64) == 1); // small batches stay sequential
    // F79 bidirectional codec: each side recovers exactly the ids the
    // other side holds that it lacks, from sketches at the same size.
    {
        const size_t cells = iblt_cells_for(resp.size(), req.size());
        IbltSketch from_resp = iblt_build(resp, cells);
        iblt_subtract(from_resp, req);
        std::vector<Hash256> resp_only;
        CHECK(iblt_decode(from_resp, resp_only));
        IbltSketch from_req = iblt_build(req, cells);
        iblt_subtract(from_req, resp);
        std::vector<Hash256> req_only;
        CHECK(iblt_decode(from_req, req_only));
        std::set<Hash256> exp_req;
        for (uint64_t i = 0; i < 37; ++i) exp_req.insert(mkid(5000 + i));
        CHECK(std::set<Hash256>(req_only.begin(), req_only.end()) == exp_req);
    }
    CHECK(iblt_cells_for(0, 0) >= 512);
    CHECK(iblt_cells_for(1000000, 0) <= 262144);
    // F76 escalation policy + retry scenario at scale: a 10% difference
    // defeats the heuristic sizing, one 4x retry recovers it exactly.
    CHECK(iblt_next_cells(1024, 10000) == 8192);
    CHECK(iblt_next_cells(4096, 10000) == 0);      // budget guard
    CHECK(iblt_next_cells(262144, 10000000) == 0); // hard cap
    CHECK(iblt_next_cells(512, 1000) == 0);        // sketch not worth it at this scale
    CHECK(iblt_pow2_ceil(1) == 512);
    CHECK(iblt_pow2_ceil(4096) == 4096);
    CHECK(iblt_pow2_ceil(4097) == 8192);
    {
        std::vector<Hash256> big_resp;
        for (uint64_t i = 0; i < 10000; ++i) big_resp.push_back(mkid(i));
        std::vector<Hash256> big_req;
        for (uint64_t i = 0; i < 9000; ++i) big_req.push_back(mkid(i));
        for (uint64_t i = 0; i < 1000; ++i) big_req.push_back(mkid(900000 + i));
        size_t cells = iblt_cells_for(big_resp.size(), big_req.size());
        IbltSketch sk = iblt_build(big_resp, cells);
        iblt_subtract(sk, big_req);
        std::vector<Hash256> rec;
        CHECK(!iblt_decode(sk, rec)); // 10% diff defeats heuristic sizing
        const size_t next = iblt_next_cells(cells, big_req.size());
        CHECK(next == cells * 8);
        IbltSketch sk2 = iblt_build(big_resp, next);
        iblt_subtract(sk2, big_req);
        CHECK(iblt_decode(sk2, rec));
        std::set<Hash256> expected;
        for (uint64_t i = 9000; i < 10000; ++i) expected.insert(mkid(i));
        CHECK(std::set<Hash256>(rec.begin(), rec.end()) == expected);
    }
}

// F68: chained spends whose parent is mempool-only are parked as orphans
// and promoted when the parent confirms in a block.
// F68 RBF-lite: higher-fee conflicting transaction replaces the mempool
// entry; lower-fee conflicts are rejected.
static void test_mempool_rbf() {
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto carol = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob && carol);
    NodeContext node(params());
    std::string err;
    CHECK(node.initialize(err));
    Coin mature_coin;
    OutPoint mature_prev;
    for (uint32_t h = 1; h <= 102; ++h) {
        Block b;
        CHECK(mine_block(params(), node.chain(), alice->locking_script, {},
                         timestamp_for(node.chain(), h), 0, 1000000, b, err));
        CHECK(node.accept_block(b, kNow, err));
        if (h == 1) {
            mature_coin = Coin{b.transactions[0].outputs[0].value, b.transactions[0].outputs[0].locking_script, h, true};
            mature_prev = OutPoint{b.transactions[0].txid(), 0};
        }
    }
    const uint64_t v = mature_coin.value;
    Transaction tx1 = make_transfer(params(), mature_coin, mature_prev, bob->locking_script,
                                    v - 100, alice->keypair); // fee 100
    CHECK(node.accept_transaction(tx1, err));
    Transaction tx_low = make_transfer(params(), mature_coin, mature_prev, carol->locking_script,
                                       v - 50, alice->keypair); // fee 50: must NOT replace
    CHECK(!node.accept_transaction(tx_low, err));
    CHECK(node.mempool().get(tx1.txid()) != nullptr);
    Transaction tx_high = make_transfer(params(), mature_coin, mature_prev, carol->locking_script,
                                        v - 5000, alice->keypair); // fee 5000: replaces
    CHECK(node.accept_transaction(tx_high, err));
    CHECK(node.mempool().get(tx1.txid()) == nullptr);
    CHECK(node.mempool().get(tx_high.txid()) != nullptr);
    Transaction tx_mid = make_transfer(params(), mature_coin, mature_prev, bob->locking_script,
                                       v - 4000, alice->keypair); // fee 4000 < 5000: rejected
    CHECK(!node.accept_transaction(tx_mid, err));
    CHECK(node.mempool().get(tx_high.txid()) != nullptr);
}

// F68: package mining — a chained child whose txid sorts BEFORE its
// parent must still be selected in the same block (multi-pass selection).
static void test_package_mining_selection() {
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob);
    CoinsView view;
    Coin c1{100000, alice->locking_script, 1, false};
    OutPoint p1;
    p1.txid.fill(0x11);
    p1.index = 0;
    view.add(p1, c1);
    auto mk = [&](const OutPoint& prev, uint64_t out_value, const Bytes& script) {
        Transaction t;
        t.version = kTxVersion1;
        t.chain_id = params().chain_id;
        TxInput in;
        in.previous = prev;
        t.inputs.push_back(in);
        TxOutput o;
        o.value = out_value;
        o.locking_script = script;
        t.outputs.push_back(o);
        return t;
    };
    Transaction parent = mk(p1, 60000, bob->locking_script);
    Transaction child = mk(OutPoint{parent.txid(), 0}, 50000, alice->locking_script);
    for (int tweak = 0; tweak < 1000 && !(child.txid() < parent.txid()); ++tweak) {
        parent = mk(p1, 60000 - static_cast<uint64_t>(tweak + 1), bob->locking_script);
        child = mk(OutPoint{parent.txid(), 0}, 50000, alice->locking_script);
    }
    CHECK(child.txid() < parent.txid()); // ensure adverse map order
    TxMempool pool;
    std::string err;
    CHECK(pool.add(child, err)); // admission does not validate UTXO presence
    CHECK(pool.add(parent, err));
    auto sel = pool.select_for_block(view, 10);
    CHECK(sel.size() == 2);
    if (sel.size() == 2) {
        CHECK(sel[0].txid() == parent.txid());
        CHECK(sel[1].txid() == child.txid());
    }
}

static void test_tx_orphan_pool() {
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto carol = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob && carol);
    NodeContext node(params());
    std::string err;
    CHECK(node.initialize(err));
    Coin mature_coin;
    OutPoint mature_prev;
    for (uint32_t h = 1; h <= 102; ++h) {
        Block b;
        CHECK(mine_block(params(), node.chain(), alice->locking_script, {},
                         timestamp_for(node.chain(), h), 0, 1000000, b, err));
        CHECK(node.accept_block(b, kNow, err));
        if (h == 1) {
            mature_coin = Coin{b.transactions[0].outputs[0].value, b.transactions[0].outputs[0].locking_script, h, true};
            mature_prev = OutPoint{b.transactions[0].txid(), 0};
        }
    }
    Transaction tx1 = make_transfer(params(), mature_coin, mature_prev, bob->locking_script,
                                    1000, alice->keypair);
    CHECK(node.accept_transaction(tx1, err));
    CHECK(node.mempool().size() == 1);
    Coin child_coin{1000, bob->locking_script, node.chain().height() + 1, false};
    Transaction tx2 = make_transfer(params(), child_coin, OutPoint{tx1.txid(), 0},
                                    carol->locking_script, 900, bob->keypair);
    CHECK(node.accept_transaction(tx2, err)); // orphan-parked
    CHECK(node.mempool().size() == 1);
    CHECK(node.mempool().orphan_count() == 1);
    Transaction tx2bad = tx2;
    tx2bad.inputs[0].signature[3] ^= 0xFF;
    CHECK(!node.accept_transaction(tx2bad, err));
    CHECK(node.mempool().orphan_count() == 1);
    Block blk;
    CHECK(mine_block(params(), node.chain(), alice->locking_script, {tx1},
                     timestamp_for(node.chain(), node.chain().height() + 1), 0, 1000000, blk, err));
    CHECK(node.accept_block(blk, kNow, err));
    CHECK(node.mempool().orphan_count() == 0);
    CHECK(node.mempool().get(tx2.txid()) != nullptr);
}

static void test_snapshot_manifest_startup_gate() {
    const char* path = "build/test_f67_snapgate.aub";
    const std::string mpath = std::string(path) + ".snapshot";
    auto cleanup = [&] {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        for (const char* suffix : {".mmr", ".mmr.tmp", ".mmr.bak", ".smt", ".smt.tmp",
                                   ".smt.bak", ".peers", ".snapshot"}) {
            std::filesystem::remove(std::string(path) + suffix, ec);
        }
    };
    cleanup();
    auto key = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(key.has_value());
    std::string err;
    std::string good_manifest;
    {
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        for (uint32_t h = 1; h <= 3; ++h) {
            Block b;
            CHECK(mine_block(params(), node.chain(), key->locking_script, {},
                             timestamp_for(node.chain(), h), 0, 1000000, b, err));
            CHECK(node.accept_block_persist(b, kNow, err));
        }
        CHECK(node.snapshot_tip(err));
        std::ifstream in(mpath, std::ios::binary);
        good_manifest.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        CHECK(!good_manifest.empty());
    }
    // Intact manifest: reopen succeeds.
    {
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 3);
    }
    // Height tampered + checksum recomputed: F86 self-repair discards the
    // snapshot and replays full history instead of refusing to start.
    {
        std::string text = good_manifest;
        const size_t hpos = text.find("height=");
        CHECK(hpos != std::string::npos);
        text[hpos + 7] = static_cast<char>(text[hpos + 7] + 1);
        const size_t sum_pos = text.rfind("\nchecksum=");
        CHECK(sum_pos != std::string::npos);
        const std::string body = text.substr(0, sum_pos + 1);
        const Hash256 sum = sha3_256(Bytes(body.begin(), body.end()));
        std::ofstream out(mpath, std::ios::binary | std::ios::trunc);
        out << body + "checksum=" + hex_encode(sum) + "\n";
        out.close();
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 3);
    }
    // Unparseable manifest: self-repair replays history and starts.
    {
        std::ofstream out(mpath, std::ios::binary | std::ios::trunc);
        out << "height=99\n";
        out.close();
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 3);
    }
    // Manifest removed entirely: documented remedy path — startup trusts
    // the LevelDB snapshot alone and succeeds.
    {
        std::error_code ec;
        std::filesystem::remove(mpath, ec);
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 3);
    }
    cleanup();
}

static void test_sparse_merkle() {
    // F55: SMT membership + non-membership against one root, differential
    // vs CoinsView under random ops, tamper/stale-witness rejection,
    // witness update, checkpoint rollback, compressed proof wire format,
    // and persistence round-trip/corruption.
    uint64_t rng = 0x12345678abcdefULL;
    auto rnd = [&]() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng;
    };
    auto make_op = [&](uint64_t seed) {
        OutPoint op;
        op.txid.fill(static_cast<uint8_t>(seed));
        op.txid[0] = static_cast<uint8_t>(seed & 0xff);
        op.txid[1] = static_cast<uint8_t>((seed >> 8) & 0xff);
        op.txid[2] = static_cast<uint8_t>((seed >> 16) & 0xff);
        op.index = static_cast<uint32_t>(seed % 4);
        return op;
    };
    auto make_coin = [&](uint64_t seed) {
        Coin c;
        c.value = 1000 + seed * 31;
        c.locking_script = Bytes{0x51, static_cast<uint8_t>(seed & 0xff), 0xac};
        c.height = static_cast<uint32_t>(seed % 500);
        c.coinbase = (seed % 5 == 0);
        return c;
    };
    SparseMerkleTree smt;
    CoinsView view;
    CHECK(smt.root() == SparseMerkleTree::empty_hash(0));
    std::vector<OutPoint> created;
    // Empty-tree non-membership proof.
    {
        SparseMerkleTree::Proof proof;
        CHECK(smt.proof_for(SparseMerkleTree::outpoint_key(make_op(42)), proof));
        CHECK(!proof.present);
        CHECK(SparseMerkleTree::verify(smt.root(), proof));
    }
    CoinsView checkpoint_view;
    Hash512 checkpoint_root{};
    for (uint32_t step = 0; step < 200; ++step) {
        const uint64_t seed = rnd() % 100000;
        if (step % 3 == 2 && !created.empty()) {
            // Spend a random created outpoint if still live.
            const OutPoint op = created[rnd() % created.size()];
            if (view.contains(op)) {
                view.spend(op);
                smt.erase(SparseMerkleTree::outpoint_key(op));
                continue;
            }
        }
        OutPoint op = make_op(seed * 1000 + step);
        Coin coin = make_coin(seed + step);
        if (view.contains(op)) continue;
        view.add(op, coin);
        created.push_back(op);
        smt.set(SparseMerkleTree::outpoint_key(op), SparseMerkleTree::leaf_value_hash(coin));
        if (step == 99) {
            smt.checkpoint(100);
            checkpoint_view = view;
            checkpoint_root = smt.root();
        }
    }
    CHECK(smt.matches_coins(view));
    CHECK(smt.size() == view.size());
    const Hash512 root = smt.root();
    // Membership proofs for live coins (sampled) and non-membership for spent.
    int checked = 0;
    bool spent_checked = false;
    for (const auto& op : created) {
        const Coin* coin = view.get(op);
        SparseMerkleTree::Proof proof;
        const Hash256 key = SparseMerkleTree::outpoint_key(op);
        CHECK(smt.proof_for(key, proof));
        if (coin) {
            CHECK(proof.present);
            CHECK(proof.leaf_value == SparseMerkleTree::leaf_value_hash(*coin));
            CHECK(SparseMerkleTree::verify(root, proof));
            // Tampering the leaf binding or a sibling breaks verification.
            SparseMerkleTree::Proof forged = proof;
            forged.leaf_value[0] ^= 0xff;
            CHECK(!SparseMerkleTree::verify(root, forged));
            forged = proof;
            forged.siblings[200][0] ^= 0xff;
            CHECK(!SparseMerkleTree::verify(root, forged));
            // present=true with the empty leaf value is inconsistent.
            forged = proof;
            forged.leaf_value = SparseMerkleTree::empty_hash(SparseMerkleTree::kDepth);
            CHECK(!SparseMerkleTree::verify(root, forged));
            // Wire format: compressed proof round-trips and stays small.
            const Bytes wire = smt.serialize_proof(proof);
            SparseMerkleTree::Proof decoded;
            std::string err;
            CHECK(smt.deserialize_proof(wire, decoded, err));
            CHECK(decoded.siblings == proof.siblings);
            CHECK(decoded.leaf_value == proof.leaf_value);
            CHECK(SparseMerkleTree::verify(root, decoded));
            CHECK(wire.size() < 4096);
            ++checked;
            if (checked >= 8 && spent_checked) break;
        } else if (!spent_checked) {
            CHECK(!proof.present);
            CHECK(SparseMerkleTree::verify(root, proof)); // non-membership
            spent_checked = true;
            if (checked >= 8) break;
        }
    }
    CHECK(checked > 0);
    CHECK(spent_checked);
    // Witness staleness: after updating a leaf, the old proof fails against
    // the new root; an updated witness (siblings refreshed) verifies.
    {
        const OutPoint* live_op = nullptr;
        for (const auto& cand : created) {
            if (view.get(cand)) { live_op = &cand; break; }
        }
        CHECK(live_op != nullptr);
        const OutPoint& op = *live_op;
        const Coin* coin = view.get(op);
        CHECK(coin != nullptr);
        const Hash256 key = SparseMerkleTree::outpoint_key(op);
        SparseMerkleTree::Proof before;
        CHECK(smt.proof_for(key, before));
        Coin changed = *coin;
        changed.value += 7;
        smt.set(key, SparseMerkleTree::leaf_value_hash(changed));
        const Hash512 root2 = smt.root();
        CHECK(root2 != root);
        CHECK(!SparseMerkleTree::verify(root2, before)); // stale witness
        SparseMerkleTree::Proof fresh;
        CHECK(smt.proof_for(key, fresh));
        CHECK(fresh.present);
        CHECK(SparseMerkleTree::verify(root2, fresh));
        SparseMerkleTree::Proof updated = before;
        std::vector<std::pair<uint32_t, Hash512>> diffs;
        for (uint32_t d = 0; d < SparseMerkleTree::kDepth; ++d) {
            if (updated.siblings[d] != fresh.siblings[d]) diffs.push_back({d, fresh.siblings[d]});
        }
        CHECK(SparseMerkleTree::update_witness(updated, diffs));
        updated.leaf_value = fresh.leaf_value;
        CHECK(SparseMerkleTree::verify(root2, updated));
        // Restore original value for the rollback comparison below.
        smt.set(key, SparseMerkleTree::leaf_value_hash(*coin));
        CHECK(smt.root() == root);
    }
    // Rollback to the step-99 checkpoint restores root and live set.
    CHECK(smt.rollback_to_height(100));
    CHECK(smt.root() == checkpoint_root);
    CHECK(smt.matches_coins(checkpoint_view));
    CHECK(!smt.rollback_to_height(999));
    // Persistence round-trip + corruption rejection.
    {
        const Bytes blob = smt.serialize();
        SparseMerkleTree restored;
        std::string err;
        CHECK(restored.deserialize(blob, err));
        CHECK(restored.root() == smt.root());
        CHECK(restored.matches_coins(checkpoint_view));
        Bytes bad = blob;
        bad[bad.size() / 2] ^= 0xff;
        SparseMerkleTree tmp;
        CHECK(!tmp.deserialize(bad, err));
        Bytes trunc(blob.begin(), blob.begin() + static_cast<std::ptrdiff_t>(blob.size() - 12));
        CHECK(!tmp.deserialize(trunc, err));
    }
}

static void test_accumulator_persistence() {
    auto make_op = [](uint32_t i) {
        OutPoint op;
        op.txid.fill(static_cast<uint8_t>(i * 13 + 3));
        op.txid[0] = static_cast<uint8_t>(i & 0xff);
        op.index = i % 3;
        return op;
    };
    auto make_coin = [](uint32_t i) {
        Coin c;
        c.value = 5000 + i * 777;
        c.locking_script = Bytes{0x51, 0xac, static_cast<uint8_t>(i & 0xff)};
        c.height = i;
        c.coinbase = (i % 4 == 0);
        return c;
    };
    UtxoAccumulator acc;
    CoinsView view;
    for (uint32_t i = 0; i < 50; ++i) {
        acc.append_utxo(make_op(i), make_coin(i));
        view.add(make_op(i), make_coin(i));
    }
    for (uint32_t i = 0; i < 10; ++i) acc.append_spent(make_op(i));
    CHECK(acc.matches_utxo_set(view));
    view.add(make_op(999), make_coin(999));
    CHECK(!acc.matches_utxo_set(view));
    view.spend(make_op(999));
    // Serialize round-trip preserves roots and proofs.
    const Bytes blob = acc.serialize();
    UtxoAccumulator restored;
    std::string err;
    CHECK(restored.deserialize(blob, err));
    CHECK(restored.utxo_root() == acc.utxo_root());
    CHECK(restored.spent_root() == acc.spent_root());
    CHECK(restored.utxo_count() == 50);
    CHECK(restored.spent_count() == 10);
    {
        UtxoAccumulator::Proof proof;
        CHECK(restored.proof_for_utxo(make_op(17), make_coin(17), proof));
        CHECK(UtxoAccumulator::verify_membership(restored.utxo_root(), proof, false));
    }
    // Corruption is detected (checksum), truncation and bad magic rejected.
    {
        Bytes bad = blob;
        bad[bad.size() / 2] ^= 0xff;
        UtxoAccumulator tmp;
        CHECK(!tmp.deserialize(bad, err));
        Bytes trunc(blob.begin(), blob.begin() + static_cast<std::ptrdiff_t>(blob.size() - 10));
        CHECK(!tmp.deserialize(trunc, err));
        Bytes badmagic = blob;
        badmagic[0] ^= 0xff;
        CHECK(!tmp.deserialize(badmagic, err));
    }
    // File persistence: atomic rotation, .tmp ignored, .bak fallback.
    const std::string file = "build/test_mmr_acc.bin";
    for (const char* suffix : {"", ".tmp", ".bak"}) {
        std::error_code ec;
        std::filesystem::remove(file + suffix, ec);
    }
    CHECK(acc.save_to_file(file, err));
    {
        UtxoAccumulator loaded;
        CHECK(loaded.load_from_file(file, err));
        CHECK(loaded.utxo_root() == acc.utxo_root());
    }
    {
        std::ofstream garbage(file + ".tmp", std::ios::binary);
        garbage << "partial crash write";
    }
    {
        UtxoAccumulator loaded;
        CHECK(loaded.load_from_file(file, err)); // leftover .tmp ignored
        CHECK(loaded.utxo_root() == acc.utxo_root());
    }
    CHECK(acc.save_to_file(file, err)); // rotates previous file to .bak
    {   // Unwritable target (parent is a regular file) fails cleanly.
        UtxoAccumulator unwritable;
        CHECK(!unwritable.save_to_file(file + "/sub.bin", err));
        CHECK(!err.empty());
    }
    {
        std::fstream f(file, std::ios::binary | std::ios::in | std::ios::out);
        f.seekp(20);
        const char x = static_cast<char>(0xff);
        f.write(&x, 1);
    }
    {
        UtxoAccumulator loaded;
        CHECK(loaded.load_from_file(file, err)); // corrupt main -> .bak fallback
        CHECK(loaded.utxo_root() == acc.utxo_root());
    }
    for (const char* suffix : {"", ".tmp", ".bak"}) {
        std::error_code ec;
        std::filesystem::remove(file + suffix, ec);
    }
    // NodeContext integration: incremental maintenance + snapshot persist +
    // restart adoption keeps the same root and counts.
    const char* path = "build/test_mmr_node.aub";
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::remove(std::string(path) + ".mmr", ec);
        std::filesystem::remove(std::string(path) + ".mmr.tmp", ec);
        std::filesystem::remove(std::string(path) + ".mmr.bak", ec);
        std::filesystem::remove(std::string(path) + ".peers", ec);
    }
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w.has_value());
    Hash512 root_before;
    {
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        for (uint32_t h = 1; h <= 3; ++h) {
            Block b;
            CHECK(mine_block(params(), node.chain(), w->locking_script, {}, timestamp_for(node.chain(), h), 0, 1000000, b, err));
            CHECK(node.accept_block_persist(b, kNow, err));
        }
        CHECK(node.accumulator_utxo_count() == 3);
        root_before = node.utxo_accumulator_root(false);
        CHECK(root_before != Hash512{});
        CHECK(node.snapshot_tip(err));
    }
    {
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.accumulator_utxo_count() == 3);
        CHECK(node.utxo_accumulator_root(false) == root_before);
    }
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::remove(std::string(path) + ".mmr", ec);
        std::filesystem::remove(std::string(path) + ".mmr.tmp", ec);
        std::filesystem::remove(std::string(path) + ".mmr.bak", ec);
        std::filesystem::remove(std::string(path) + ".peers", ec);
    }
}

static void test_rollback_and_forget() {
    // F58: rollback_to_hash disconnects back along the tip chain restoring
    // the exact UTXO view; forget_block drops non-tip entries so a block
    // whose persistence failed can be accepted anew afterwards.
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w.has_value());
    std::vector<Hash512> tips;
    std::vector<Block> blocks;
    for (uint32_t h = 1; h <= 3; ++h) {
        Block b;
        CHECK(mine_block(params(), chain, w->locking_script, {}, timestamp_for(chain, h), 0, 1000000, b, err));
        CHECK(accept(chain, b, &err));
        tips.push_back(b.header.hash());
        blocks.push_back(b);
    }
    CHECK(chain.height() == 3);
    CHECK(chain.utxo().size() == 3);
    // Rollback to a non-ancestor hash fails without touching state.
    Hash512 bogus{};
    bogus.fill(0xAB);
    CHECK(!chain.rollback_to_hash(bogus));
    CHECK(chain.tip_hash() == tips[2]);
    // Rollback to height 1 restores the exact view then.
    CHECK(chain.rollback_to_hash(tips[0]));
    CHECK(chain.height() == 1);
    CHECK(chain.tip_hash() == tips[0]);
    CHECK(chain.utxo().size() == 1);
    // Forgetting the tip is refused; forgetting descendants works.
    CHECK(!chain.forget_block(tips[0]));
    CHECK(chain.forget_block(tips[2]));
    CHECK(chain.forget_block(tips[1]));
    CHECK(chain.find_block(tips[2]) == nullptr);
    // A fresh block at height 2 (different coinbase script) accepts cleanly.
    auto w2 = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w2.has_value());
    Block fork2;
    CHECK(mine_block(params(), chain, w2->locking_script, {}, timestamp_for(chain, 2), 0, 1000000, fork2, err));
    CHECK(accept(chain, fork2, &err));
    CHECK(chain.height() == 2);
    CHECK(chain.tip_hash() == fork2.header.hash());
    // Rollback to genesis restores the empty view.
    CHECK(chain.rollback_to_hash(genesis_hash_for(params())));
    CHECK(chain.height() == 0);
    CHECK(chain.utxo().empty());
}

static void test_mempool_reorg_restore() {
    // F54: transactions disconnected by a reorg return to the mempool when
    // still valid, and stay out when the winning branch conflicts with them.
    auto setup = [](NodeContext& node, const WalletKey& a, const WalletKey& b,
                    const WalletKey& c, Transaction& spend_tx, Block& spend_block,
                    Block& heavier_fork, bool fork_conflicts) {
        std::string err;
        CHECK(node.initialize(err));
        Coin mature_coin;
        OutPoint mature_prev;
        for (uint32_t h = 1; h <= 120; ++h) {
            Block blk;
            CHECK(mine_block(params(), node.chain(), a.locking_script, {},
                             timestamp_for(node.chain(), h), 0, 1000000, blk, err));
            CHECK(node.accept_block(blk, kNow, err));
            if (h == 1) {
                mature_coin.value = blk.transactions[0].outputs[0].value;
                mature_coin.locking_script = blk.transactions[0].outputs[0].locking_script;
                mature_coin.height = h;
                mature_coin.coinbase = true;
                mature_prev = OutPoint{blk.transactions[0].txid(), 0};
            }
        }
        spend_tx = make_transfer(params(), mature_coin, mature_prev, b.locking_script,
                                 mature_coin.value - 1000, a.keypair);
        CHECK(node.accept_transaction(spend_tx, err));
        CHECK(node.mempool().get(spend_tx.txid()) != nullptr);
        const uint32_t h = node.chain().height() + 1;
        CHECK(mine_block(params(), node.chain(), a.locking_script, {spend_tx},
                         timestamp_for(node.chain(), h), 0, 1000000, spend_block, err));
        // Fork sibling at the same height; optionally spends the same mature
        // coin (conflict). Equal work by construction (expected target);
        // the caller extends the fork by one block to force the reorg.
        std::vector<Transaction> fork_txs;
        if (fork_conflicts) {
            fork_txs.push_back(make_transfer(params(), mature_coin, mature_prev,
                                             c.locking_script, mature_coin.value - 2000,
                                             a.keypair));
        }
        CHECK(mine_block(params(), node.chain(), c.locking_script, fork_txs,
                         timestamp_for(node.chain(), h), 0, 1000000, heavier_fork, err));
    };
    auto extend_fork = [](NodeContext& node, const Bytes& locking_script,
                          const Block& fork_block, const Block& spend_block, Block& fork_child) {
        // Build fork_child on top of fork_block via a rolled-back copy of
        // the node chain (tip := fork_block), then mine its nonce.
        ChainState fork_view = node.chain();
        std::string lerr;
        CHECK(fork_view.rollback_to_hash(spend_block.header.previous_hash));
        CHECK(accept(fork_view, fork_block));
        fork_child = create_block(params(), fork_view, locking_script, {},
                                  timestamp_for(fork_view, fork_view.height() + 1));
        bool found = false;
        for (uint64_t nonce = 0; nonce < 1000000 && !found; ++nonce) {
            fork_child.header.nonce = nonce;
            found = hash_meets_target(fork_child.header.hash(), fork_child.header.target);
        }
        CHECK(found);
    };
    auto a = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto b = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto c = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(a && b && c);
    std::string err;
    {   // Non-conflicting fork: disconnected spend returns to mempool.
        NodeContext node(params());
        Transaction spend_tx;
        Block spend_block, heavier_fork;
        setup(node, *a, *b, *c, spend_tx, spend_block, heavier_fork, false);
        CHECK(node.accept_block(spend_block, kNow, err));
        CHECK(node.mempool().get(spend_tx.txid()) == nullptr); // mined
        // Build the fork child BEFORE accepting the fork block into the
        // node: extend_fork copies the chain index, and re-accepting an
        // already-indexed fork block would (correctly) fail as duplicate.
        Block fork_child;
        extend_fork(node, c->locking_script, heavier_fork, spend_block, fork_child);
        CHECK(node.accept_block(heavier_fork, kNow, err));     // equal-work sibling: no reorg yet
        CHECK(node.mempool().get(spend_tx.txid()) == nullptr);
        CHECK(node.accept_block(fork_child, kNow, err));       // longer fork reorgs spend_block out
        CHECK(node.mempool().get(spend_tx.txid()) != nullptr); // restored
    }
    {   // Conflicting fork: the spend stays out (its input is taken).
        NodeContext node(params());
        Transaction spend_tx;
        Block spend_block, heavier_fork;
        setup(node, *a, *b, *c, spend_tx, spend_block, heavier_fork, true);
        CHECK(node.accept_block(spend_block, kNow, err));
        Block fork_child;
        extend_fork(node, c->locking_script, heavier_fork, spend_block, fork_child);
        CHECK(node.accept_block(heavier_fork, kNow, err));
        CHECK(node.accept_block(fork_child, kNow, err));
        CHECK(node.mempool().get(spend_tx.txid()) == nullptr);
    }
}

static void test_accumulator_spent_rebuild() {
    // F54 differential test: after losing the persisted .mmr file, a reopened
    // node rebuilds UTXO + spent accumulators from canonical chain state.
    // The spent set must equal the canonical spend history computed
    // independently here from the blocks, spent proofs must verify, and
    // completeness must be reported honestly.
    const char* path = "build/test_mmr_spent.aub";
    auto cleanup = [&] {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::remove(std::string(path) + ".mmr", ec);
        std::filesystem::remove(std::string(path) + ".mmr.tmp", ec);
        std::filesystem::remove(std::string(path) + ".mmr.bak", ec);
        std::filesystem::remove(std::string(path) + ".peers", ec);
    };
    cleanup();
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w.has_value());
    std::string err;
    std::vector<OutPoint> canonical_spends;
    {
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        std::vector<std::pair<Coin, OutPoint>> mature;
        for (uint32_t h = 1; h <= 120; ++h) {
            Block b;
            CHECK(mine_block(params(), node.chain(), w->locking_script, {}, timestamp_for(node.chain(), h), 0, 1000000, b, err));
            CHECK(node.accept_block_persist(b, kNow, err));
            if (h <= 3) {
                Coin c;
                c.value = b.transactions[0].outputs[0].value;
                c.locking_script = b.transactions[0].outputs[0].locking_script;
                c.height = h;
                c.coinbase = true;
                mature.push_back({c, OutPoint{b.transactions[0].txid(), 0}});
            }
        }
        // Three spend blocks, one spend each (distinct mature coinbases).
        for (auto& [coin, prev] : mature) {
            Transaction tx = make_transfer(params(), coin, prev, w->locking_script,
                                           coin.value - 1000, w->keypair);
            canonical_spends.push_back(prev);
            Block b;
            const uint32_t h = node.chain().height() + 1;
            CHECK(mine_block(params(), node.chain(), w->locking_script, {tx}, timestamp_for(node.chain(), h), 0, 1000000, b, err));
            CHECK(node.accept_block_persist(b, kNow, err));
        }
        CHECK(node.accumulator_spent_count() == 3);
        CHECK(node.accumulator_spent_complete());
        CHECK(node.snapshot_tip(err)); // persists .mmr alongside snapshot
    }
    // Lose the persisted accumulator entirely.
    {
        std::error_code ec;
        std::filesystem::remove(std::string(path) + ".mmr", ec);
        std::filesystem::remove(std::string(path) + ".mmr.bak", ec);
        std::filesystem::remove(std::string(path) + ".mmr.tmp", ec);
    }
    {
        NodeContext node(params());
        CHECK(node.initialize_with_storage(path, err));
        // Spent history rebuilt from canonical blocks, not invented.
        CHECK(node.accumulator_spent_complete());
        CHECK(node.accumulator_spent_count() == canonical_spends.size());
        const Hash512 spent_root = node.utxo_accumulator_root(true);
        for (const auto& op : canonical_spends) {
            UtxoAccumulator::Proof proof;
            CHECK(node.accumulator_proof_for_spent(op, proof));
            CHECK(UtxoAccumulator::verify_membership(spent_root, proof, true));
        }
        // An outpoint that was never spent has no spent proof.
        UtxoAccumulator::Proof proof;
        OutPoint never;
        never.txid.fill(0x77);
        never.index = 0;
        CHECK(!node.accumulator_proof_for_spent(never, proof));
        // UTXO side matches the live view exactly (count + a live proof).
        CHECK(node.accumulator_utxo_count() == node.chain().utxo().size());
        const auto& [op0, coin0] = *node.chain().utxo().coins().begin();
        CHECK(node.accumulator_proof_for_utxo(op0, coin0, proof));
        CHECK(UtxoAccumulator::verify_membership(node.utxo_accumulator_root(false), proof, false));
    }
    cleanup();
}

static void test_parallel_block_validation() {
    // F52: a block with >=8 spend transactions exercises the parallel
    // signature pre-verification path in validate_block. The valid block
    // must accept exactly as sequentially, and a tampered signature in a
    // middle transaction must reject with the signature error (results are
    // consumed in tx order; thread scheduling cannot change the verdict).
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w.has_value());
    // Mine 120 blocks to `w`; early coinbases are mature spendable inputs.
    struct Mature { Coin coin; OutPoint prev; };
    std::vector<Mature> mature;
    for (uint32_t h = 1; h <= 120; ++h) {
        Block b;
        CHECK(mine_block(params(), chain, w->locking_script, {}, timestamp_for(chain, h), 0,
                         1000000, b, err));
        CHECK(accept(chain, b, &err));
        if (h <= 16 && !b.transactions.empty()) {
            const TxOutput& coinbase_out = b.transactions[0].outputs[0];
            Coin coin;
            coin.value = coinbase_out.value;
            coin.locking_script = coinbase_out.locking_script;
            coin.height = h;
            coin.coinbase = true;
            mature.push_back({coin, OutPoint{b.transactions[0].txid(), 0}});
        }
    }
    CHECK(mature.size() == 16);
    std::vector<Transaction> spends;
    for (const auto& m : mature) {
        spends.push_back(make_transfer(params(), m.coin, m.prev, w->locking_script,
                                       m.coin.value - 1000, w->keypair));
    }
    const uint32_t height = chain.height() + 1;
    Block block;
    CHECK(mine_block(params(), chain, w->locking_script, spends, timestamp_for(chain, height), 0,
                     1000000, block, err));
    // Median-time-past over the last <=11 ancestors, as accept_block computes.
    std::vector<uint64_t> stamps;
    for (uint32_t h = chain.height(); h > 0 && stamps.size() < 11; --h) {
        const Block* a = chain.ancestor_at_height(h);
        if (a) stamps.push_back(a->header.timestamp);
    }
    std::sort(stamps.begin(), stamps.end());
    const uint64_t mtp = stamps.empty() ? 0 : stamps[stamps.size() / 2];
    CoinsView parent_view = chain.utxo();
    // Tampered twin: flip one signature byte in spend #7 (index 7 -> tx 8).
    Block tampered = block;
    CHECK(!tampered.transactions[8].inputs[0].signature.empty());
    tampered.transactions[8].inputs[0].signature[3] ^= 0xff;
    CoinsView post;
    CHECK(!validate_block(params(), tampered, parent_view, height, mtp, 0, err, &post));
    CHECK(err.find("signature verification failed") != std::string::npos);
    // The untampered block validates (parallel pre-verify) and accepts.
    CHECK(validate_block(params(), block, parent_view, height, mtp, 0, err, &post));
    CHECK(accept(chain, block, &err));
    CHECK(chain.height() == height);
    // All 16 spends are now spent exactly once.
    for (const auto& m : mature) CHECK(chain.utxo().get(m.prev) == nullptr);
}

// F82: sender-chosen anonymous (one-time output) payments. Public
// payments are unchanged; anonymous payments pay a v2 script whose
// commitment is a fresh one-time key, with the seed sealed to the
// recipient's curve25519 key (converted from their Ed25519 seed).
// F83: confidential amounts for anonymous payments (Pedersen + range
// proofs, script v3). Public payments unchanged; CT txs balance via
// sum(in) == sum(out) + excess*H with fee 0 and no plaintext values.
// F84: ring signatures (MLSAG) for sender anonymity on v4 CT coins,
// plus the spent-key-image registry rejection.
// F85: self-repair — doctor diagnosis/repair and mempool revalidation.
// F86: safe self-repair at startup — a corrupt/stale snapshot manifest
// must not brick the node: with bodies retained it discards the
// snapshot and replays full history instead of trusting it.
static void test_f86_manifest_self_repair() {
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice.has_value());
    const char* path = "build/test_f86_manifest.aub";
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::remove(std::string(path) + ".snapshot", ec);
        std::filesystem::remove(std::string(path) + ".mmr", ec);
        std::filesystem::remove(std::string(path) + ".smt", ec);
    }
    Hash512 tip_before;
    {
        NodeContext node(params());
        std::string err;
        CHECK(node.initialize_with_storage(path, err));
        for (int i = 0; i < 3; ++i) {
            Block block;
            CHECK(mine_block(params(), node.chain(), alice->locking_script, {},
                             timestamp_for(node.chain(), node.chain().height() + 1), 0, 1000000,
                             block, err));
            CHECK(node.accept_block_persist(block, kNow, err));
        }
        CHECK(node.snapshot_tip(err));
        tip_before = node.chain().tip_hash();
    }
    // Corrupt the manifest sidecar (flip bytes in the middle).
    {
        const std::string mpath = std::string(path) + ".snapshot";
        std::ifstream in(mpath, std::ios::binary);
        CHECK(in.good());
        std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(bytes.size() > 32);
        bytes[bytes.size() / 2] ^= 0xff;
        std::ofstream out(mpath, std::ios::binary | std::ios::trunc);
        out << bytes;
    }
    // Startup self-repairs: initialization succeeds via full replay and
    // lands on exactly the same tip.
    {
        NodeContext node(params());
        std::string err;
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 3);
        CHECK(node.chain().tip_hash() == tip_before);
        CHECK(node.chain().utxo().size() == 3);
    }
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::remove(std::string(path) + ".snapshot", ec);
        std::filesystem::remove(std::string(path) + ".mmr", ec);
        std::filesystem::remove(std::string(path) + ".smt", ec);
    }
}

static void test_f85_doctor_and_revalidate() {
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice.has_value());
    // --- doctor on a healthy storage, then snapshot repair -----------------
    {
        const char* path = "build/test_f85_doctor.aub";
        {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
        {
            NodeContext node(params());
            std::string err;
            CHECK(node.initialize_with_storage(path, err));
            for (int i = 0; i < 3; ++i) {
                Block block;
                CHECK(mine_block(params(), node.chain(), alice->locking_script, {},
                                 timestamp_for(node.chain(), node.chain().height() + 1), 0,
                                 1000000, block, err));
                CHECK(node.accept_block_persist(block, kNow, err));
            }
            CHECK(node.chain().height() == 3);
        }
        DoctorReport rep = diagnose_storage(path, params(), false);
        CHECK(rep.opened);
        CHECK(rep.replay_ok);
        CHECK(rep.replay_height == 3);
        CHECK(rep.stored_blocks == 3);
        CHECK(!rep.snapshot_present);
        CHECK(rep.healthy());
        // Repair writes the missing snapshot from replay.
        DoctorReport rep2 = diagnose_storage(path, params(), true);
        CHECK(rep2.repaired);
        DoctorReport rep3 = diagnose_storage(path, params(), false);
        CHECK(rep3.snapshot_loads);
        CHECK(rep3.snapshot_matches_replay);
        CHECK(rep3.healthy());
        // Forge a mismatched snapshot (empty UTXO at the tip index):
        // doctor must detect it and repair must restore consistency.
        {
            BlockStorage st;
            std::string err;
            CHECK(st.open(path, true, err, params().chain_id));
            CoinsView empty_view;
            CHECK(st.store_utxo_snapshot(2, make_genesis(params()).header, BigUInt(0),
                                         empty_view, RevealedKeys{},
                                         std::set<Bytes>{}, err));
        }
        DoctorReport bad = diagnose_storage(path, params(), false);
        CHECK(bad.snapshot_loads);
        CHECK(!bad.snapshot_matches_replay);
        CHECK(!bad.healthy());
        DoctorReport fixed = diagnose_storage(path, params(), true);
        CHECK(fixed.repaired);
        CHECK(fixed.snapshot_matches_replay);
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    // --- mempool revalidate: chained txs survive, spent ones are evicted ---
    {
        ChainState chain(params());
        std::string err;
        CHECK(chain.initialize(err));
        struct Mature {
            Coin coin;
            OutPoint prev;
        };
        std::vector<Mature> mature;
        for (uint32_t h = 1; h <= 120; ++h) {
            Block b;
            CHECK(mine_block(params(), chain, alice->locking_script, {}, timestamp_for(chain, h),
                             0, 1000000, b, err));
            CHECK(accept(chain, b, &err));
            if (h <= 2 && !b.transactions.empty()) {
                const TxOutput& co = b.transactions[0].outputs[0];
                Coin coin;
                coin.value = co.value;
                coin.locking_script = co.locking_script;
                coin.height = h;
                coin.coinbase = true;
                mature.push_back({coin, OutPoint{b.transactions[0].txid(), 0}});
            }
        }
        CHECK(mature.size() == 2);
        TxMempool pool;
        Transaction tx1;
        tx1.version = kTxVersion1;
        tx1.chain_id = params().chain_id;
        TxInput in1;
        in1.previous = mature[0].prev;
        tx1.inputs.push_back(in1);
        TxOutput o1;
        o1.value = mature[0].coin.value - 1000;
        o1.locking_script = alice->locking_script;
        tx1.outputs.push_back(o1);
        CHECK(sign_transaction_input(params(), tx1, 0, mature[0].coin, alice->keypair));
        CHECK(pool.add(tx1, err));
        // Chained child spending tx1's output.
        Coin c1;
        c1.value = o1.value;
        c1.locking_script = alice->locking_script;
        c1.height = chain.height() + 1;
        c1.coinbase = false;
        Transaction tx2;
        tx2.version = kTxVersion1;
        tx2.chain_id = params().chain_id;
        TxInput in2;
        in2.previous = OutPoint{tx1.txid(), 0};
        tx2.inputs.push_back(in2);
        TxOutput o2;
        o2.value = o1.value - 500;
        o2.locking_script = alice->locking_script;
        tx2.outputs.push_back(o2);
        CHECK(sign_transaction_input(params(), tx2, 0, c1, alice->keypair));
        CHECK(pool.add(tx2, err));
        // Both valid against the overlay: nothing evicted.
        CHECK(pool.revalidate(params(), chain.utxo(), chain.height() + 1,
                              &chain.revealed_keys(), &chain.spent_key_images()) == 0);
        CHECK(pool.size() == 2);
        // Confirm tx1 on-chain: tx1 is now stale and evicted; tx2's input
        // is now a chain UTXO so the child survives on its own.
        Block b1;
        CHECK(mine_block(params(), chain, alice->locking_script, {tx1},
                         timestamp_for(chain, chain.height() + 1), 0, 1000000, b1, err));
        CHECK(accept(chain, b1, &err));
        CHECK(pool.revalidate(params(), chain.utxo(), chain.height() + 1,
                              &chain.revealed_keys(), &chain.spent_key_images()) == 1);
        CHECK(pool.size() == 1);
        CHECK(pool.get(tx2.txid()) != nullptr);
    }
}

static void test_f84_ring_signatures() {
    // --- MLSAG unit: sign/verify at several positions, key-image stability --
    {
        std::vector<Bytes> secrets;
        std::vector<Bytes> pubs;
        for (int i = 0; i < 11; ++i) {
            Bytes s = ct_random_scalar();
            Bytes p = ring_pubkey_from_secret(s);
            CHECK(s.size() == 32 && p.size() == 33);
            secrets.push_back(s);
            pubs.push_back(p);
        }
        const Bytes msg(32, 0x42);
        Bytes image5;
        for (size_t signer : {0UL, 5UL, 10UL}) {
            Bytes blob, image;
            CHECK(ring_sign(msg, pubs, signer, secrets[signer], blob, image));
            CHECK(image.size() == 33);
            Bytes vimage;
            CHECK(ring_verify(msg, pubs[signer], blob, vimage));
            CHECK(vimage == image);
            if (signer == 5) image5 = image;
            // Wrong message / wrong expected member / tampered response fail.
            Bytes wrong_msg(32, 0x43);
            Bytes wi;
            CHECK(!ring_verify(wrong_msg, pubs[signer], blob, wi));
            // A pubkey outside the ring cannot verify (other members can --
            // that is the point of a ring; the signer stays hidden).
            Bytes outsider_pub = ring_pubkey_from_secret(ct_random_scalar());
            CHECK(!outsider_pub.empty());
            CHECK(!ring_verify(msg, outsider_pub, blob, wi));
            Bytes tampered = blob;
            tampered.back() ^= 0xff;
            CHECK(!ring_verify(msg, pubs[signer], tampered, wi));
        }
        // Same signer secret in a different ring -> identical key image.
        {
            std::vector<Bytes> pubs2 = {pubs[0], pubs[5], pubs[9]};
            Bytes blob, image;
            CHECK(ring_sign(msg, pubs2, 1, secrets[5], blob, image));
            CHECK(image == image5);
        }
        // Signer secret/pubkey mismatch and duplicate members are rejected.
        {
            Bytes blob, image;
            CHECK(!ring_sign(msg, pubs, 5, secrets[6], blob, image));
            std::vector<Bytes> dup = pubs;
            dup[3] = dup[5];
            CHECK(!ring_sign(msg, dup, 5, secrets[5], blob, image));
        }
        // Degenerate ring of one still verifies (no anonymity, but sound).
        {
            Bytes blob, image;
            CHECK(ring_sign(msg, {pubs[2]}, 0, secrets[2], blob, image));
            Bytes vi;
            CHECK(ring_verify(msg, pubs[2], blob, vi) && vi == image);
        }
        // Seed-derived ring keys are stable.
        Bytes seed(32, 0x07);
        CHECK(ring_secret_from_seed(seed) == ring_secret_from_seed(seed));
        CHECK(ring_pubkey_from_secret(ring_secret_from_seed(seed)) ==
              ring_pubkey_from_secret(ring_secret_from_seed(seed)));
    }
    // --- v4 script + scan -----------------------------------------------------
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto carol = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob && carol);
    Bytes bob_curve, alice_curve;
    CHECK(wallet_curve25519_pubkey(*bob, bob_curve));
    CHECK(wallet_curve25519_pubkey(*alice, alice_curve));
    {
        Bytes blinding;
        Bytes script = make_ct_payment_script(bob_curve, 4242, &blinding);
        CHECK(!script.empty());
        ParsedLockingScript parsed;
        CHECK(parse_p2sig_locking_script(script, parsed));
        CHECK(parsed.ring && parsed.confidential);
        Coin coin;
        coin.value = 0;
        coin.locking_script = script;
        coin.height = 9;
        CoinsView view;
        OutPoint op{Hash256{0x33}, 0};
        view.add(op, coin);
        auto found = scan_anon_coins(view, *bob);
        CHECK(found.size() == 1);
        CHECK(found[0].ring && found[0].confidential && found[0].ct_value == 4242);
        CHECK(found[0].ring_pubkey.size() == 33);
        CHECK(ring_pubkey_from_secret(found[0].ring_secret) == found[0].ring_pubkey);
        CHECK(scan_anon_coins(view, *carol).empty());
    }
    // --- end-to-end: CT pay, then ring spend ----------------------------------
    {
        ChainState chain(params());
        std::string err;
        CHECK(chain.initialize(err));
        struct Mature {
            Coin coin;
            OutPoint prev;
        };
        std::vector<Mature> mature;
        for (uint32_t h = 1; h <= 120; ++h) {
            Block b;
            CHECK(mine_block(params(), chain, alice->locking_script, {}, timestamp_for(chain, h),
                             0, 1000000, b, err));
            CHECK(accept(chain, b, &err));
            if (h <= 4 && !b.transactions.empty()) {
                const TxOutput& co = b.transactions[0].outputs[0];
                Coin coin;
                coin.value = co.value;
                coin.locking_script = co.locking_script;
                coin.height = h;
                coin.coinbase = true;
                mature.push_back({coin, OutPoint{b.transactions[0].txid(), 0}});
            }
        }
        CHECK(mature.size() == 4);
        auto mtp_now = [&] {
            std::vector<uint64_t> stamps;
            for (uint32_t h = chain.height(); h > 0 && stamps.size() < 11; --h) {
                const Block* a = chain.ancestor_at_height(h);
                if (a) stamps.push_back(a->header.timestamp);
            }
            std::sort(stamps.begin(), stamps.end());
            return stamps.empty() ? 0 : stamps[stamps.size() / 2];
        };
        // Alice -> Bob CT 5000 (v4), CT change to Alice.
        Bytes r_pay, r_change;
        const uint64_t change_v = mature[0].coin.value - 5000;
        Transaction pay;
        pay.version = kTxVersion1;
        pay.chain_id = params().chain_id;
        TxInput in;
        in.previous = mature[0].prev;
        pay.inputs.push_back(in);
        TxOutput o0;
        o0.value = 0;
        o0.locking_script = make_ct_payment_script(bob_curve, 5000, &r_pay);
        pay.outputs.push_back(o0);
        TxOutput o1;
        o1.value = 0;
        o1.locking_script = make_ct_payment_script(alice_curve, change_v, &r_change);
        pay.outputs.push_back(o1);
        pay.ct_excess = ct_excess_for({Bytes{}}, {r_pay, r_change});
        CHECK(!o0.locking_script.empty() && !o1.locking_script.empty());
        CHECK(sign_transaction_input(params(), pay, 0, mature[0].coin, alice->keypair));
        Block b1;
        CHECK(mine_block(params(), chain, alice->locking_script, {pay},
                         timestamp_for(chain, chain.height() + 1), 0, 1000000, b1, err));
        CHECK(accept(chain, b1, &err));
        auto bob_coins = scan_anon_coins(chain.utxo(), *bob);
        auto alice_coins = scan_anon_coins(chain.utxo(), *alice);
        CHECK(bob_coins.size() == 1 && bob_coins[0].ring);
        CHECK(alice_coins.size() == 1 && alice_coins[0].ring);
        const AnonCoin bob_ct = bob_coins[0];
        // Bob ring-spends: decoy = Alice's change ring pubkey, real key at 1.
        auto build_ring_spend = [&](const std::vector<Bytes>& decoy_pubs) {
            Transaction spend;
            spend.version = kTxVersion1;
            spend.chain_id = params().chain_id;
            TxInput sin;
            sin.previous = bob_ct.prev;
            spend.inputs.push_back(sin);
            TxOutput sout;
            sout.value = 4000;
            sout.locking_script = bob->locking_script;
            spend.outputs.push_back(sout);
            Bytes rch;
            TxOutput schange;
            schange.value = 0;
            schange.locking_script = make_ct_payment_script(bob_curve, 1000, &rch);
            spend.outputs.push_back(schange);
            spend.ct_excess = ct_excess_for({bob_ct.blinding}, {Bytes{}, rch});
            std::vector<Bytes> members = decoy_pubs;
            members.push_back(bob_ct.ring_pubkey);
            const size_t signer_idx = members.size() - 1;
            Bytes blob, image;
            CHECK(ring_sign(ring_message_for(spend, 0), members, signer_idx,
                            bob_ct.ring_secret, blob, image));
            spend.inputs[0].signature = blob;
            spend.inputs[0].public_key.clear();
            spend.inputs[0].sig_hash_type = kSigHashRing;
            spend.inputs[0].sig_algorithm = SignatureAlgorithm::kSecp256k1Ring;
            return spend;
        };
        Transaction ring_spend = build_ring_spend({alice_coins[0].ring_pubkey});
        Bytes blob0;
        {
            RingProofInfo info;
            CHECK(parse_ring_proof(ring_spend.inputs[0].signature, info));
            blob0 = info.key_image;
        }
        // Registry pre-check: a parent set already containing the image rejects.
        {
            Block bb;
            CHECK(mine_block(params(), chain, bob->locking_script, {ring_spend},
                             timestamp_for(chain, chain.height() + 1), 0, 1000000, bb, err));
            std::set<Bytes> spent{blob0};
            CoinsView post;
            std::string verr;
            CHECK(!validate_block(params(), bb, chain.utxo(), chain.height() + 1, mtp_now(), 0,
                                  verr, &post, nullptr, nullptr, &spent, nullptr));
            CHECK(verr.find("key image") != std::string::npos);
        }
        // The ring spend itself is accepted in a block.
        {
            Block bb;
            CHECK(mine_block(params(), chain, bob->locking_script, {ring_spend},
                             timestamp_for(chain, chain.height() + 1), 0, 1000000, bb, err));
            CHECK(accept(chain, bb, &err));
            const Coin* received = chain.utxo().get(OutPoint{ring_spend.txid(), 0});
            CHECK(received != nullptr && received->value == 4000);
            // Registry now contains the image; a second spend of the same
            // coin (fresh ring) is rejected at validation.
            CHECK(chain.spent_key_images().count(blob0) == 1);
            Transaction again = build_ring_spend({});
            Block bbad;
            CHECK(mine_block(params(), chain, bob->locking_script, {again},
                             timestamp_for(chain, chain.height() + 1), 0, 1000000, bbad, err));
            CoinsView post;
            std::string verr;
            CHECK(!validate_block(params(), bbad, chain.utxo(), chain.height() + 1, mtp_now(), 0,
                                  verr, &post, nullptr, nullptr, &chain.spent_key_images(),
                                  nullptr));
        }
    }
}

static void test_f83_confidential_transactions() {
    // --- Pedersen / range proof unit -------------------------------------
    {
        Bytes r1 = ct_random_scalar();
        Bytes r2 = ct_random_scalar();
        CHECK(r1.size() == 32 && r2.size() == 32);
        CHECK(pedersen_commit(100, r1) == pedersen_commit(100, r1));
        CHECK(pedersen_commit(100, r1).size() == 33);
        CHECK(pedersen_commit(100, r1) != pedersen_commit(100, r2));
        CHECK(pedersen_commit(100, r1) != pedersen_commit(101, r1));
        CHECK(ct_public_commitment(0) == Bytes(33, 0));
        for (uint64_t v : {0ULL, 1ULL, 5ULL, 1000000ULL, (1ULL << 63),
                           static_cast<unsigned long long>(
                               std::numeric_limits<uint64_t>::max())}) {
            Bytes cval, proof;
            Bytes r = ct_random_scalar();
            CHECK(ct_create_range_proof(v, r, cval, proof));
            CHECK(cval == pedersen_commit(v, r));
            CHECK(proof.size() == kCtRangeProofSize);
            CHECK(ct_verify_range_proof(cval, proof));
            // Tampered proof and mismatched commitment both fail.
            Bytes bad = proof;
            bad[bad.size() / 2] ^= 0xff;
            CHECK(!ct_verify_range_proof(cval, bad));
            if (v != std::numeric_limits<uint64_t>::max()) {
                CHECK(!ct_verify_range_proof(pedersen_commit(v + 1, r), proof));
            }
        }
        // Balance: public 1000 in -> CT 600 + public 300 out (+100 slack
        // would break the equation; use exact 1000 = 600 + 300 + excess
        // over H only when blindings cancel: choose out public 400).
        {
            Bytes rout = ct_random_scalar();
            Bytes cin = ct_public_commitment(1000);
            Bytes cout_ct = pedersen_commit(600, rout);
            Bytes cout_pub = ct_public_commitment(400);
            Bytes excess = ct_excess_for({Bytes{}}, {rout, Bytes{}});
            CHECK(excess.size() == 32);
            CHECK(ct_balance_ok({cin}, {cout_ct, cout_pub}, excess));
            Bytes bad_excess = excess;
            bad_excess[0] ^= 0x01;
            CHECK(!ct_balance_ok({cin}, {cout_ct, cout_pub}, bad_excess));
            // Inflated output (600 -> 700 commitment) breaks the equation.
            Bytes cout_big = pedersen_commit(700, rout);
            CHECK(!ct_balance_ok({cin}, {cout_big, cout_pub}, excess));
        }
    }
    // --- wallet CT script + scan -------------------------------------------
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto carol = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob && carol);
    Bytes bob_curve, alice_curve;
    CHECK(wallet_curve25519_pubkey(*bob, bob_curve));
    CHECK(wallet_curve25519_pubkey(*alice, alice_curve));
    {
        Bytes blinding;
        Bytes script = make_ct_payment_script(bob_curve, 777, &blinding);
        CHECK(!script.empty());
        CHECK(blinding.size() == 32);
        ParsedLockingScript parsed;
        CHECK(parse_p2sig_locking_script(script, parsed));
        CHECK(parsed.confidential && parsed.anonymous);
        Coin coin;
        coin.value = 0; // CT outputs carry 0 plaintext value on chain
        coin.locking_script = script;
        coin.height = 7;
        CoinsView view;
        OutPoint op{Hash256{0x22}, 0};
        view.add(op, coin);
        auto found = scan_anon_coins(view, *bob);
        CHECK(found.size() == 1);
        CHECK(found[0].confidential);
        CHECK(found[0].ct_value == 777);
        CHECK(found[0].blinding == blinding);
        CHECK(scan_anon_coins(view, *carol).empty());
    }
    // --- end-to-end chain ---------------------------------------------------
    {
        ChainState chain(params());
        std::string err;
        CHECK(chain.initialize(err));
        struct Mature {
            Coin coin;
            OutPoint prev;
        };
        std::vector<Mature> mature;
        for (uint32_t h = 1; h <= 120; ++h) {
            Block b;
            CHECK(mine_block(params(), chain, alice->locking_script, {}, timestamp_for(chain, h),
                             0, 1000000, b, err));
            CHECK(accept(chain, b, &err));
            if (h <= 4 && !b.transactions.empty()) {
                const TxOutput& co = b.transactions[0].outputs[0];
                Coin coin;
                coin.value = co.value;
                coin.locking_script = co.locking_script;
                coin.height = h;
                coin.coinbase = true;
                mature.push_back({coin, OutPoint{b.transactions[0].txid(), 0}});
            }
        }
        CHECK(mature.size() == 4);
        auto mtp_now = [&] {
            std::vector<uint64_t> stamps;
            for (uint32_t h = chain.height(); h > 0 && stamps.size() < 11; --h) {
                const Block* a = chain.ancestor_at_height(h);
                if (a) stamps.push_back(a->header.timestamp);
            }
            std::sort(stamps.begin(), stamps.end());
            return stamps.empty() ? 0 : stamps[stamps.size() / 2];
        };
        const uint64_t coin_value = mature[0].coin.value;
        // Alice -> Bob CT 5000, CT change back to Alice (fee 0 in CT mode).
        Bytes r_pay, r_change;
        Bytes pay_script = make_ct_payment_script(bob_curve, 5000, &r_pay);
        const uint64_t change_v = coin_value - 5000;
        Bytes change_script = make_ct_payment_script(alice_curve, change_v, &r_change);
        CHECK(!pay_script.empty() && !change_script.empty());
        Transaction pay;
        pay.version = kTxVersion1;
        pay.chain_id = params().chain_id;
        TxInput in;
        in.previous = mature[0].prev;
        pay.inputs.push_back(in);
        TxOutput o0;
        o0.value = 0;
        o0.locking_script = pay_script;
        pay.outputs.push_back(o0);
        TxOutput o1;
        o1.value = 0;
        o1.locking_script = change_script;
        pay.outputs.push_back(o1);
        pay.ct_excess = ct_excess_for({Bytes{}}, {r_pay, r_change});
        CHECK(pay.ct_excess.size() == 32);
        CHECK(sign_transaction_input(params(), pay, 0, mature[0].coin, alice->keypair));
        const uint32_t h1 = chain.height() + 1;
        Block b1;
        CHECK(mine_block(params(), chain, alice->locking_script, {pay},
                         timestamp_for(chain, h1), 0, 1000000, b1, err));
        CHECK(accept(chain, b1, &err));
        // On chain the CT coin's plaintext value is 0; Bob scans 5000.
        const Coin* raw = chain.utxo().get(OutPoint{pay.txid(), 0});
        CHECK(raw != nullptr && raw->value == 0);
        auto bob_coins = scan_anon_coins(chain.utxo(), *bob);
        CHECK(bob_coins.size() == 1 && bob_coins[0].ct_value == 5000);
        auto alice_coins = scan_anon_coins(chain.utxo(), *alice);
        CHECK(alice_coins.size() == 1 && alice_coins[0].ct_value == change_v);
        CHECK(scan_anon_coins(chain.utxo(), *carol).empty());
        // Bob spends CT -> public 4000 + CT change 1000 to himself.
        const AnonCoin bob_ct = bob_coins[0];
        KeyPair one_time = keypair_from_ed25519_seed(bob_ct.one_time_seed);
        Bytes r_change2;
        Bytes bob_change_script = make_ct_payment_script(bob_curve, 1000, &r_change2);
        CHECK(!bob_change_script.empty());
        Transaction spend;
        spend.version = kTxVersion1;
        spend.chain_id = params().chain_id;
        TxInput sin;
        sin.previous = bob_ct.prev;
        spend.inputs.push_back(sin);
        TxOutput sout;
        sout.value = 4000;
        sout.locking_script = bob->locking_script;
        spend.outputs.push_back(sout);
        TxOutput schange;
        schange.value = 0;
        schange.locking_script = bob_change_script;
        spend.outputs.push_back(schange);
        spend.ct_excess = ct_excess_for({bob_ct.blinding}, {Bytes{}, r_change2});
        CHECK(sign_transaction_input(params(), spend, 0, bob_ct.coin, one_time));
        const uint32_t h2 = chain.height() + 1;
        Block b2;
        CHECK(mine_block(params(), chain, bob->locking_script, {spend},
                         timestamp_for(chain, h2), 0, 1000000, b2, err));
        CHECK(accept(chain, b2, &err));
        const Coin* received = chain.utxo().get(OutPoint{spend.txid(), 0});
        CHECK(received != nullptr && received->value == 4000);
        auto bob_after = scan_anon_coins(chain.utxo(), *bob);
        CHECK(bob_after.size() == 1 && bob_after[0].ct_value == 1000);
        // Negative: tampered excess blinding is rejected by validate_block.
        // Spends Bob's remaining live CT change coin (1000) to public.
        {
            CHECK(bob_after.size() == 1);
            const AnonCoin live_ct = bob_after[0];
            KeyPair live_kp = keypair_from_ed25519_seed(live_ct.one_time_seed);
            Transaction spend2;
            spend2.version = kTxVersion1;
            spend2.chain_id = params().chain_id;
            TxInput sin2;
            sin2.previous = live_ct.prev;
            spend2.inputs.push_back(sin2);
            TxOutput sout2;
            sout2.value = live_ct.ct_value;
            sout2.locking_script = bob->locking_script;
            spend2.outputs.push_back(sout2);
            spend2.ct_excess = ct_excess_for({live_ct.blinding}, {});
            CHECK(sign_transaction_input(params(), spend2, 0, live_ct.coin, live_kp));
            Transaction evil = spend2;
            evil.ct_excess[0] ^= 0x01;
            Block be;
            CHECK(mine_block(params(), chain, bob->locking_script, {evil},
                             timestamp_for(chain, chain.height() + 1), 0, 1000000, be, err));
            CoinsView post;
            std::string verr;
            CHECK(!validate_block(params(), be, chain.utxo(), chain.height() + 1, mtp_now(), 0,
                                  verr, &post));
            CHECK(verr.find("confidential") != std::string::npos);
        }
        // Negative: coinbase claiming phantom CT fees is rejected. Build a
        // block containing a fresh CT pay tx, then inflate its coinbase by
        // the (public) input value as if the CT fee were plaintext.
        {
            Bytes r3, r4;
            Bytes ps3 = make_ct_payment_script(bob_curve, 7000, &r3);
            Bytes cs4 = make_ct_payment_script(alice_curve, mature[1].coin.value - 7000, &r4);
            Transaction p3;
            p3.version = kTxVersion1;
            p3.chain_id = params().chain_id;
            TxInput in3;
            in3.previous = mature[1].prev;
            p3.inputs.push_back(in3);
            TxOutput q0;
            q0.value = 0;
            q0.locking_script = ps3;
            p3.outputs.push_back(q0);
            TxOutput q1;
            q1.value = 0;
            q1.locking_script = cs4;
            p3.outputs.push_back(q1);
            p3.ct_excess = ct_excess_for({Bytes{}}, {r3, r4});
            CHECK(sign_transaction_input(params(), p3, 0, mature[1].coin, alice->keypair));
            Block bp;
            CHECK(mine_block(params(), chain, alice->locking_script, {p3},
                             timestamp_for(chain, chain.height() + 1), 0, 1000000, bp, err));
            // Inflate coinbase as a naive fee counter would, then re-seal.
            bp.transactions[0].outputs[0].value += mature[1].coin.value;
            std::vector<Hash256> txids;
            for (const auto& t : bp.transactions) txids.push_back(t.txid());
            bp.header.merkle_root = merkle_root(txids);
            bp.header.tx_count = static_cast<uint32_t>(bp.transactions.size());
            PowSearcher ps(bp.header);
            bool resealed = false;
            for (uint64_t n = 0; n < 1000000; ++n) {
                if (ps.try_nonce(n)) {
                    bp.header.nonce = n;
                    resealed = true;
                    break;
                }
            }
            CHECK(resealed);
            CoinsView post;
            std::string verr;
            CHECK(!validate_block(params(), bp, chain.utxo(), chain.height() + 1, mtp_now(), 0,
                                  verr, &post));
            CHECK(verr.find("coinbase") != std::string::npos);
        }
        // Negative: a confidential output inside the coinbase is rejected.
        {
            Block bc;
            CHECK(mine_block(params(), chain, alice->locking_script, {},
                             timestamp_for(chain, chain.height() + 1), 0, 1000000, bc, err));
            Bytes rr;
            bc.transactions[0].outputs[0].locking_script =
                make_ct_payment_script(bob_curve, 1, &rr);
            std::vector<Hash256> txids;
            for (const auto& t : bc.transactions) txids.push_back(t.txid());
            bc.header.merkle_root = merkle_root(txids);
            PowSearcher ps(bc.header);
            bool resealed = false;
            for (uint64_t n = 0; n < 100000; ++n) {
                if (ps.try_nonce(n)) {
                    bc.header.nonce = n;
                    resealed = true;
                    break;
                }
            }
            CHECK(resealed);
            CoinsView post;
            std::string verr;
            CHECK(!validate_block(params(), bc, chain.utxo(), chain.height() + 1, mtp_now(), 0,
                                  verr, &post));
            CHECK(verr.find("confidential") != std::string::npos);
        }
        // Negative: aggregate signing must not create confidential outputs.
        {
            Bytes r5;
            Transaction agg;
            agg.version = kTxVersion1;
            agg.chain_id = params().chain_id;
            for (size_t i = 2; i < mature.size(); ++i) {
                TxInput ain;
                ain.previous = mature[i].prev;
                agg.inputs.push_back(ain);
            }
            TxOutput aout;
            aout.value = 0;
            aout.locking_script = make_ct_payment_script(bob_curve, 1000, &r5);
            agg.outputs.push_back(aout);
            std::vector<Coin> coins;
            for (size_t i = 2; i < mature.size(); ++i) coins.push_back(mature[i].coin);
            CHECK(sign_transaction_aggregate(params(), agg, coins, alice->keypair));
            std::string verr;
            CHECK(!validate_transaction(params(), agg, chain.utxo(), chain.height() + 1, verr));
            CHECK(verr.find("confidential") != std::string::npos);
        }
    }
}

static void test_f82_anon_transactions() {
    // --- script v2 roundtrip / rejection -----------------------------------
    {
        Bytes commitment(32, 0xAB);
        Bytes payload(80, 0xCD);
        Bytes script = make_anon_locking_script(SignatureAlgorithm::kEd25519Legacy,
                                                commitment, payload);
        CHECK(script.size() == 1 + 2 + 1 + 32 + 80);
        ParsedLockingScript parsed;
        CHECK(parse_p2sig_locking_script(script, parsed));
        CHECK(parsed.anonymous);
        CHECK(parsed.algorithm == SignatureAlgorithm::kEd25519Legacy);
        CHECK(parsed.commitment == commitment);
        CHECK(parsed.payload == payload);
        // Empty payload is not a valid v2 script.
        CHECK(make_anon_locking_script(SignatureAlgorithm::kEd25519Legacy, commitment, {})
              .empty());
        // Truncated v2 (header promises 32-byte commitment, cut short).
        Bytes shorty(script.begin(), script.begin() + 10);
        ParsedLockingScript junk;
        CHECK(!parse_p2sig_locking_script(shorty, junk));
        // v1 scripts still parse as non-anonymous with empty payload.
        auto w0 = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
        CHECK(w0.has_value());
        ParsedLockingScript p1;
        CHECK(parse_p2sig_locking_script(w0->locking_script, p1));
        CHECK(!p1.anonymous && p1.payload.empty());
    }
    // --- anon address codec -------------------------------------------------
    auto alice = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto bob = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    auto carol = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(alice && bob && carol);
    Bytes bob_curve;
    CHECK(wallet_curve25519_pubkey(*bob, bob_curve));
    CHECK(bob_curve.size() == 32);
    {
        const std::string addr = encode_anon_address(bob_curve, params().address_prefix);
        CHECK(addr.size() == 80);
        CHECK(addr.substr(0, 4) == anon_address_prefix_for(params().address_prefix));
        Bytes decoded;
        CHECK(decode_anon_address(addr, params().address_prefix, decoded));
        CHECK(decoded == bob_curve);
        // Wrong network prefix and tampered checksum are rejected.
        Bytes junk;
        CHECK(!decode_anon_address(addr, "aut1", junk));
        std::string tampered = addr;
        tampered.back() = tampered.back() == '0' ? '1' : '0';
        CHECK(!decode_anon_address(tampered, params().address_prefix, junk));
    }
    // ML-DSA wallets cannot receive/scan anonymous outputs.
    {
        auto pq = create_wallet_key(SignatureAlgorithm::kMlDsa65);
        CHECK(pq.has_value());
        Bytes pk;
        CHECK(!wallet_curve25519_pubkey(*pq, pk));
        CHECK(encode_anon_address(pk, params().address_prefix).empty());
    }
    // --- make + scan a synthetic anonymous coin -----------------------------
    {
        Bytes script = make_anon_payment_script(bob_curve);
        CHECK(!script.empty());
        Coin coin;
        coin.value = 12345;
        coin.locking_script = script;
        coin.height = 7;
        coin.coinbase = false;
        CoinsView view;
        OutPoint op{Hash256{0x11}, 0};
        view.add(op, coin);
        auto found = scan_anon_coins(view, *bob);
        CHECK(found.size() == 1);
        CHECK(found[0].prev == op);
        CHECK(found[0].coin.value == 12345);
        CHECK(found[0].one_time_seed.size() == 32);
        // The derived one-time key really matches the script commitment.
        KeyPair kp = keypair_from_ed25519_seed(found[0].one_time_seed);
        CHECK(kp.algorithm == SignatureAlgorithm::kEd25519Legacy);
        CHECK(locking_script_matches_key(script, kp.algorithm, kp.public_key));
        // Carol (different wallet) sees nothing; tampered payload neither.
        CHECK(scan_anon_coins(view, *carol).empty());
        Bytes tampered_script = script;
        tampered_script.back() ^= 0xff;
        Coin bad = coin;
        bad.locking_script = tampered_script;
        CoinsView bad_view;
        bad_view.add(op, bad);
        CHECK(scan_anon_coins(bad_view, *bob).empty());
        // A's public coins are invisible to the anon scan.
        CoinsView pub_view;
        Coin pub_coin;
        pub_coin.value = 1;
        pub_coin.locking_script = bob->locking_script;
        pub_view.add(op, pub_coin);
        CHECK(scan_anon_coins(pub_view, *bob).empty());
    }
    // --- end-to-end: public coin -> anonymous output -> public spend --------
    {
        ChainState chain(params());
        std::string err;
        CHECK(chain.initialize(err));
        struct Mature {
            Coin coin;
            OutPoint prev;
        };
        std::vector<Mature> mature;
        for (uint32_t h = 1; h <= 120; ++h) {
            Block b;
            CHECK(mine_block(params(), chain, alice->locking_script, {}, timestamp_for(chain, h),
                             0, 1000000, b, err));
            CHECK(accept(chain, b, &err));
            if (h <= 4 && !b.transactions.empty()) {
                const TxOutput& co = b.transactions[0].outputs[0];
                Coin coin;
                coin.value = co.value;
                coin.locking_script = co.locking_script;
                coin.height = h;
                coin.coinbase = true;
                mature.push_back({coin, OutPoint{b.transactions[0].txid(), 0}});
            }
        }
        CHECK(mature.size() == 4);
        const uint32_t height = chain.height() + 1;
        // Alice pays Bob anonymously: output 0 = one-time anon script.
        Bytes anon_script = make_anon_payment_script(bob_curve);
        CHECK(!anon_script.empty());
        Transaction pay;
        pay.version = kTxVersion1;
        pay.chain_id = params().chain_id;
        TxInput in;
        in.previous = mature[0].prev;
        pay.inputs.push_back(in);
        TxOutput out0;
        out0.value = mature[0].coin.value - 2000;
        out0.locking_script = anon_script;
        pay.outputs.push_back(out0);
        TxOutput change;
        change.value = 1000;
        change.locking_script = alice->locking_script;
        pay.outputs.push_back(change);
        CHECK(sign_transaction_input(params(), pay, 0, mature[0].coin, alice->keypair));
        Block b1;
        CHECK(mine_block(params(), chain, alice->locking_script, {pay},
                         timestamp_for(chain, height), 0, 1000000, b1, err));
        CHECK(accept(chain, b1, &err));
        // Bob scans: exactly the anonymous coin, value intact.
        auto bob_coins = scan_anon_coins(chain.utxo(), *bob);
        CHECK(bob_coins.size() == 1);
        CHECK(bob_coins[0].coin.value == out0.value);
        CHECK((bob_coins[0].prev == OutPoint{pay.txid(), 0}));
        CHECK(scan_anon_coins(chain.utxo(), *carol).empty());
        // Bob spends the one-time coin to his normal public script:
        // consensus accepts (one-time pubkey revealed, unlinkable).
        const Coin anon_coin = bob_coins[0].coin;
        KeyPair one_time = keypair_from_ed25519_seed(bob_coins[0].one_time_seed);
        Transaction spend;
        spend.version = kTxVersion1;
        spend.chain_id = params().chain_id;
        TxInput sin;
        sin.previous = bob_coins[0].prev;
        spend.inputs.push_back(sin);
        TxOutput sout;
        sout.value = anon_coin.value - 500;
        sout.locking_script = bob->locking_script;
        spend.outputs.push_back(sout);
        CHECK(sign_transaction_input(params(), spend, 0, anon_coin, one_time));
        CHECK(!spend.inputs[0].public_key.empty()); // one-time key revealed
        Block b2;
        CHECK(mine_block(params(), chain, bob->locking_script, {spend},
                         timestamp_for(chain, height + 1), 0, 1000000, b2, err));
        CHECK(accept(chain, b2, &err));
        // The anonymous coin is gone; Bob now holds it via his public key.
        CHECK(scan_anon_coins(chain.utxo(), *bob).empty());
        const Coin* received = chain.utxo().get(OutPoint{spend.txid(), 0});
        CHECK(received != nullptr);
        CHECK(received->locking_script == bob->locking_script);
        CHECK(received->value == sout.value);
    }
}

static void test_f80_parallel_block_execution() {
    // F80: deterministic parallel block execution must be observationally
    // identical to the sequential reference path for every worker count:
    // same verdict, same post-state UTXO set, same revealed-key index and
    // (via fallback on any parallel failure) the canonical error string.
    // Cases: independent txs, a 4-deep in-block dependency chain, a
    // cross-level pubkey omission (resolves from an earlier level), a
    // same-level pubkey omission (preflight rejects -> sequential
    // fallback), a tampered signature in a chained tx (level failure ->
    // sequential fallback), and a backward-edge block (consumer before
    // producer -> invalid under both paths).
    // Exercise the parallel path on this small block via the env knob
    // (the production default threshold is 64 spends; see validation.cpp).
    set_env_portable("AURELIA_PARALLEL_MIN_TXS", "1");
    ChainState chain(params());
    std::string err;
    CHECK(chain.initialize(err));
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w.has_value());
    struct Mature {
        Coin coin;
        OutPoint prev;
    };
    std::vector<Mature> mature;
    for (uint32_t h = 1; h <= 120; ++h) {
        Block b;
        CHECK(mine_block(params(), chain, w->locking_script, {}, timestamp_for(chain, h), 0,
                         1000000, b, err));
        CHECK(accept(chain, b, &err));
        if (h <= 16 && !b.transactions.empty()) {
            const TxOutput& coinbase_out = b.transactions[0].outputs[0];
            Coin coin;
            coin.value = coinbase_out.value;
            coin.locking_script = coinbase_out.locking_script;
            coin.height = h;
            coin.coinbase = true;
            mature.push_back({coin, OutPoint{b.transactions[0].txid(), 0}});
        }
    }
    CHECK(mature.size() == 16);
    const uint32_t height = chain.height() + 1;
    CoinsView parent_view = chain.utxo();
    std::vector<uint64_t> stamps;
    for (uint32_t h = chain.height(); h > 0 && stamps.size() < 11; --h) {
        const Block* a = chain.ancestor_at_height(h);
        if (a) stamps.push_back(a->header.timestamp);
    }
    std::sort(stamps.begin(), stamps.end());
    const uint64_t mtp = stamps.empty() ? 0 : stamps[stamps.size() / 2];

    auto same_coins = [](const CoinsView& a, const CoinsView& b) {
        if (a.size() != b.size()) return false;
        for (const auto& [op, c] : a.coins()) {
            const Coin* d = b.get(op);
            if (!d || d->value != c.value || d->locking_script != c.locking_script ||
                d->height != c.height || d->coinbase != c.coinbase)
                return false;
        }
        return true;
    };
    auto validate_workers = [&](const Block& blk, int workers, CoinsView& post,
                                RevealedKeys& post_r, std::string& verr) {
        set_validation_workers_override(workers);
        RevealedKeys parent_r;
        return validate_block(params(), blk, parent_view, height, mtp, 0, verr, &post, &parent_r,
                              &post_r);
    };

    // 8 independent spends + chain of 4 (last one omits its pubkey; the
    // wallet key was revealed by the chain's earlier levels).
    std::vector<Transaction> spends;
    for (size_t i = 0; i < 8; ++i) {
        spends.push_back(make_transfer(params(), mature[i].coin, mature[i].prev,
                                       w->locking_script, mature[i].coin.value - 1000,
                                       w->keypair));
    }
    std::vector<Transaction> chain_txs;
    {
        Coin cur = mature[8].coin;
        OutPoint prev = mature[8].prev;
        for (int i = 0; i < 4; ++i) {
            const uint64_t amount = cur.value - 1000;
            Transaction tx = make_transfer(params(), cur, prev, w->locking_script, amount,
                                           w->keypair);
            if (i == 3) tx.inputs[0].public_key.clear(); // F70 omission, cross-level
            chain_txs.push_back(tx);
            cur.value = amount;
            cur.height = height;
            cur.coinbase = false;
            prev = OutPoint{tx.txid(), 0};
        }
    }
    spends.insert(spends.end(), chain_txs.begin(), chain_txs.end());
    Block block;
    CHECK(mine_block(params(), chain, w->locking_script, spends, timestamp_for(chain, height), 0,
                     1000000, block, err));
    CHECK(block.transactions.size() == spends.size() + 1);

    CoinsView ref_post;
    RevealedKeys ref_revealed;
    std::string verr;
    CHECK(validate_workers(block, 1, ref_post, ref_revealed, verr));
    CHECK(!ref_revealed.empty());
    for (int workers : {2, 4, 8}) {
        CoinsView post;
        RevealedKeys post_r;
        CHECK(validate_workers(block, workers, post, post_r, verr));
        CHECK(same_coins(post, ref_post));
        CHECK(post_r == ref_revealed);
    }

    // Tampered signature in chained tx #3 (block index 11): parallel level
    // fails, sequential fallback must produce the identical error.
    Block tampered = block;
    const size_t tamper_idx = 11;
    CHECK(tamper_idx < tampered.transactions.size());
    CHECK(!tampered.transactions[tamper_idx].inputs[0].signature.empty());
    tampered.transactions[tamper_idx].inputs[0].signature[3] ^= 0xff;
    CoinsView post1;
    RevealedKeys post_r1;
    std::string err1;
    CoinsView post4;
    RevealedKeys post_r4;
    std::string err4;
    CHECK(!validate_workers(tampered, 1, post1, post_r1, err1));
    CHECK(!validate_workers(tampered, 4, post4, post_r4, err4));
    CHECK(err1 == err4);
    CHECK(err1.find("signature verification failed") != std::string::npos);

    // Same-level omission: second independent tx omits the wallet pubkey
    // revealed only by the first tx of the same level. Preflight cannot
    // resolve it from parent/earlier levels, so the parallel path must
    // fall back and still accept exactly as sequentially.
    std::vector<Transaction> level_spends;
    for (size_t i = 0; i < 12; ++i) {
        Transaction tx = make_transfer(params(), mature[i].coin, mature[i].prev,
                                       w->locking_script, mature[i].coin.value - 1000,
                                       w->keypair);
        if (i == 1) tx.inputs[0].public_key.clear();
        level_spends.push_back(tx);
    }
    Block level_block;
    CHECK(mine_block(params(), chain, w->locking_script, level_spends,
                     timestamp_for(chain, height), 0, 1000000, level_block, err));
    CoinsView lpost1;
    RevealedKeys lr1;
    CoinsView lpost4;
    RevealedKeys lr4;
    CHECK(validate_workers(level_block, 1, lpost1, lr1, verr));
    CHECK(validate_workers(level_block, 4, lpost4, lr4, verr));
    CHECK(same_coins(lpost4, lpost1));
    CHECK(lr4 == lr1);

    // Backward edge: consumer placed before its producer in block order.
    std::vector<Transaction> bad_spends;
    bad_spends.push_back(chain_txs[1]);
    bad_spends.push_back(chain_txs[0]);
    bad_spends.insert(bad_spends.end(), spends.begin(), spends.begin() + 8);
    bad_spends.insert(bad_spends.end(), chain_txs.begin() + 2, chain_txs.end());
    Block bad_block;
    CHECK(mine_block(params(), chain, w->locking_script, bad_spends,
                     timestamp_for(chain, height), 0, 1000000, bad_block, err));
    CoinsView bpost;
    RevealedKeys br;
    std::string berr1;
    std::string berr4;
    CHECK(!validate_workers(bad_block, 1, bpost, br, berr1));
    CHECK(!validate_workers(bad_block, 4, bpost, br, berr4));
    CHECK(berr1 == berr4);

    set_validation_workers_override(-1);
    set_env_portable("AURELIA_PARALLEL_MIN_TXS", nullptr);
}

static void test_network_storage_stamp() {
    // F50: a storage database stamped with one network's chain_id must be
    // refused by a node configured for another network, and accepted again
    // by the owning network (restart keeps network identity).
    const char* path = "build/test_netstamp.aub";
    { std::error_code ec; std::filesystem::remove_all(path, ec); }
    {
        NodeContext node(regtest_params());
        std::string err;
        CHECK(node.initialize_with_storage(path, err));
    }
    {
        NodeContext node(testnet_params());
        std::string err;
        CHECK(!node.initialize_with_storage(path, err));
        CHECK(err.find("network mismatch") != std::string::npos);
    }
    {
        NodeContext node(mainnet_params());
        std::string err;
        CHECK(!node.initialize_with_storage(path, err));
        CHECK(err.find("network mismatch") != std::string::npos);
    }
    {
        NodeContext node(regtest_params());
        std::string err;
        CHECK(node.initialize_with_storage(path, err));
    }
    { std::error_code ec; std::filesystem::remove_all(path, ec); }
    // A fresh database is stamped for the network that creates it.
    {
        NodeContext node(testnet_params());
        std::string err;
        CHECK(node.initialize_with_storage(path, err));
    }
    {
        NodeContext node(regtest_params());
        std::string err;
        CHECK(!node.initialize_with_storage(path, err));
        CHECK(err.find("network mismatch") != std::string::npos);
    }
    { std::error_code ec; std::filesystem::remove_all(path, ec); }
}

static void test_storage() {
    const char* path = "build/test_chain_storage.aub";
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(w.has_value());
    Hash512 expected_tip{};
    Hash256 first_coinbase_txid{};
    std::vector<Hash512> block_hashes;
    {
        NodeContext node(params());
        std::string err;
        CHECK(node.initialize_with_storage(path, err));
        for (int i = 0; i < 3; ++i) {
            Block block;
            CHECK(mine_block(params(), node.chain(), w->locking_script, {},
                             timestamp_for(node.chain(), node.chain().height() + 1), 0, 1000000,
                             block, err));
            CHECK(node.accept_block_persist(block, kNow, err));
            if (i == 0 && !block.transactions.empty()) {
                first_coinbase_txid = block.transactions[0].txid();
            }
            block_hashes.push_back(block.header.hash());
        }
        expected_tip = node.chain().tip_hash();
        CHECK(node.chain().height() == 3);
    }
    {
        NodeContext node(params());
        std::string err;
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 3);
        CHECK(node.chain().tip_hash() == expected_tip);
        CHECK(node.chain().utxo().size() == 3);
        {
            Transaction found_tx;
            uint32_t found_height = 0;
            CHECK(node.find_transaction(first_coinbase_txid, found_tx, found_height, err));
            CHECK(found_height == 1);
            CHECK(found_tx.txid() == first_coinbase_txid);
        }
        {
            auto hist = node.transactions_for_script(w->locking_script, 10);
            CHECK(hist.size() == 3);
            if (hist.size() == 3) {
                CHECK(hist[0].first == 1);
                CHECK(hist[2].first == 3);
            }
        }
        {
            Block by_height;
            std::string herr;
            CHECK(node.load_block_by_height(2, by_height, herr));
            CHECK(by_height.header.hash() == block_hashes[1]);
        }
        {
            Block by_height;
            std::string herr;
            CHECK(node.load_block_by_height(2, by_height, herr));
            CHECK(by_height.header.hash() == block_hashes[1]);
        }
        CHECK(!node.prune_below_height(3, err)); // no snapshot yet
        CHECK(node.snapshot_tip(err));
        CHECK(!node.prune_below_height(4, err)); // above snapshot height
    }
    set_env_portable("AURELIA_VERIFY_SNAPSHOT", "1");
    {
        NodeContext node(params());
        std::string err;
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 3);
        CHECK(node.chain().tip_hash() == expected_tip);
        set_env_portable("AURELIA_VERIFY_SNAPSHOT", nullptr);
        CHECK(node.prune_below_height(3, err)); // prune bodies of chain heights 1-2
    }
    {
        NodeContext node(params());
        std::string err;
        CHECK(node.initialize_with_storage(path, err));
        CHECK(node.chain().height() == 3);
        CHECK(node.chain().tip_hash() == expected_tip);
        CHECK(node.chain().utxo().size() == 3);
        {
            Block by_height;
            std::string herr;
            CHECK(node.load_block_by_height(3, by_height, herr));
            CHECK(by_height.header.hash() == block_hashes[2]);
            CHECK(!node.load_block_by_height(1, by_height, herr)); // pruned body
        }
    }
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
}

static void test_utxo_digest_and_snapshot_guard() {
    // UTXO digest: canonical (insertion-order independent) and sensitive to
    // every field (value, script, height, coinbase flag).
    CoinsView a, b;
    OutPoint op1;
    op1.txid.fill(0x11);
    op1.index = 0;
    OutPoint op2;
    op2.txid.fill(0x22);
    op2.index = 1;
    Coin c1;
    c1.value = 500;
    c1.locking_script = Bytes{1, 2, 3};
    c1.height = 7;
    c1.coinbase = true;
    Coin c2;
    c2.value = 900;
    c2.locking_script = Bytes{9};
    c2.height = 8;
    c2.coinbase = false;
    a.add(op1, c1);
    a.add(op2, c2);
    b.add(op2, c2);
    b.add(op1, c1);
    CHECK(utxo_digest_hex(a) == utxo_digest_hex(b));
    CHECK(utxo_digest_hex(a).size() == 64);
    CHECK(utxo_digest_hex(CoinsView()) != utxo_digest_hex(a));
    { Coin m = c1; m.value = 501; CoinsView v; v.add(op1, m); v.add(op2, c2); CHECK(utxo_digest_hex(v) != utxo_digest_hex(a)); }
    { Coin m = c1; m.locking_script = Bytes{1, 2, 4}; CoinsView v; v.add(op1, m); v.add(op2, c2); CHECK(utxo_digest_hex(v) != utxo_digest_hex(a)); }
    { Coin m = c1; m.height = 8; CoinsView v; v.add(op1, m); v.add(op2, c2); CHECK(utxo_digest_hex(v) != utxo_digest_hex(a)); }
    { Coin m = c1; m.coinbase = false; CoinsView v; v.add(op1, m); v.add(op2, c2); CHECK(utxo_digest_hex(v) != utxo_digest_hex(a)); }
    { CoinsView v; v.add(op2, c2); OutPoint op1b = op1; op1b.index = 2; v.add(op1b, c1); CHECK(utxo_digest_hex(v) != utxo_digest_hex(a)); }

    // Snapshot disk-space guard: with an impossible free-space requirement
    // the store must fail cleanly (clear error, previous snapshot intact);
    // with the requirement lifted it succeeds and round-trips the UTXO set.
    const char* path = "build/test_snapguard.aub";
    { std::error_code ec; std::filesystem::remove_all(path, ec); }
    {
        BlockStorage st;
        std::string err;
        CHECK(st.open(path, true, err, params().chain_id));
        Block blk;
        blk.header.version = kBlockVersion1;
        blk.header.previous_hash.fill(1);
        blk.header.timestamp = 1000;
        blk.header.target = regtest_params().pow_limit;
        blk.header.nonce = 1;
        blk.header.tx_count = 0;
        CHECK(st.append_block(blk, err));
        BlockHeader hdr;
        BigUInt work(1);
        CHECK(st.store_utxo_snapshot(0, hdr, work, a, RevealedKeys{}, err));
        set_env_portable("AURELIA_SNAPSHOT_MIN_FREE_BYTES", "999999999999999999");
        CHECK(!st.store_utxo_snapshot(0, hdr, work, a, RevealedKeys{}, err));
        CHECK(err.find("disk space") != std::string::npos);
        set_env_portable("AURELIA_SNAPSHOT_MIN_FREE_BYTES", nullptr);
        // Previous snapshot still loads after the refused store.
        uint64_t idx = 0;
        BlockHeader h2;
        BigUInt w2;
        CoinsView loaded;
        std::string lerr;
        RevealedKeys snap_revealed_tmp;
        CHECK(st.load_utxo_snapshot(idx, h2, w2, loaded, snap_revealed_tmp, lerr));
        CHECK(utxo_digest_hex(loaded) == utxo_digest_hex(a));
        CHECK(st.store_utxo_snapshot(0, hdr, work, a, RevealedKeys{}, err));
        st.close();
    }
    { std::error_code ec; std::filesystem::remove_all(path, ec); }
}

static void test_storage_corruption() {
    // LevelDB replaces the old append-only file: appends are atomic write
    // batches recovered through the WAL, so torn-tail/checksum cases of the
    // file format no longer apply. The guarantees to verify instead are that
    // everything appended before close() survives a reopen (crash recovery),
    // and that appends after reopen continue the sequence.
    const char* path = "build/test_corrupt.aub";
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    auto make_block = [](uint32_t height) {
        Block b;
        b.header.version = kBlockVersion1;
        b.header.previous_hash.fill(static_cast<uint8_t>(height));
        b.header.merkle_root.fill(0);
        b.header.timestamp = 1000 + height;
        b.header.target = regtest_params().pow_limit;
        b.header.nonce = height;
        b.header.tx_count = 0;
        return b;
    };
    {
        BlockStorage st;
        std::string err;
        CHECK(st.open(path, true, err, params().chain_id));
        {
            OutPoint spent_op;
            spent_op.txid.fill(0xab);
            spent_op.index = 3;
            Coin spent_coin;
            spent_coin.value = 12345;
            spent_coin.locking_script = {0x01, 0x02, 0x03};
            spent_coin.height = 7;
            spent_coin.coinbase = true;
            CHECK(st.append_block_with_undo(make_block(1), {{spent_op, spent_coin}}, err));
        }
        for (uint32_t i = 2; i <= 3; ++i) CHECK(st.append_block(make_block(i), err));
        st.close();
    }
    {
        BlockStorage st;
        std::string err;
        CHECK(st.open_read(path));
        auto blocks = st.read_all(err);
        CHECK(err.empty());
        CHECK(blocks.size() == 3);
        if (blocks.size() == 3) {
            CHECK(blocks[0].header.nonce == 1);
            CHECK(blocks[2].header.nonce == 3);
        }
        std::vector<std::pair<OutPoint, Coin>> undo;
        CHECK(st.read_undo_at(0, undo, err));
        CHECK(undo.size() == 1);
        if (undo.size() == 1) {
            CHECK(undo[0].first.index == 3);
            CHECK(undo[0].second.value == 12345);
            CHECK(undo[0].second.coinbase);
            CHECK(undo[0].second.height == 7);
        }
        CHECK(st.read_undo_at(1, undo, err));
        CHECK(undo.empty());
    }
    // Appending after a reopen continues the stored sequence.
    {
        BlockStorage st;
        std::string err;
        CHECK(st.open(path, true, err, params().chain_id));
        CHECK(st.append_block(make_block(4), err));
        st.close();
    }
    {
        BlockStorage st;
        std::string err;
        CHECK(st.open_read(path));
        auto blocks = st.read_all(err);
        CHECK(blocks.size() == 4);
        if (blocks.size() == 4) CHECK(blocks[3].header.nonce == 4);
    }
    // Snapshot corruption: flipping a byte in the stored snapshot value must
    // be detected by the trailing SHA3-256 checksum on load.
    {
        BlockStorage st;
        std::string err;
        CHECK(st.open(path, true, err, params().chain_id));
        BlockHeader hdr;
        hdr.version = 1;
        hdr.tx_count = 0;
        CoinsView empty_view;
        CHECK(st.store_utxo_snapshot(3, hdr, BigUInt(42), empty_view, RevealedKeys{}, err));
        st.close();
        leveldb::DB* raw_db = nullptr;
        leveldb::Options raw_opts;
        raw_opts.create_if_missing = false;
        CHECK(leveldb::DB::Open(raw_opts, path, &raw_db).ok());
        std::string v;
        CHECK(raw_db->Get(leveldb::ReadOptions(), "s", &v).ok());
        CHECK(v.size() > 40);
        v[v.size() / 2] ^= 0xff;
        CHECK(raw_db->Put(leveldb::WriteOptions(), "s", v).ok());
        delete raw_db;
        BlockStorage rd;
        CHECK(rd.open_read(path));
        uint64_t idx = 0;
        BlockHeader lh;
        BigUInt lw;
        CoinsView lu;
        RevealedKeys snap_revealed_tmp;
        CHECK(!rd.load_utxo_snapshot(idx, lh, lw, lu, snap_revealed_tmp, err));
        CHECK(err.find("checksum") != std::string::npos);
        rd.close();
    }
    // Snapshot corruption variants with a recomputed valid checksum, so the
    // version/decompression guards themselves are exercised (not just the
    // checksum): truncation, unsupported version, garbage compressed body.
    {
        auto corrupt_snapshot = [&](const std::function<void(std::string&)>& mutate) {
            BlockStorage st;
            std::string err;
            CHECK(st.open(path, true, err, params().chain_id));
            BlockHeader hdr;
            hdr.version = 1;
            hdr.tx_count = 0;
            CoinsView empty_view;
            CHECK(st.store_utxo_snapshot(3, hdr, BigUInt(42), empty_view, RevealedKeys{}, err));
            st.close();
            leveldb::DB* raw_db = nullptr;
            leveldb::Options raw_opts;
            raw_opts.create_if_missing = false;
            CHECK(leveldb::DB::Open(raw_opts, path, &raw_db).ok());
            std::string v;
            CHECK(raw_db->Get(leveldb::ReadOptions(), "s", &v).ok());
            std::string body(v.begin(), v.end() - 32);
            mutate(body);
            const Bytes body_bytes(body.begin(), body.end());
            const Hash256 sum = sha3_256(body_bytes);
            body.append(reinterpret_cast<const char*>(sum.data()), sum.size());
            CHECK(raw_db->Put(leveldb::WriteOptions(), "s", body).ok());
            delete raw_db;
            BlockStorage rd;
            CHECK(rd.open_read(path));
            uint64_t idx = 0;
            BlockHeader lh;
            BigUInt lw;
            CoinsView lu;
            RevealedKeys snap_revealed_tmp;
            CHECK(!rd.load_utxo_snapshot(idx, lh, lw, lu, snap_revealed_tmp, err));
            rd.close();
            return err;
        };
        const std::string e_trunc =
            corrupt_snapshot([](std::string& b) { b.resize(b.size() / 2); });
        CHECK(!e_trunc.empty());
        const std::string e_ver = corrupt_snapshot([](std::string& b) { b[8] = 99; });
        CHECK(e_ver.find("version") != std::string::npos);
        const std::string e_comp = corrupt_snapshot([](std::string& b) {
            b.assign("AURSNAP2", 8);
            b.push_back('\x02');
            b.append(7, '\0');
            b.append(64, '\xff');
        });
        CHECK(e_comp.find("decompression") != std::string::npos);
    }
    // Legacy v1 snapshot (pre-LZSS format) still loads (migration path).
    {
        BlockStorage st;
        std::string err;
        CHECK(st.open(path, true, err, params().chain_id));
        BlockHeader hdr;
        hdr.version = 1;
        hdr.tx_count = 0;
        OutPoint op;
        op.txid.fill(0x7e);
        op.index = 2;
        Coin coin;
        coin.value = 777;
        coin.locking_script = {0x01, 0x02};
        coin.height = 3;
        coin.coinbase = false;
        Writer w;
        w.u64(1); // legacy v1 format version
        w.u64(3); // height index (within the stored block count)
        Bytes hb = hdr.serialize();
        w.compact_size(hb.size());
        w.bytes(hb);
        Bytes wb = BigUInt(42).to_bytes_be(0);
        w.compact_size(wb.size());
        w.bytes(wb);
        w.compact_size(1);
        w.bytes(op.txid);
        w.u32(op.index);
        w.u64(coin.value);
        w.compact_size(coin.locking_script.size());
        w.bytes(coin.locking_script);
        w.u32(coin.height);
        w.u8(0);
        Bytes payload = w.take();
        const Hash256 sum = sha3_256(payload);
        payload.insert(payload.end(), sum.begin(), sum.end());
        st.close();
        leveldb::DB* raw_db = nullptr;
        leveldb::Options raw_opts;
        raw_opts.create_if_missing = false;
        CHECK(leveldb::DB::Open(raw_opts, path, &raw_db).ok());
        CHECK(raw_db->Put(leveldb::WriteOptions(), "s",
                          std::string(reinterpret_cast<const char*>(payload.data()),
                                      payload.size()))
                  .ok());
        delete raw_db;
        BlockStorage rd;
        CHECK(rd.open_read(path));
        uint64_t idx = 0;
        BlockHeader lh;
        BigUInt lw;
        CoinsView lu;
        RevealedKeys snap_revealed_tmp;
        CHECK(rd.load_utxo_snapshot(idx, lh, lw, lu, snap_revealed_tmp, err));
        CHECK(idx == 3);
        CHECK(lu.size() == 1);
        rd.close();
    }
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
}

static void test_mainnet_rejects_legacy() {
    ChainState reg = ChainState(regtest_params());
    std::string err;
    CHECK(reg.initialize(err));
    auto w = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(mine_and_accept(reg, w->locking_script));
    for (uint32_t h = reg.height() + 1; h <= regtest_params().coinbase_maturity_blocks + 1; ++h) {
        CHECK(mine_and_accept(reg, w->locking_script));
    }
    const Coin* coin = nullptr;
    OutPoint prev;
    for (const auto& [op, c] : reg.utxo().coins()) {
        if (c.locking_script == w->locking_script && c.coinbase) { coin = &c; prev = op; break; }
    }
    CHECK(coin != nullptr);
    Transaction tx = make_transfer(regtest_params(), *coin, prev, w->locking_script, coin->value - 1, w->keypair);
    std::string verr;
    CHECK(!validate_transaction(mainnet_params(), tx, reg.utxo(), reg.height() + 1, verr));
}

static void test_mainnet_ml_dsa_transaction() {
    // Mainnet params forbid Ed25519-legacy but must accept ML-DSA signatures.
    const ConsensusParams& main = mainnet_params();
    auto kp = signature_generate_keypair(SignatureAlgorithm::kMlDsa65);
    CHECK(kp.has_value());
    Bytes locking = make_p2sig_locking_script(SignatureAlgorithm::kMlDsa65, kp->public_key);
    CoinsView view;
    Coin coin;
    coin.value = 1000000;
    coin.locking_script = locking;
    coin.height = 0;
    coin.coinbase = true;
    OutPoint prev;
    prev.txid.fill(0x77);
    prev.index = 0;
    view.add(prev, coin);

    Transaction tx;
    tx.version = kTxVersion1;
    tx.chain_id = main.chain_id;
    TxInput in;
    in.previous = prev;
    in.sequence = 0;
    tx.inputs.push_back(in);
    TxOutput out;
    out.value = 400000;
    out.locking_script = make_p2sig_locking_script(SignatureAlgorithm::kMlDsa65, kp->public_key);
    tx.outputs.push_back(out);
    TxOutput change;
    change.value = 599900;
    change.locking_script = locking;
    tx.outputs.push_back(change);
    CHECK(sign_transaction_input(main, tx, 0, coin, *kp));
    std::string err;
    CHECK(validate_transaction(main, tx, view, 200, err));

    // An Ed25519-legacy signature must be rejected by mainnet consensus.
    auto legacy = create_wallet_key(SignatureAlgorithm::kEd25519Legacy);
    CHECK(legacy.has_value());
    Bytes legacy_locking = make_p2sig_locking_script(SignatureAlgorithm::kEd25519Legacy,
                                                     legacy->keypair.public_key);
    CoinsView legacy_view;
    Coin legacy_coin;
    legacy_coin.value = 500000;
    legacy_coin.locking_script = legacy_locking;
    legacy_coin.height = 0;
    legacy_coin.coinbase = false;
    OutPoint legacy_prev;
    legacy_prev.txid.fill(0x88);
    legacy_prev.index = 1;
    legacy_view.add(legacy_prev, legacy_coin);
    Transaction legacy_tx;
    legacy_tx.version = kTxVersion1;
    legacy_tx.chain_id = main.chain_id;
    TxInput legacy_in;
    legacy_in.previous = legacy_prev;
    legacy_tx.inputs.push_back(legacy_in);
    TxOutput legacy_out;
    legacy_out.value = 499000;
    legacy_out.locking_script = legacy_locking;
    legacy_tx.outputs.push_back(legacy_out);
    CHECK(sign_transaction_input(main, legacy_tx, 0, legacy_coin, legacy->keypair));
    std::string legacy_err;
    CHECK(!validate_transaction(main, legacy_tx, legacy_view, 200, legacy_err));
}

static void test_ml_dsa_wallet_store() {
    const char* path = "build/test_wallet_mldsa.dat";
    std::remove(path);
    auto key = create_wallet_key(SignatureAlgorithm::kMlDsa65);
    CHECK(key.has_value());
    CHECK(key->address.size() == 80);
    SignatureAlgorithm alg = SignatureAlgorithm::kNone;
    Bytes commitment;
    CHECK(decode_address(key->address, alg, commitment));
    CHECK(alg == SignatureAlgorithm::kMlDsa65);
    std::string err;
    CHECK(save_wallet_encrypted(*key, path, "post-quantum pass", err));
    WalletKey loaded;
    CHECK(load_wallet_encrypted(path, "post-quantum pass", loaded, err));
    CHECK(loaded.algorithm == SignatureAlgorithm::kMlDsa65);
    CHECK(loaded.keypair.public_key == key->keypair.public_key);
    CHECK(loaded.keypair.secret_key == key->keypair.secret_key);
    CHECK(loaded.locking_script == key->locking_script);
    CHECK(!load_wallet_encrypted(path, "wrong", loaded, err));
    std::remove(path);
}

int main() {
    ensure_crypto_init();
    test_serialization();
    test_merkle();
    test_wallet_address();
    test_biguint();
    test_subsidy();
    test_pow_target();
    test_chain_mine();
    test_spend_after_maturity();
    test_invalid_blocks();
    test_ml_dsa();
    test_slh_dsa();
    test_signature_tamper();
    test_mempool_conflict();
    test_mempool_expiry();
    test_orphan_block();
    test_orphan_persist();
    test_duplicate_inputs();
    test_reorg();
    test_expected_target_enforcement();
    test_fastpath_equivalence();
    test_differential_randomized();
    test_asert_prototype();
    test_mempool_fee_stats();
    test_f69_pq_capacity();
    test_f70_revealed_keys();
    test_f71_gpu_miner();
    test_f81_pool_shares();
    test_f81_sync_scheduler();
    test_f72_fee_market();
    test_f73_iblt();
    test_tx_orphan_pool();
    test_package_mining_selection();
    test_mempool_rbf();
    test_selfish_mining_model();
    test_persist_prune_restart();
    test_historical_compat_boundaries();
    test_reorg_across_boundary();
    test_snapshot_anchor_fallback();
    test_restart_mid_reorg();
    test_deep_reorg();
    test_wallet_store();
    test_wallet_encrypted();
    test_net_protocol();
    test_peer_auth_helpers();
    test_rpc_plain_refused();
    test_difficulty_vectors();
    test_consensus_edges();
    test_parallel_block_validation();
    test_f80_parallel_block_execution();
    test_f82_anon_transactions();
    test_f83_confidential_transactions();
    test_f84_ring_signatures();
    test_f85_doctor_and_revalidate();
    test_f86_manifest_self_repair();
    test_utxo_accumulator();
    test_sparse_merkle();
    test_snapshot_manifest();
    test_snapshot_manifest_startup_gate();
    test_accumulator_persistence();
    test_accumulator_spent_rebuild();
    test_mempool_reorg_restore();
    test_rollback_and_forget();
    test_network_storage_stamp();
    test_storage();
    test_storage_corruption();
    test_utxo_digest_and_snapshot_guard();
    test_mainnet_rejects_legacy();
    test_mainnet_ml_dsa_transaction();
    test_ml_dsa_wallet_store();
    std::cout << "checks=" << checks << " failures=" << failures << "\n";
    if (failures == 0) std::cout << "ALL TESTS PASS\n";
    return failures == 0 ? 0 : 1;
}
