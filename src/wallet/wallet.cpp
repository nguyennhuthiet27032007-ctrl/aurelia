#include "wallet/wallet.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>

#include "consensus/validation.h"
#include "crypto/hash.h"
#include "crypto/ct.h"
#include "crypto/ring.h"
#include "script/script.h"

#include <sodium.h>

namespace aurelia {

static Bytes address_payload(SignatureAlgorithm alg, const Bytes& public_key) {
    Bytes commitment = public_key_commitment(alg, public_key, kScriptCommitmentLen);
    Writer w;
    w.u16(static_cast<uint16_t>(alg));
    w.bytes(commitment);
    return w.take();
}

std::string encode_address(SignatureAlgorithm alg, const Bytes& public_key,
                           const std::string& prefix) {
    Bytes payload = address_payload(alg, public_key);
    Hash256 checksum_hash = sha3_256(payload);
    std::string out = prefix;
    char buf[5];
    std::snprintf(buf, sizeof(buf), "%04x", static_cast<unsigned>(static_cast<uint16_t>(alg)));
    out += buf;
    out += hex_encode(payload.data() + 2, payload.size() - 2);
    out += hex_encode(checksum_hash.data(), 4);
    return out;
}

std::string encode_address(SignatureAlgorithm alg, const Bytes& public_key) {
    return encode_address(alg, public_key, "aur1");
}

bool decode_address(const std::string& address, SignatureAlgorithm& alg, Bytes& public_key_hash,
                    const std::string& expected_prefix) {
    if (expected_prefix.size() != 4) return false;
    if (address.size() != 4 + 4 + 64 + 8 || address.substr(0, 4) != expected_prefix) return false;
    uint16_t alg_u16 = 0;
    try {
        size_t pos = 0;
        unsigned long v = std::stoul(address.substr(4, 4), &pos, 16);
        // Require the whole 4-char field to be hex digits; stoul would
        // otherwise silently accept a numeric prefix of a malformed field.
        if (pos != 4 || v > 0xffffUL) return false;
        alg_u16 = static_cast<uint16_t>(v);
    } catch (...) {
        return false;
    }
    if (alg_u16 == static_cast<uint16_t>(SignatureAlgorithm::kNone)) return false;
    Bytes commitment = hex_decode(address.substr(8, 64));
    if (commitment.size() != kScriptCommitmentLen) return false;
    Bytes checksum = hex_decode(address.substr(72, 8));
    if (checksum.size() != 4) return false;
    Writer w;
    w.u16(alg_u16);
    w.bytes(commitment);
    Hash256 expected_hash = sha3_256(w.take());
    if (!std::equal(checksum.begin(), checksum.end(), expected_hash.begin())) return false;
    alg = static_cast<SignatureAlgorithm>(alg_u16);
    public_key_hash = commitment;
    return signature_algorithm_known(alg);
}

bool decode_address(const std::string& address, SignatureAlgorithm& alg, Bytes& public_key_hash) {
    return decode_address(address, alg, public_key_hash, "aur1");
}

std::optional<WalletKey> create_wallet_key(SignatureAlgorithm alg,
                                           const std::string& address_prefix) {
    auto kp = signature_generate_keypair(alg);
    if (!kp) return std::nullopt;
    WalletKey key;
    key.algorithm = alg;
    key.keypair = *kp;
    key.locking_script = locking_script_for_key(key);
    key.address = encode_address(alg, key.keypair.public_key, address_prefix);
    return key;
}

std::optional<WalletKey> create_wallet_key(SignatureAlgorithm alg) {
    return create_wallet_key(alg, "aur1");
}

Bytes locking_script_for_key(const WalletKey& key) {
    return make_p2sig_locking_script(key.algorithm, key.keypair.public_key);
}

// --- F82 anonymous (one-time) payments -------------------------------------

std::string anon_address_prefix_for(const std::string& network_prefix) {
    if (network_prefix.size() != 4) return {};
    return "an" + network_prefix.substr(2); // aur1 -> anr1, aut1 -> ant1
}

static Hash256 anon_address_checksum(const Bytes& curve_pub32) {
    Bytes msg;
    const char* domain = "AUR-ANON-v1";
    msg.insert(msg.end(), domain, domain + 11);
    msg.insert(msg.end(), curve_pub32.begin(), curve_pub32.end());
    return sha3_256(msg);
}

std::string encode_anon_address(const Bytes& curve25519_pub, const std::string& network_prefix) {
    if (curve25519_pub.size() != 32) return {};
    const std::string prefix = anon_address_prefix_for(network_prefix);
    if (prefix.empty()) return {};
    Hash256 sum = anon_address_checksum(curve25519_pub);
    return prefix + "ffff" + hex_encode(curve25519_pub) + hex_encode(sum.data(), 4);
}

bool decode_anon_address(const std::string& address, const std::string& network_prefix,
                         Bytes& out_curve25519_pub) {
    const std::string prefix = anon_address_prefix_for(network_prefix);
    if (prefix.empty() || address.size() != 4 + 4 + 64 + 8) return false;
    if (address.substr(0, 4) != prefix || address.substr(4, 4) != "ffff") return false;
    Bytes pub = hex_decode(address.substr(8, 64));
    if (pub.size() != 32) return false;
    Bytes checksum = hex_decode(address.substr(72, 8));
    if (checksum.size() != 4) return false;
    Hash256 expected = anon_address_checksum(pub);
    if (!std::equal(checksum.begin(), checksum.end(), expected.begin())) return false;
    out_curve25519_pub = std::move(pub);
    return true;
}

bool wallet_curve25519_pubkey(const WalletKey& wallet, Bytes& out_pub32) {
    if (wallet.algorithm != SignatureAlgorithm::kEd25519Legacy ||
        wallet.keypair.public_key.size() != 32) {
        return false;
    }
    out_pub32.resize(32);
    return crypto_sign_ed25519_pk_to_curve25519(out_pub32.data(),
                                                wallet.keypair.public_key.data()) == 0;
}

bool wallet_curve25519_secretkey(const WalletKey& wallet, Bytes& out_sk32) {
    if (wallet.algorithm != SignatureAlgorithm::kEd25519Legacy ||
        wallet.keypair.secret_key.size() != crypto_sign_ed25519_SECRETKEYBYTES) {
        return false;
    }
    out_sk32.resize(32);
    return crypto_sign_ed25519_sk_to_curve25519(out_sk32.data(),
                                                wallet.keypair.secret_key.data()) == 0;
}

KeyPair keypair_from_ed25519_seed(const Bytes& seed32) {
    KeyPair kp;
    if (seed32.size() != 32) return kp;
    unsigned char pk[32];
    unsigned char sk[crypto_sign_ed25519_SECRETKEYBYTES];
    if (crypto_sign_ed25519_seed_keypair(pk, sk, seed32.data()) != 0) return kp;
    kp.algorithm = SignatureAlgorithm::kEd25519Legacy;
    kp.public_key.assign(pk, pk + 32);
    kp.secret_key.assign(sk, sk + crypto_sign_ed25519_SECRETKEYBYTES);
    return kp;
}

Bytes make_anon_payment_script(const Bytes& recipient_curve25519_pub32) {
    if (recipient_curve25519_pub32.size() != crypto_box_PUBLICKEYBYTES) return {};
    unsigned char seed[32];
    randombytes_buf(seed, sizeof(seed));
    KeyPair one_time = keypair_from_ed25519_seed(Bytes(seed, seed + 32));
    if (one_time.algorithm == SignatureAlgorithm::kNone) return {};
    Bytes sealed(crypto_box_sealbytes() + 32, 0);
    if (crypto_box_seal(sealed.data(), seed, 32, recipient_curve25519_pub32.data()) != 0) {
        return {};
    }
    Bytes commitment =
        public_key_commitment(SignatureAlgorithm::kEd25519Legacy, one_time.public_key,
                              kScriptCommitmentLen);
    return make_anon_locking_script(SignatureAlgorithm::kEd25519Legacy, commitment, sealed);
}

Bytes make_ct_payment_script(const Bytes& recipient_curve25519_pub32, uint64_t value,
                             Bytes* blinding_out) {
    if (recipient_curve25519_pub32.size() != crypto_box_PUBLICKEYBYTES) return {};
    unsigned char seed[32];
    randombytes_buf(seed, sizeof(seed));
    KeyPair one_time = keypair_from_ed25519_seed(Bytes(seed, seed + 32));
    if (one_time.algorithm == SignatureAlgorithm::kNone) return {};
    Bytes blinding = ct_random_scalar();
    if (blinding.size() != kCtScalarSize) return {};
    Bytes value_commitment;
    Bytes proof;
    if (!ct_create_range_proof(value, blinding, value_commitment, proof)) return {};
    // Sealed message: seed(32) || value u64le || blinding(32) = 72 bytes.
    Bytes msg;
    msg.insert(msg.end(), seed, seed + 32);
    for (int i = 0; i < 8; ++i) msg.push_back(static_cast<uint8_t>(value >> (8 * i)));
    msg.insert(msg.end(), blinding.begin(), blinding.end());
    Bytes sealed(crypto_box_sealbytes() + msg.size(), 0);
    if (crypto_box_seal(sealed.data(), msg.data(), msg.size(),
                        recipient_curve25519_pub32.data()) != 0) {
        return {};
    }
    // F84: every new CT payment is ring-capable (v4): append the ring
    // public key derived from the same one-time seed.
    Bytes ring_secret = ring_secret_from_seed(Bytes(seed, seed + 32));
    Bytes ring_pub = ring_pubkey_from_secret(ring_secret);
    if (ring_pub.empty()) return {};
    Bytes payload;
    payload.insert(payload.end(), value_commitment.begin(), value_commitment.end());
    payload.push_back(static_cast<uint8_t>(proof.size() & 0xff));
    payload.push_back(static_cast<uint8_t>((proof.size() >> 8) & 0xff));
    payload.insert(payload.end(), proof.begin(), proof.end());
    payload.insert(payload.end(), sealed.begin(), sealed.end());
    payload.insert(payload.end(), ring_pub.begin(), ring_pub.end());
    Bytes commitment =
        public_key_commitment(SignatureAlgorithm::kEd25519Legacy, one_time.public_key,
                              kScriptCommitmentLen);
    Bytes script = make_ring_locking_script(SignatureAlgorithm::kEd25519Legacy, commitment, payload);
    if (!script.empty() && blinding_out) *blinding_out = blinding;
    return script;
}

std::vector<AnonCoin> scan_anon_coins(const CoinsView& utxo, const WalletKey& wallet) {
    std::vector<AnonCoin> out;
    Bytes curve_sk;
    Bytes curve_pk;
    if (!wallet_curve25519_secretkey(wallet, curve_sk) ||
        !wallet_curve25519_pubkey(wallet, curve_pk)) {
        return out;
    }
    for (const auto& [op, coin] : utxo.coins()) {
        ParsedLockingScript parsed;
        if (!parse_p2sig_locking_script(coin.locking_script, parsed) || !parsed.anonymous) {
            continue;
        }
        Bytes sealed;
        CtPayloadParts parts;
        if (parsed.ring) {
            if (!parse_ct_payload_v4(parsed.payload, parts)) continue;
            sealed = parts.sealed;
        } else if (parsed.confidential) {
            if (!parse_ct_payload(parsed.payload, parts)) continue;
            sealed = parts.sealed;
        } else {
            sealed = parsed.payload;
        }
        if (sealed.size() <= crypto_box_sealbytes()) continue;
        std::vector<unsigned char> msg(sealed.size());
        if (crypto_box_seal_open(msg.data(), sealed.data(), sealed.size(), curve_pk.data(),
                                 curve_sk.data()) != 0) {
            continue;
        }
        const size_t msg_len = sealed.size() - crypto_box_sealbytes();
        AnonCoin ac;
        ac.prev = op;
        ac.coin = coin;
        if (parsed.confidential) {
            // v3 message: seed(32) || value u64le || blinding(32)
            if (msg_len != 72) continue;
            uint64_t v = 0;
            for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(msg[32 + i]) << (8 * i);
            Bytes blinding(msg.begin() + 40, msg.begin() + 72);
            // The sealed opening must reproduce the on-chain commitment.
            if (pedersen_commit(v, blinding) != parts.value_commitment) continue;
            ac.confidential = true;
            ac.ct_value = v;
            ac.blinding = blinding;
        } else {
            // v2 message: seed(32) only; value is the public coin value.
            if (msg_len != 32) continue;
        }
        Bytes seed(msg.begin(), msg.begin() + 32);
        KeyPair kp = keypair_from_ed25519_seed(seed);
        if (kp.algorithm == SignatureAlgorithm::kNone) continue;
        if (!locking_script_matches_key(coin.locking_script, kp.algorithm, kp.public_key)) {
            continue;
        }
        ac.one_time_seed = std::move(seed);
        ac.one_time_public_key = kp.public_key;
        if (parsed.ring) {
            // F84: ring capability must verify against the payload key.
            Bytes rsec = ring_secret_from_seed(ac.one_time_seed);
            Bytes rpub = ring_pubkey_from_secret(rsec);
            if (rpub.empty() || rpub != parts.ring_pubkey) continue;
            ac.ring = true;
            ac.ring_secret = std::move(rsec);
            ac.ring_pubkey = std::move(rpub);
        }
        out.push_back(std::move(ac));
    }
    return out;
}

// F70 omission check: true iff the branch index already carries this
// exact public key under the spent coin's commitment.
static bool already_revealed(const ParsedLockingScript& script, const KeyPair& key,
                             const RevealedKeys* revealed) {
    if (!revealed) return false;
    auto it = revealed->find(script.commitment);
    return it != revealed->end() && it->second == key.public_key;
}

bool sign_transaction_input(const ConsensusParams& params, Transaction& tx, size_t input_index,
                            const Coin& spent_coin, const KeyPair& key,
                            const RevealedKeys* revealed) {
    if (input_index >= tx.inputs.size()) return false;
    TxInput& in = tx.inputs[input_index];
    ParsedLockingScript script;
    if (!parse_p2sig_locking_script(spent_coin.locking_script, script)) return false;
    if (key.algorithm != script.algorithm || !signature_algorithm_supported(script.algorithm)) return false;
    if (in.sig_hash_type == 0) in.sig_hash_type = kSigHashAll;
    in.sig_algorithm = script.algorithm;
    in.public_key = already_revealed(script, key, revealed) ? Bytes{} : key.public_key;
    Hash512 digest = sighash_digest(params, tx, input_index, spent_coin, in.sig_hash_type);
    Bytes digest_bytes(digest.begin(), digest.end());
    return signature_sign(script.algorithm, key.secret_key, digest_bytes, in.signature);
}

bool sign_transaction_aggregate(const ConsensusParams& params, Transaction& tx,
                                const std::vector<Coin>& spent_coins, const KeyPair& key,
                                const RevealedKeys* revealed) {
    (void)params;
    if (spent_coins.size() != tx.inputs.size() || tx.inputs.size() < 2) return false;
    ParsedLockingScript script;
    if (!parse_p2sig_locking_script(spent_coins[0].locking_script, script)) return false;
    if (key.algorithm != script.algorithm || !signature_algorithm_supported(script.algorithm)) {
        return false;
    }
    for (const Coin& coin : spent_coins) {
        if (coin.locking_script != spent_coins[0].locking_script) return false;
    }
    std::vector<const Coin*> coin_ptrs;
    coin_ptrs.reserve(spent_coins.size());
    for (const Coin& coin : spent_coins) coin_ptrs.push_back(&coin);
    TxInput& in0 = tx.inputs[0];
    in0.sig_algorithm = script.algorithm;
    in0.sig_hash_type = kSigHashAggregate;
    in0.public_key = already_revealed(script, key, revealed) ? Bytes{} : key.public_key;
    in0.signature.clear();
    for (size_t i = 1; i < tx.inputs.size(); ++i) {
        TxInput& in = tx.inputs[i];
        in.sig_algorithm = script.algorithm;
        in.sig_hash_type = kSigHashAggregate;
        in.signature.clear();
        in.public_key.clear();
    }
    Hash512 digest = aggregate_sighash_digest(tx, coin_ptrs);
    Bytes digest_bytes(digest.begin(), digest.end());
    return signature_sign(script.algorithm, key.secret_key, digest_bytes, in0.signature);
}


} // namespace aurelia
