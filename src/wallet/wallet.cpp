#include "wallet/wallet.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>

#include "consensus/validation.h"
#include "crypto/hash.h"
#include "script/script.h"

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
