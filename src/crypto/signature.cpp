#include "crypto/signature.h"

#include <sodium.h>
#include <algorithm>
#include <string>

#include "crypto/hash.h"
#include "crypto/ml_dsa.h"
#include "crypto/slh_dsa.h"
#include "util/serialize.h"

namespace aurelia {

const char* signature_algorithm_name(SignatureAlgorithm alg) {
    switch (alg) {
        case SignatureAlgorithm::kNone: return "none";
        case SignatureAlgorithm::kEd25519Legacy: return "ed25519-legacy";
        case SignatureAlgorithm::kMlDsa65: return "ml-dsa-65";
        case SignatureAlgorithm::kSlhDsa: return "slh-dsa";
    }
    return "unknown";
}

bool signature_algorithm_known(SignatureAlgorithm alg) {
    return alg == SignatureAlgorithm::kNone || alg == SignatureAlgorithm::kEd25519Legacy ||
           alg == SignatureAlgorithm::kMlDsa65 || alg == SignatureAlgorithm::kSlhDsa;
}

bool signature_algorithm_supported(SignatureAlgorithm alg) {
    return alg == SignatureAlgorithm::kEd25519Legacy || alg == SignatureAlgorithm::kMlDsa65 ||
           alg == SignatureAlgorithm::kSlhDsa;
}

size_t signature_public_key_size(SignatureAlgorithm alg) {
    switch (alg) {
        case SignatureAlgorithm::kEd25519Legacy: return crypto_sign_ed25519_PUBLICKEYBYTES;
        case SignatureAlgorithm::kMlDsa65: return ml_dsa_65::kPublicKeyBytes;
        case SignatureAlgorithm::kSlhDsa: return slh_dsa::kPublicKeyBytes;
        default: return 0;
    }
}

size_t signature_size(SignatureAlgorithm alg) {
    switch (alg) {
        case SignatureAlgorithm::kEd25519Legacy: return crypto_sign_ed25519_BYTES;
        case SignatureAlgorithm::kMlDsa65: return ml_dsa_65::kSignatureBytes;
        case SignatureAlgorithm::kSlhDsa: return slh_dsa::kSignatureBytes;
        default: return 0;
    }
}

std::optional<KeyPair> signature_generate_keypair(SignatureAlgorithm alg) {
    ensure_crypto_init();
    if (alg == SignatureAlgorithm::kEd25519Legacy) {
        KeyPair kp;
        kp.algorithm = alg;
        kp.public_key.resize(crypto_sign_ed25519_PUBLICKEYBYTES);
        kp.secret_key.resize(crypto_sign_ed25519_SECRETKEYBYTES);
        if (crypto_sign_ed25519_keypair(kp.public_key.data(), kp.secret_key.data()) != 0) return std::nullopt;
        return kp;
    }
    if (alg == SignatureAlgorithm::kMlDsa65) {
        KeyPair kp;
        kp.algorithm = alg;
        if (!ml_dsa_65_keygen(kp.public_key, kp.secret_key)) return std::nullopt;
        return kp;
    }
    if (alg == SignatureAlgorithm::kSlhDsa) {
        KeyPair kp;
        kp.algorithm = alg;
        if (!slh_dsa_keygen(kp.public_key, kp.secret_key)) return std::nullopt;
        return kp;
    }
    return std::nullopt;
}

bool signature_sign(SignatureAlgorithm alg, const Bytes& secret_key, const Bytes& message,
                    Bytes& signature_out) {
    ensure_crypto_init();
    if (alg == SignatureAlgorithm::kEd25519Legacy) {
        if (secret_key.size() != crypto_sign_ed25519_SECRETKEYBYTES) return false;
        signature_out.resize(crypto_sign_ed25519_BYTES);
        unsigned long long siglen = 0;
        return crypto_sign_ed25519_detached(signature_out.data(), &siglen, message.data(),
                                            static_cast<unsigned long long>(message.size()),
                                            secret_key.data()) == 0 &&
               siglen == signature_out.size();
    }
    if (alg == SignatureAlgorithm::kMlDsa65) return ml_dsa_65_sign(secret_key, message, signature_out);
    if (alg == SignatureAlgorithm::kSlhDsa) return slh_dsa_sign(secret_key, message, signature_out);
    return false;
}

bool signature_verify(SignatureAlgorithm alg, const Bytes& public_key, const Bytes& message,
                      const Bytes& signature) {
    ensure_crypto_init();
    if (alg == SignatureAlgorithm::kEd25519Legacy) {
        if (public_key.size() != crypto_sign_ed25519_PUBLICKEYBYTES ||
            signature.size() != crypto_sign_ed25519_BYTES)
            return false;
        return crypto_sign_ed25519_verify_detached(signature.data(), message.data(),
                                                   static_cast<unsigned long long>(message.size()),
                                                   public_key.data()) == 0;
    }
    if (alg == SignatureAlgorithm::kMlDsa65) return ml_dsa_65_verify(public_key, message, signature);
    if (alg == SignatureAlgorithm::kSlhDsa) return slh_dsa_verify(public_key, message, signature);
    return false;
}

Bytes public_key_commitment(SignatureAlgorithm alg, const Bytes& public_key, size_t commitment_len) {
    Writer w;
    w.bytes("AUR-PUBKEY-v1", 13);
    w.u16(static_cast<uint16_t>(alg));
    w.compact_size(public_key.size());
    w.bytes(public_key);
    Hash512 h = sha3_512(w.take());
    size_t n = std::min<size_t>(commitment_len, h.size());
    Bytes out(h.begin(), h.begin() + static_cast<std::ptrdiff_t>(n));
    return out;
}

} // namespace aurelia
