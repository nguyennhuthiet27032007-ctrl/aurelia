#include "crypto/ml_dsa.h"

#include <sodium.h>

extern "C" {
#include "api.h"
#include "sign.h"
}

namespace aurelia {

namespace ml_dsa_65 {
const char* const kContext = "AUR-MLDSA65-v1";
} // namespace ml_dsa_65

namespace {

bool ready() {
    static const bool ok = sodium_init() >= 0;
    return ok;
}

const size_t kCtxLen = std::char_traits<char>::length(ml_dsa_65::kContext);

} // namespace

bool ml_dsa_65_keygen(Bytes& public_key, Bytes& secret_key) {
    if (!ready()) return false;
    Bytes pk(ml_dsa_65::kPublicKeyBytes), sk(ml_dsa_65::kSecretKeyBytes);
    if (crypto_sign_keypair(pk.data(), sk.data()) != 0) return false;
    public_key = pk;
    secret_key = sk;
    sodium_memzero(sk.data(), sk.size());
    return true;
}

bool ml_dsa_65_keygen_from_seed(const uint8_t seed[ml_dsa_65::kSeedBytes], Bytes& public_key,
                                Bytes& secret_key) {
    if (!ready()) return false;
    Bytes pk(ml_dsa_65::kPublicKeyBytes), sk(ml_dsa_65::kSecretKeyBytes);
    if (crypto_sign_keypair_seeded(pk.data(), sk.data(), seed) != 0) return false;
    public_key = pk;
    secret_key = sk;
    sodium_memzero(sk.data(), sk.size());
    return true;
}

bool ml_dsa_65_sign(const Bytes& secret_key, const Bytes& message, Bytes& signature) {
    if (!ready() || secret_key.size() != ml_dsa_65::kSecretKeyBytes) return false;
    signature.assign(ml_dsa_65::kSignatureBytes, 0);
    size_t siglen = 0;
    const int rc = crypto_sign_signature(
        signature.data(), &siglen, message.data(), message.size(),
        reinterpret_cast<const uint8_t*>(ml_dsa_65::kContext), kCtxLen, secret_key.data());
    if (rc != 0 || siglen != signature.size()) {
        signature.clear();
        return false;
    }
    return true;
}

bool ml_dsa_65_verify(const Bytes& public_key, const Bytes& message, const Bytes& signature) {
    if (!ready()) return false;
    if (public_key.size() != ml_dsa_65::kPublicKeyBytes ||
        signature.size() != ml_dsa_65::kSignatureBytes)
        return false;
    return crypto_sign_verify(signature.data(), signature.size(), message.data(), message.size(),
                              reinterpret_cast<const uint8_t*>(ml_dsa_65::kContext), kCtxLen,
                              public_key.data()) == 0;
}

} // namespace aurelia
