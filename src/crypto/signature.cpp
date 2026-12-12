#include "crypto/signature.h"

#include <sodium.h>
#include <algorithm>
#include <mutex>
#include <string>
#include <unordered_map>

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
           alg == SignatureAlgorithm::kMlDsa65 || alg == SignatureAlgorithm::kSlhDsa ||
           alg == SignatureAlgorithm::kSecp256k1Ring;
}

bool signature_algorithm_supported(SignatureAlgorithm alg) {
    return alg == SignatureAlgorithm::kEd25519Legacy || alg == SignatureAlgorithm::kMlDsa65 ||
           alg == SignatureAlgorithm::kSlhDsa;
}

size_t signature_public_key_size(SignatureAlgorithm alg) {
    switch (alg) {
        case SignatureAlgorithm::kSecp256k1Ring: return 33; // compressed secp256k1 pubkey
        case SignatureAlgorithm::kEd25519Legacy: return crypto_sign_ed25519_PUBLICKEYBYTES;
        case SignatureAlgorithm::kMlDsa65: return ml_dsa_65::kPublicKeyBytes;
        case SignatureAlgorithm::kSlhDsa: return slh_dsa::kPublicKeyBytes;
        default: return 0;
    }
}

size_t signature_secret_key_size(SignatureAlgorithm alg) {
    switch (alg) {
        case SignatureAlgorithm::kSecp256k1Ring: return 32; // ring scalar
        case SignatureAlgorithm::kEd25519Legacy: return crypto_sign_ed25519_SECRETKEYBYTES;
        case SignatureAlgorithm::kMlDsa65: return ml_dsa_65::kSecretKeyBytes;
        case SignatureAlgorithm::kSlhDsa: return slh_dsa::kSecretKeyBytes;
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

namespace {

// Bounded memoization for signature_verify. Verification is a pure function
// of (alg, public_key, message, signature), and the same transaction inputs
// are routinely verified twice (mempool admission, then block validation;
// again after a reorg). A SHA3-512 key over the full tuple costs microseconds
// against ~10^2-10^3 us for ML-DSA/SLH-DSA verification. The cache is
// deterministic (it only caches the pure predicate's result, never changes
// an outcome) and bounded: at capacity it is cleared wholesale, so hostile
// unique-signature spam cannot grow memory without bound. Thread-safe.
struct SigVerifyCache {
    std::mutex mutex;
    std::unordered_map<std::string, char> entries;
};
constexpr size_t kSigVerifyCacheMax = 8192;

SigVerifyCache& sig_verify_cache() {
    static SigVerifyCache cache;
    return cache;
}

std::string sig_verify_cache_key(SignatureAlgorithm alg, const Bytes& public_key,
                                 const Bytes& message, const Bytes& signature) {
    Writer w;
    w.bytes("AUR-SIGVERIFY-v1", 16);
    w.u16(static_cast<uint16_t>(alg));
    w.compact_size(public_key.size());
    w.bytes(public_key);
    w.compact_size(message.size());
    w.bytes(message);
    w.compact_size(signature.size());
    w.bytes(signature);
    const Hash512 h = sha3_512(w.take());
    return std::string(h.begin(), h.end());
}

bool signature_verify_uncached(SignatureAlgorithm alg, const Bytes& public_key,
                               const Bytes& message, const Bytes& signature) {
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

} // namespace

bool signature_verify(SignatureAlgorithm alg, const Bytes& public_key, const Bytes& message,
                      const Bytes& signature) {
    // Hardening (F53): only cache well-formed sizes. An oversized/undersized
    // key or signature is rejected by the uncached path anyway; skipping the
    // cache here avoids hashing attacker-sized buffers (e.g. multi-MB fake
    // SLH-DSA signatures) just to key a cache entry that can never verify.
    const size_t expect_pk = signature_public_key_size(alg);
    const size_t expect_sig = signature_size(alg);
    if (expect_pk == 0 || expect_sig == 0 || public_key.size() != expect_pk ||
        signature.size() != expect_sig) {
        return signature_verify_uncached(alg, public_key, message, signature);
    }
    std::string key = sig_verify_cache_key(alg, public_key, message, signature);
    auto& cache = sig_verify_cache();
    {
        std::lock_guard<std::mutex> lock(cache.mutex);
        const auto it = cache.entries.find(key);
        if (it != cache.entries.end()) return it->second != 0;
    }
    const bool ok = signature_verify_uncached(alg, public_key, message, signature);
    {
        std::lock_guard<std::mutex> lock(cache.mutex);
        if (cache.entries.size() >= kSigVerifyCacheMax) cache.entries.clear();
        cache.entries.emplace(std::move(key), ok ? char{1} : char{0});
    }
    return ok;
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
