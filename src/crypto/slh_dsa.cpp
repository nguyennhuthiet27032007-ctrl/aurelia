#include "crypto/slh_dsa.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <sodium.h>

#include <array>
#include <cstring>
#include <memory>

#include "crypto/hash.h"

namespace aurelia {

namespace slh_dsa {
const char* const kContext = "AUR-SLHDSA128S-v1";
} // namespace slh_dsa

namespace {

const char* const kAlgorithmName = "SLH-DSA-SHA2-128s";

const size_t kCtxLen = std::char_traits<char>::length(slh_dsa::kContext);

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

bool ready() {
    static const bool ok = sodium_init() >= 0;
    return ok;
}

PkeyPtr make_pkey() { return PkeyPtr(nullptr, EVP_PKEY_free); }
PkeyCtxPtr make_pkey_ctx() { return PkeyCtxPtr(nullptr, EVP_PKEY_CTX_free); }
MdCtxPtr make_md_ctx() { return MdCtxPtr(nullptr, EVP_MD_CTX_free); }

// FIPS 205 limits the context string to 255 bytes.
bool context_allowed(size_t len) { return len <= 255; }

// Imports a raw key into an EVP_PKEY. `priv` may be null for a public-key-only
// import; a private key alone is enough, OpenSSL derives the public half.
PkeyPtr import_key(const uint8_t* pub, size_t pub_len, const uint8_t* priv, size_t priv_len) {
    if ((pub == nullptr) == (priv == nullptr)) return make_pkey();
    PkeyCtxPtr ctx = make_pkey_ctx();
    ctx.reset(EVP_PKEY_CTX_new_from_name(nullptr, kAlgorithmName, nullptr));
    if (!ctx) return make_pkey();
    std::array<OSSL_PARAM, 2> params;
    if (priv) {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                      const_cast<uint8_t*>(priv), priv_len);
    } else {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                      const_cast<uint8_t*>(pub), pub_len);
    }
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY* raw = nullptr;
    const int selection = priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
    if (EVP_PKEY_fromdata_init(ctx.get()) <= 0 ||
        EVP_PKEY_fromdata(ctx.get(), &raw, selection, params.data()) <= 0 || raw == nullptr)
        return make_pkey();
    return PkeyPtr(raw, EVP_PKEY_free);
}

const int kDeterministicOn = 1;
const uint8_t kEmptyContextPad = 0; // address to pass for an empty context string

// Binds the context string and (for signing) the hedged/deterministic variant.
// Must be applied before the one-shot DigestSign/DigestVerify call.
bool apply_params(EVP_MD_CTX* md_ctx, const Bytes& context, bool deterministic) {
    EVP_PKEY_CTX* pctx = EVP_MD_CTX_get_pkey_ctx(md_ctx);
    if (pctx == nullptr) return false;
    std::array<OSSL_PARAM, 3> params;
    size_t n = 0;
    params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
        context.empty() ? const_cast<uint8_t*>(&kEmptyContextPad)
                        : const_cast<uint8_t*>(context.data()),
        context.size());
    if (deterministic) {
        params[n++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC,
                                               const_cast<int*>(&kDeterministicOn));
    }
    params[n++] = OSSL_PARAM_construct_end();
    return EVP_PKEY_CTX_set_params(pctx, params.data()) > 0;
}

} // namespace

bool export_keypair(EVP_PKEY* pkey, Bytes& public_key, Bytes& secret_key) {
    std::array<uint8_t, slh_dsa::kPublicKeyBytes> pub{};
    std::array<uint8_t, slh_dsa::kSecretKeyBytes> priv{};
    size_t pub_len = pub.size();
    size_t priv_len = priv.size();
    const bool ok = EVP_PKEY_get_raw_public_key(pkey, pub.data(), &pub_len) == 1 &&
                    pub_len == slh_dsa::kPublicKeyBytes &&
                    EVP_PKEY_get_raw_private_key(pkey, priv.data(), &priv_len) == 1 &&
                    priv_len == slh_dsa::kSecretKeyBytes;
    if (ok) {
        public_key.assign(pub.begin(), pub.end());
        secret_key.assign(priv.begin(), priv.end());
    }
    sodium_memzero(priv.data(), priv.size());
    return ok;
}

bool slh_dsa_keygen(Bytes& public_key, Bytes& secret_key) {
    if (!ready()) return false;
    PkeyCtxPtr ctx = make_pkey_ctx();
    ctx.reset(EVP_PKEY_CTX_new_from_name(nullptr, kAlgorithmName, nullptr));
    if (!ctx) return false;
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0 || EVP_PKEY_generate(ctx.get(), &raw) <= 0 ||
        raw == nullptr)
        return false;
    PkeyPtr pkey(raw, EVP_PKEY_free);
    return export_keypair(pkey.get(), public_key, secret_key);
}

bool slh_dsa_keygen_from_seed(const uint8_t seed[slh_dsa::kSeedBytes], Bytes& public_key,
                              Bytes& secret_key) {
    if (!ready() || seed == nullptr) return false;
    // OpenSSL's SLH-DSA keygen seed parameter for the 128s parameter set is 48
    // bytes. Stretch the 32-byte wallet seed deterministically (SHA3-512) and
    // let OpenSSL derive PK.seed/PK.root itself. Fabricating the PK halves of
    // a raw SK ourselves would embed a PK.root that does not match SK.seed's
    // tree, producing signatures that fail verification.
    const Hash512 stretched = sha3_512(Bytes(seed, seed + slh_dsa::kSeedBytes));
    std::array<uint8_t, 48> seed48{};
    std::copy(stretched.begin(), stretched.begin() + static_cast<std::ptrdiff_t>(seed48.size()),
              seed48.begin());
    PkeyCtxPtr ctx = make_pkey_ctx();
    ctx.reset(EVP_PKEY_CTX_new_from_name(nullptr, kAlgorithmName, nullptr));
    if (!ctx) return false;
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) return false;
    std::array<OSSL_PARAM, 2> params;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, seed48.data(),
                                                  seed48.size());
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(ctx.get(), params.data()) <= 0) return false;
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_generate(ctx.get(), &raw) <= 0 || raw == nullptr) return false;
    PkeyPtr pkey(raw, EVP_PKEY_free);
    return export_keypair(pkey.get(), public_key, secret_key);
}

bool slh_dsa_public_key_from_secret(const Bytes& secret_key, Bytes& public_key) {
    if (!ready() || secret_key.size() != slh_dsa::kSecretKeyBytes) return false;
    PkeyPtr pkey = import_key(nullptr, 0, secret_key.data(), secret_key.size());
    if (!pkey) return false;
    std::array<uint8_t, slh_dsa::kPublicKeyBytes> pub{};
    size_t pub_len = pub.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &pub_len) != 1 ||
        pub_len != slh_dsa::kPublicKeyBytes)
        return false;
    public_key.assign(pub.begin(), pub.end());
    return true;
}

bool slh_dsa_sign_with_context(const Bytes& secret_key, const Bytes& message,
                               const Bytes& context, bool deterministic, Bytes& signature) {
    signature.clear();
    if (!ready() || secret_key.size() != slh_dsa::kSecretKeyBytes || !context_allowed(context.size()))
        return false;
    PkeyPtr pkey = import_key(nullptr, 0, secret_key.data(), secret_key.size());
    if (!pkey) return false;
    MdCtxPtr md = make_md_ctx();
    md.reset(EVP_MD_CTX_new());
    if (!md) return false;
    if (EVP_DigestSignInit(md.get(), nullptr, nullptr, nullptr, pkey.get()) <= 0 ||
        !apply_params(md.get(), context, deterministic))
        return false;
    signature.assign(slh_dsa::kSignatureBytes, 0);
    size_t sig_len = signature.size();
    if (EVP_DigestSign(md.get(), signature.data(), &sig_len, message.data(), message.size()) != 1 ||
        sig_len != slh_dsa::kSignatureBytes) {
        signature.clear();
        return false;
    }
    return true;
}

bool slh_dsa_verify_with_context(const Bytes& public_key, const Bytes& message,
                                 const Bytes& context, const Bytes& signature) {
    if (!ready() || public_key.size() != slh_dsa::kPublicKeyBytes ||
        signature.size() != slh_dsa::kSignatureBytes || !context_allowed(context.size()))
        return false;
    PkeyPtr pkey = import_key(public_key.data(), public_key.size(), nullptr, 0);
    if (!pkey) return false;
    MdCtxPtr md = make_md_ctx();
    md.reset(EVP_MD_CTX_new());
    if (!md) return false;
    if (EVP_DigestVerifyInit(md.get(), nullptr, nullptr, nullptr, pkey.get()) <= 0 ||
        !apply_params(md.get(), context, false))
        return false;
    return EVP_DigestVerify(md.get(), signature.data(), signature.size(), message.data(),
                            message.size()) == 1;
}

bool slh_dsa_sign(const Bytes& secret_key, const Bytes& message, Bytes& signature) {
    const Bytes context(slh_dsa::kContext, slh_dsa::kContext + kCtxLen);
    return slh_dsa_sign_with_context(secret_key, message, context, false, signature);
}

bool slh_dsa_verify(const Bytes& public_key, const Bytes& message, const Bytes& signature) {
    const Bytes context(slh_dsa::kContext, slh_dsa::kContext + kCtxLen);
    return slh_dsa_verify_with_context(public_key, message, context, signature);
}

} // namespace aurelia
