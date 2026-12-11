#include "crypto/hash.h"

#include <sodium.h>

#include <openssl/evp.h>

#include <cstdlib>

namespace aurelia {

void ensure_crypto_init() {
    static bool initialized = [] {
        return sodium_init() >= 0;
    }();
    (void)initialized;
}

// SHA3-256/512 via OpenSSL EVP. This used to call libsodium's
// crypto_hash_sha3* functions, which only exist in libsodium >= 1.0.20-ish
// (the vendored Windows build is 1.0.22, distro packages are 1.0.18), so the
// Linux build failed to link. FIPS 202 output is provider-independent, and
// OpenSSL 3.5 is a hard dependency on every platform, so EVP is the stable
// choice. Any EVP failure aborts: continuing with a wrong digest would be a
// consensus corruption, not a recoverable error.
namespace {

void evp_sha3(const char* name, const uint8_t* data, size_t len, uint8_t* out,
              size_t out_len) {
    size_t got = 0;
    if (EVP_Q_digest(nullptr, name, nullptr, data, len, out, &got) != 1 ||
        got != out_len) {
        std::abort();
    }
}

} // namespace

Hash512 sha3_512_pieces(std::initializer_list<std::pair<const uint8_t*, size_t>> parts) {
    thread_local EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha3_512(), nullptr) != 1) std::abort();
    for (const auto& [ptr, len] : parts) {
        if (len != 0 && EVP_DigestUpdate(ctx, ptr, len) != 1) std::abort();
    }
    Hash512 out{};
    unsigned int got = 0;
    if (EVP_DigestFinal_ex(ctx, out.data(), &got) != 1 || got != out.size()) std::abort();
    return out;
}

void sha3_512(const uint8_t* data, size_t len, Hash512& out) {
    ensure_crypto_init();
    evp_sha3("SHA3-512", data, len, out.data(), out.size());
}

void sha3_512(const Bytes& data, Hash512& out) { sha3_512(data.data(), data.size(), out); }
Hash512 sha3_512(const uint8_t* data, size_t len) { Hash512 out{}; sha3_512(data, len, out); return out; }
Hash512 sha3_512(const Bytes& data) { return sha3_512(data.data(), data.size()); }

Hash256 sha3_256(const uint8_t* data, size_t len) {
    ensure_crypto_init();
    Hash256 out{};
    evp_sha3("SHA3-256", data, len, out.data(), out.size());
    return out;
}

Hash256 sha3_256(const Bytes& data) { return sha3_256(data.data(), data.size()); }

Sha3512::Sha3512() {
    ensure_crypto_init();
    ctx_ = EVP_MD_CTX_new();
    if (!ctx_ || EVP_DigestInit_ex(static_cast<EVP_MD_CTX*>(ctx_), EVP_sha3_512(), nullptr) != 1) {
        std::abort();
    }
    initialized_ = true;
}

Sha3512::~Sha3512() { EVP_MD_CTX_free(static_cast<EVP_MD_CTX*>(ctx_)); }

void Sha3512::update(const uint8_t* data, size_t len) {
    (void)initialized_;
    if (EVP_DigestUpdate(static_cast<EVP_MD_CTX*>(ctx_), data, len) != 1) {
        std::abort();
    }
}

void Sha3512::final(Hash512& out) {
    unsigned int got = 0;
    if (EVP_DigestFinal_ex(static_cast<EVP_MD_CTX*>(ctx_), out.data(), &got) != 1 ||
        got != out.size()) {
        std::abort();
    }
}

Sha3512Prefix::Sha3512Prefix() {
    ensure_crypto_init();
    master_ = EVP_MD_CTX_new();
    scratch_ = EVP_MD_CTX_new();
    if (!master_ || !scratch_) std::abort();
}

Sha3512Prefix::~Sha3512Prefix() {
    EVP_MD_CTX_free(static_cast<EVP_MD_CTX*>(master_));
    EVP_MD_CTX_free(static_cast<EVP_MD_CTX*>(scratch_));
}

void Sha3512Prefix::reset(const uint8_t* prefix, size_t len) {
    EVP_MD_CTX* ctx = static_cast<EVP_MD_CTX*>(master_);
    if (EVP_DigestInit_ex(ctx, EVP_sha3_512(), nullptr) != 1) std::abort();
    if (len != 0 && EVP_DigestUpdate(ctx, prefix, len) != 1) std::abort();
}

Hash512 Sha3512Prefix::digest_with_suffix(const uint8_t* suffix, size_t len) {
    EVP_MD_CTX* scratch = static_cast<EVP_MD_CTX*>(scratch_);
    if (EVP_MD_CTX_copy_ex(scratch, static_cast<EVP_MD_CTX*>(master_)) != 1) std::abort();
    if (len != 0 && EVP_DigestUpdate(scratch, suffix, len) != 1) std::abort();
    Hash512 out{};
    unsigned int got = 0;
    if (EVP_DigestFinal_ex(scratch, out.data(), &got) != 1 || got != out.size()) std::abort();
    return out;
}

} // namespace aurelia
