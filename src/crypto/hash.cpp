#include "crypto/hash.h"

#include <sodium.h>

namespace aurelia {

void ensure_crypto_init() {
    static bool initialized = [] {
        return sodium_init() >= 0;
    }();
    (void)initialized;
}

void sha3_512(const uint8_t* data, size_t len, Hash512& out) {
    ensure_crypto_init();
    crypto_hash_sha3512(out.data(), data, static_cast<unsigned long long>(len));
}

void sha3_512(const Bytes& data, Hash512& out) { sha3_512(data.data(), data.size(), out); }
Hash512 sha3_512(const uint8_t* data, size_t len) { Hash512 out{}; sha3_512(data, len, out); return out; }
Hash512 sha3_512(const Bytes& data) { return sha3_512(data.data(), data.size()); }

Hash256 sha3_256(const uint8_t* data, size_t len) {
    ensure_crypto_init();
    Hash256 out{};
    crypto_hash_sha3256(out.data(), data, static_cast<unsigned long long>(len));
    return out;
}

Hash256 sha3_256(const Bytes& data) { return sha3_256(data.data(), data.size()); }

Sha3512::Sha3512() {
    ensure_crypto_init();
    crypto_hash_sha3512_init(reinterpret_cast<crypto_hash_sha3512_state*>(state_));
    initialized_ = true;
}

void Sha3512::update(const uint8_t* data, size_t len) {
    (void)initialized_;
    crypto_hash_sha3512_update(reinterpret_cast<crypto_hash_sha3512_state*>(state_), data,
                               static_cast<unsigned long long>(len));
}

void Sha3512::final(Hash512& out) {
    crypto_hash_sha3512_final(reinterpret_cast<crypto_hash_sha3512_state*>(state_), out.data());
}

} // namespace aurelia
