#pragma once

#include <cstddef>
#include <initializer_list>
#include <utility>
#include <cstdint>

#include "util/bytes.h"

namespace aurelia {

// SHA3-512 is the candidate PoW and general-purpose hash. Implemented via
// OpenSSL EVP (FIPS 202 outputs are identical regardless of provider);
// Aurelia does not implement cryptographic primitives itself.
void sha3_512(const uint8_t* data, size_t len, Hash512& out);
void sha3_512(const Bytes& data, Hash512& out);
Hash512 sha3_512(const uint8_t* data, size_t len);
Hash512 sha3_512(const Bytes& data);

Hash256 sha3_256(const uint8_t* data, size_t len);
Hash256 sha3_256(const Bytes& data);

class Sha3512 {
public:
    Sha3512();
    ~Sha3512();
    Sha3512(const Sha3512&) = delete;
    Sha3512& operator=(const Sha3512&) = delete;
    void update(const uint8_t* data, size_t len);
    void update(const Bytes& data) { update(data.data(), data.size()); }
    void final(Hash512& out);

private:
    void* ctx_ = nullptr; // EVP_MD_CTX*
    bool initialized_ = false;
};

void ensure_crypto_init();

// SHA3-512 over concatenated pieces with a thread-local reused EVP context
// (F56): the MMR/SMT combiners call this hundreds of times per update, where
// per-call EVP_Q_digest context allocation dominated. Thread-local reuse
// keeps it race-free without locks.
Hash512 sha3_512_pieces(std::initializer_list<std::pair<const uint8_t*, size_t>> parts);

} // namespace aurelia
