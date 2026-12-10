#pragma once

#include <cstddef>
#include <cstdint>

#include "util/bytes.h"

namespace aurelia {

// SHA3-512 is the candidate PoW and general-purpose hash. Implemented by libsodium;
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
    void update(const uint8_t* data, size_t len);
    void update(const Bytes& data) { update(data.data(), data.size()); }
    void final(Hash512& out);

private:
    alignas(16) unsigned char state_[256];
    bool initialized_ = false;
};

void ensure_crypto_init();

} // namespace aurelia
