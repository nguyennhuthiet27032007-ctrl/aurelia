// Aurelia glue: the vendored ML-DSA reference code draws all randomness through
// randombytes(). It is forwarded to libsodium so the node has a single CSPRNG.
#include <sodium.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>

extern "C" void randombytes(uint8_t* out, size_t outlen) {
    if (sodium_init() < 0) std::abort(); // no CSPRNG, no keys
    randombytes_buf(out, outlen);
}
