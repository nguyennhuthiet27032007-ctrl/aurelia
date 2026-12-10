// Aurelia glue: the vendored ML-DSA reference code draws all randomness through
// randombytes(). It is forwarded to libsodium so the node has a single CSPRNG.
//
// Do NOT include <sodium.h> here: it declares
//   void randombytes(unsigned char*, unsigned long long)   (NaCl compat)
// while the reference implementation declares
//   void randombytes(uint8_t*, size_t)
// On LP64 Linux size_t is `unsigned long`, which conflicts with
// `unsigned long long` and fails to compile; on Windows they coincide, which
// hid the bug until the first Linux CI build. Declare only the two libsodium
// entry points this shim forwards to, with their exact signatures.
#include <cstddef>
#include <cstdint>
#include <cstdlib>

extern "C" int sodium_init(void);
extern "C" void randombytes_buf(void* buf, size_t size);

extern "C" void randombytes(uint8_t* out, size_t outlen) {
    if (sodium_init() < 0) std::abort(); // no CSPRNG, no keys
    randombytes_buf(out, outlen);
}
