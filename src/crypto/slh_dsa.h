#pragma once

#include <cstddef>
#include <cstdint>

#include "util/bytes.h"

namespace aurelia {

// SLH-DSA-SHA2-128s (FIPS 205) through the OpenSSL 3.5+ EVP API. Aurelia does not
// implement the hash-based primitive itself. 128s is chosen for the smallest
// signatures (7,856 bytes); it signs far slower than ML-DSA-65, which stays the
// primary algorithm.
namespace slh_dsa {
constexpr size_t kPublicKeyBytes = 32;
constexpr size_t kSecretKeyBytes = 64; // SK.seed || SK.prf || PK.seed || PK.root
constexpr size_t kSignatureBytes = 7856;
constexpr size_t kSeedBytes = 32;
// FIPS 205 context string: binds every signature to this protocol so that an
// SLH-DSA signature made for something else can never be replayed here.
extern const char* const kContext;
} // namespace slh_dsa

bool slh_dsa_keygen(Bytes& public_key, Bytes& secret_key);
// Wallet keygen: the 32-byte wallet seed is stretched deterministically
// (SHA3-512) to the 48-byte seed OpenSSL expects for SLH-DSA-128s keygen
// (OSSL_PKEY_PARAM_SLH_DSA_SEED), so the backend derives PK.seed/PK.root
// itself. The same wallet seed always yields the same keypair. (Fabricating
// a raw SK with invented PK halves would embed a wrong PK.root and produce
// signatures that fail verification.)
bool slh_dsa_keygen_from_seed(const uint8_t seed[slh_dsa::kSeedBytes], Bytes& public_key,
                              Bytes& secret_key);
// Public key derived from a raw FIPS 205 private key.
bool slh_dsa_public_key_from_secret(const Bytes& secret_key, Bytes& public_key);
// Hedged (randomized) signing under the Aurelia context.
bool slh_dsa_sign(const Bytes& secret_key, const Bytes& message, Bytes& signature);
bool slh_dsa_verify(const Bytes& public_key, const Bytes& message, const Bytes& signature);

// Raw-context entry points: the FIPS 205 external/pure interface with an explicit
// context string. Consensus and wallet code must use slh_dsa_sign/slh_dsa_verify
// above; these exist so the backend can be checked against the NIST ACVP vectors
// (see slh_dsa_sign_with_context's `deterministic`).
bool slh_dsa_sign_with_context(const Bytes& secret_key, const Bytes& message,
                               const Bytes& context, bool deterministic, Bytes& signature);
bool slh_dsa_verify_with_context(const Bytes& public_key, const Bytes& message,
                                 const Bytes& context, const Bytes& signature);

} // namespace aurelia
