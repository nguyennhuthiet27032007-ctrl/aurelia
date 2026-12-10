#pragma once

#include <cstddef>
#include <cstdint>

#include "util/bytes.h"

namespace aurelia {

// ML-DSA-65 (FIPS 204) implemented by the vendored pq-crystals reference code.
// Aurelia does not implement the primitive itself; see
// src/crypto/third_party/dilithium/VENDOR.md.
namespace ml_dsa_65 {
constexpr size_t kPublicKeyBytes = 1952;
constexpr size_t kSecretKeyBytes = 4032;
constexpr size_t kSignatureBytes = 3309;
constexpr size_t kSeedBytes = 32;
// FIPS 204 context string: binds every signature to this protocol so that an
// ML-DSA signature made for something else can never be replayed here.
extern const char* const kContext;
} // namespace ml_dsa_65

bool ml_dsa_65_keygen(Bytes& public_key, Bytes& secret_key);
// Deterministic KeyGen_internal(xi) from FIPS 204; used for seed-derived wallets.
bool ml_dsa_65_keygen_from_seed(const uint8_t seed[ml_dsa_65::kSeedBytes], Bytes& public_key,
                                Bytes& secret_key);
bool ml_dsa_65_sign(const Bytes& secret_key, const Bytes& message, Bytes& signature);
bool ml_dsa_65_verify(const Bytes& public_key, const Bytes& message, const Bytes& signature);

} // namespace aurelia
