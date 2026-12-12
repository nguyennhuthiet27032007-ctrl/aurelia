#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "util/bytes.h"

namespace aurelia {

enum class SignatureAlgorithm : uint16_t {
    kNone = 0,
    kEd25519Legacy = 1, // development/regtest only; not post-quantum
    kMlDsa65 = 2,       // FIPS 204 primary signature algorithm
    kSlhDsa = 3,        // FIPS 205 backup candidate; registered, no backend yet
    kSecp256k1Ring = 4, // F84: MLSAG ring spends (no standalone sign/verify)
};

struct SignatureBundle {
    SignatureAlgorithm algorithm = SignatureAlgorithm::kNone;
    Bytes public_key;
    Bytes signature;
};

struct KeyPair {
    SignatureAlgorithm algorithm = SignatureAlgorithm::kNone;
    Bytes public_key;
    Bytes secret_key;
};

const char* signature_algorithm_name(SignatureAlgorithm alg);
bool signature_algorithm_known(SignatureAlgorithm alg);
bool signature_algorithm_supported(SignatureAlgorithm alg);
// Fixed key/signature sizes of the algorithms that have a backend; 0 otherwise.
size_t signature_public_key_size(SignatureAlgorithm alg);
size_t signature_secret_key_size(SignatureAlgorithm alg);
size_t signature_size(SignatureAlgorithm alg);

// Returns nullopt when the algorithm is registered but has no backend yet.
std::optional<KeyPair> signature_generate_keypair(SignatureAlgorithm alg);
bool signature_sign(SignatureAlgorithm alg, const Bytes& secret_key, const Bytes& message,
                    Bytes& signature_out);
bool signature_verify(SignatureAlgorithm alg, const Bytes& public_key, const Bytes& message,
                      const Bytes& signature);

// Commitment used inside locking scripts. This binds algorithm + public key into UTXO scripts.
Bytes public_key_commitment(SignatureAlgorithm alg, const Bytes& public_key, size_t commitment_len);

} // namespace aurelia
