#pragma once

#include <cstdint>
#include <optional>

#include "crypto/signature.h"
#include "util/bytes.h"
#include "util/serialize.h"

namespace aurelia {

constexpr uint8_t kScriptVersionP2Sig = 0x01;
constexpr uint8_t kScriptCommitmentLen = 32;

// Locking script layout (all integers little-endian):
//   version u8 = 0x01
//   algorithm u16
//   commitment_len u8 = 32
//   commitment 32 bytes = SHA3-512("AUR-PUBKEY-v1" || alg || pubkey)[0..32)
Bytes make_p2sig_locking_script(SignatureAlgorithm alg, const Bytes& public_key);
// Builds the same script layout directly from a 32-byte public-key commitment.
Bytes make_p2sig_locking_script_commitment(SignatureAlgorithm alg, const Bytes& commitment);

struct ParsedLockingScript {
    SignatureAlgorithm algorithm = SignatureAlgorithm::kNone;
    Bytes commitment;
};

bool parse_p2sig_locking_script(const Bytes& script, ParsedLockingScript& out);
bool locking_script_matches_key(const Bytes& locking_script, SignatureAlgorithm alg,
                                const Bytes& public_key);

} // namespace aurelia
