#pragma once

#include <cstdint>
#include <optional>

#include "crypto/signature.h"
#include "util/bytes.h"
#include "util/serialize.h"

namespace aurelia {

constexpr uint8_t kScriptVersionP2Sig = 0x01;
// F82 anonymous (one-time) outputs: same header as v1 plus an opaque
// payload carrying the sealed one-time seed for the recipient. The
// commitment is over a fresh one-time public key, so the output is
// unlinkable to the recipient's long-term key; spending reveals only
// the one-time key. Amounts remain public (see wallet.h F82 notes).
constexpr uint8_t kScriptVersionAnon = 0x02;
constexpr uint8_t kScriptCommitmentLen = 32;

// Locking script layout (all integers little-endian):
//   version u8 = 0x01 (public) / 0x02 (anonymous one-time)
//   algorithm u16
//   commitment_len u8 = 32
//   commitment 32 bytes = SHA3-512("AUR-PUBKEY-v1" || alg || pubkey)[0..32)
//   v2 only: payload = remainder bytes (sealed one-time seed, >= 1 byte)
Bytes make_p2sig_locking_script(SignatureAlgorithm alg, const Bytes& public_key);
// Builds the same script layout directly from a 32-byte public-key commitment.
Bytes make_p2sig_locking_script_commitment(SignatureAlgorithm alg, const Bytes& commitment);
// Builds a v2 anonymous script from a commitment + opaque payload.
Bytes make_anon_locking_script(SignatureAlgorithm alg, const Bytes& commitment, const Bytes& payload);

struct ParsedLockingScript {
    SignatureAlgorithm algorithm = SignatureAlgorithm::kNone;
    Bytes commitment;
    bool anonymous = false; // F82: version 0x02
    Bytes payload;          // F82: v2 sealed payload (empty for v1)
};

bool parse_p2sig_locking_script(const Bytes& script, ParsedLockingScript& out);
bool locking_script_matches_key(const Bytes& locking_script, SignatureAlgorithm alg,
                                const Bytes& public_key);

} // namespace aurelia
