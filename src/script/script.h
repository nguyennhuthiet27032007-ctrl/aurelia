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
// the one-time key. Amounts remain public in v2 (see wallet.h F82).
constexpr uint8_t kScriptVersionAnon = 0x02;
// F83 confidential outputs: same header, payload =
//   value_commitment(33) || proof_len u16le || range_proof || sealed_box
// where sealed_box carries (one-time seed || value || blinding) for the
// recipient. The output's plaintext `value` field is 0 on chain; the
// real value lives only inside the Pedersen commitment (see ct.h).
constexpr uint8_t kScriptVersionConfidential = 0x03;
// F84 ring-capable confidential outputs: v3 payload plus a trailing
// 33-byte ring public key (secp256k1) enabling MLSAG ring spends.
constexpr uint8_t kScriptVersionRingCT = 0x04;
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
// Builds a v3 confidential script (payload layout documented above).
Bytes make_ct_locking_script(SignatureAlgorithm alg, const Bytes& commitment, const Bytes& payload);
// Builds a v4 ring-capable confidential script (v3 payload + ring pubkey).
Bytes make_ring_locking_script(SignatureAlgorithm alg, const Bytes& commitment, const Bytes& payload);

struct ParsedLockingScript {
    SignatureAlgorithm algorithm = SignatureAlgorithm::kNone;
    Bytes commitment;
    bool anonymous = false;    // F82/F83: version 0x02 / 0x03
    bool confidential = false; // F83/F84: version 0x03 / 0x04
    bool ring = false;         // F84: version 0x04
    Bytes payload;             // F82/F83: v2/v3 payload (empty for v1)
};

// F83: split a v3 payload into value commitment / range proof / sealed box.
struct CtPayloadParts {
    Bytes value_commitment;
    Bytes range_proof;
    Bytes sealed;
    Bytes ring_pubkey; // F84: v4 only (empty for v3)
};
bool parse_ct_payload(const Bytes& payload, CtPayloadParts& out);
// F84: v4 payload = v3 fields with ring_pubkey(33) appended after sealed.
bool parse_ct_payload_v4(const Bytes& payload, CtPayloadParts& out);

bool parse_p2sig_locking_script(const Bytes& script, ParsedLockingScript& out);
bool locking_script_matches_key(const Bytes& locking_script, SignatureAlgorithm alg,
                                const Bytes& public_key);

} // namespace aurelia
