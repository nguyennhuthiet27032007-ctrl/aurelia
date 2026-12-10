#include "script/script.h"

namespace aurelia {

Bytes make_p2sig_locking_script(SignatureAlgorithm alg, const Bytes& public_key) {
    Bytes commitment = public_key_commitment(alg, public_key, kScriptCommitmentLen);
    return make_p2sig_locking_script_commitment(alg, commitment);
}

Bytes make_p2sig_locking_script_commitment(SignatureAlgorithm alg, const Bytes& commitment) {
    if (commitment.size() != kScriptCommitmentLen) return {};
    Writer w;
    w.u8(kScriptVersionP2Sig);
    w.u16(static_cast<uint16_t>(alg));
    w.u8(kScriptCommitmentLen);
    w.bytes(commitment);
    return w.take();
}

bool parse_p2sig_locking_script(const Bytes& script, ParsedLockingScript& out) {
    // Reader throws SerializeError on truncated input; a short or malformed
    // locking script (e.g. from an untrusted block) must be a clean rejection,
    // never an exception escaping validation.
    try {
        Reader r(script);
        if (r.u8() != kScriptVersionP2Sig) return false;
        uint16_t alg = r.u16();
        uint8_t len = r.u8();
        if (!signature_algorithm_known(static_cast<SignatureAlgorithm>(alg))) return false;
        if (len != kScriptCommitmentLen || r.remaining() != len) return false;
        out.algorithm = static_cast<SignatureAlgorithm>(alg);
        out.commitment = r.bytes(len);
        return r.empty();
    } catch (const SerializeError&) {
        return false;
    }
}

bool locking_script_matches_key(const Bytes& locking_script, SignatureAlgorithm alg,
                                const Bytes& public_key) {
    ParsedLockingScript parsed;
    if (!parse_p2sig_locking_script(locking_script, parsed)) return false;
    if (parsed.algorithm != alg) return false;
    Bytes expected = public_key_commitment(alg, public_key, kScriptCommitmentLen);
    return expected == parsed.commitment;
}

} // namespace aurelia
