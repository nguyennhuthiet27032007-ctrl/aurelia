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

namespace {
Bytes make_versioned_locking_script(uint8_t version, SignatureAlgorithm alg,
                                    const Bytes& commitment, const Bytes& payload) {
    if (commitment.size() != kScriptCommitmentLen || payload.empty() ||
        !signature_algorithm_known(alg)) {
        return {};
    }
    Writer w;
    w.u8(version);
    w.u16(static_cast<uint16_t>(alg));
    w.u8(kScriptCommitmentLen);
    w.bytes(commitment);
    w.bytes(payload);
    return w.take();
}
} // namespace

Bytes make_anon_locking_script(SignatureAlgorithm alg, const Bytes& commitment,
                               const Bytes& payload) {
    return make_versioned_locking_script(kScriptVersionAnon, alg, commitment, payload);
}

Bytes make_ct_locking_script(SignatureAlgorithm alg, const Bytes& commitment,
                             const Bytes& payload) {
    return make_versioned_locking_script(kScriptVersionConfidential, alg, commitment, payload);
}

Bytes make_ring_locking_script(SignatureAlgorithm alg, const Bytes& commitment,
                               const Bytes& payload) {
    return make_versioned_locking_script(kScriptVersionRingCT, alg, commitment, payload);
}

bool parse_p2sig_locking_script(const Bytes& script, ParsedLockingScript& out) {
    // Reader throws SerializeError on truncated input; a short or malformed
    // locking script (e.g. from an untrusted block) must be a clean rejection,
    // never an exception escaping validation.
    try {
        Reader r(script);
        const uint8_t version = r.u8();
        if (version != kScriptVersionP2Sig && version != kScriptVersionAnon &&
            version != kScriptVersionConfidential && version != kScriptVersionRingCT) {
            return false;
        }
        uint16_t alg = r.u16();
        uint8_t len = r.u8();
        if (!signature_algorithm_known(static_cast<SignatureAlgorithm>(alg))) return false;
        if (len != kScriptCommitmentLen) return false;
        Bytes commitment = r.bytes(len);
        Bytes payload;
        if (version == kScriptVersionAnon || version == kScriptVersionConfidential ||
            version == kScriptVersionRingCT) {
            if (r.remaining() < 1) return false; // payload is mandatory in v2/v3
            payload = r.bytes(r.remaining());
        } else if (r.remaining() != 0) {
            return false;
        }
        out.algorithm = static_cast<SignatureAlgorithm>(alg);
        out.commitment = std::move(commitment);
        out.anonymous = version != kScriptVersionP2Sig;
        out.confidential = version == kScriptVersionConfidential || version == kScriptVersionRingCT;
        out.ring = version == kScriptVersionRingCT;
        out.payload = std::move(payload);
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


bool parse_ct_payload(const Bytes& payload, CtPayloadParts& out) {
    // Layout: value_commitment(33) || proof_len u16le || range_proof || sealed
    if (payload.size() < 33 + 2) return false;
    out.value_commitment.assign(payload.begin(), payload.begin() + 33);
    const size_t proof_len =
        static_cast<size_t>(payload[33]) | (static_cast<size_t>(payload[34]) << 8);
    if (payload.size() < 33 + 2 + proof_len + 1) return false;
    out.range_proof.assign(payload.begin() + 35, payload.begin() + 35 + proof_len);
    out.sealed.assign(payload.begin() + 35 + proof_len, payload.end());
    return !out.sealed.empty();
}


bool parse_ct_payload_v4(const Bytes& payload, CtPayloadParts& out) {
    // Layout: value_commitment(33) || proof_len u16le || range_proof ||
    //         sealed || ring_pubkey(33)
    if (payload.size() < 33 + 2 + 33) return false;
    out.ring_pubkey.assign(payload.end() - 33, payload.end());
    Bytes body(payload.begin(), payload.end() - 33);
    CtPayloadParts core;
    if (!parse_ct_payload(body, core)) return false;
    out.value_commitment = core.value_commitment;
    out.range_proof = core.range_proof;
    out.sealed = core.sealed;
    return true;
}

} // namespace aurelia

