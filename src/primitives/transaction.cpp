#include "primitives/transaction.h"

#include <algorithm>
#include <string>

#include "crypto/hash.h"

namespace aurelia {

Hash256 hash_with_domain(const char* domain, const Bytes& payload) {
    Sha3512 h;
    h.update(reinterpret_cast<const uint8_t*>(domain), std::char_traits<char>::length(domain));
    h.update(payload);
    Hash512 full{};
    h.final(full);
    Hash256 out{};
    std::copy(full.begin(), full.begin() + 32, out.begin());
    return out;
}

bool Transaction::is_coinbase() const {
    return inputs.size() == 1 && inputs[0].is_coinbase() && inputs[0].signature.empty() &&
           inputs[0].public_key.empty();
}

static void serialize_input_no_witness(Writer& w, const TxInput& in) {
    in.previous.serialize(w);
    w.u32(in.sequence);
}

static void serialize_output(Writer& w, const TxOutput& out) {
    w.u64(out.value);
    w.compact_size(out.locking_script.size());
    w.bytes(out.locking_script);
}

Bytes Transaction::serialize_no_witness() const {
    Writer w;
    w.u32(version);
    w.u32(chain_id);
    w.compact_size(inputs.size());
    for (const auto& in : inputs) serialize_input_no_witness(w, in);
    w.compact_size(outputs.size());
    for (const auto& out : outputs) serialize_output(w, out);
    w.u32(lock_time);
    return w.take();
}

Bytes Transaction::serialize_full() const {
    Writer w;
    w.bytes(serialize_no_witness());
    w.compact_size(inputs.size());
    for (const auto& in : inputs) {
        w.u16(static_cast<uint16_t>(in.sig_algorithm));
        w.u8(in.sig_hash_type);
        w.compact_size(in.signature.size());
        w.bytes(in.signature);
        w.compact_size(in.public_key.size());
        w.bytes(in.public_key);
    }
    // F83/F84: optional confidential witness suffix (absent for public
    // txs, keeping their full serialization byte-identical): fee u64le
    // || excess(32). Legacy 32-byte suffixes (F83) still deserialize.
    if (!ct_excess.empty()) {
        Bytes suffix;
        for (int i = 0; i < 8; ++i) suffix.push_back(static_cast<uint8_t>(ct_fee >> (8 * i)));
        suffix.insert(suffix.end(), ct_excess.begin(), ct_excess.end());
        w.compact_size(suffix.size());
        w.bytes(suffix);
    }
    return w.take();
}

static bool deserialize_input_no_witness(Reader& r, TxInput& in) {
    if (!OutPoint::deserialize(r, in.previous)) return false;
    in.sequence = r.u32();
    return true;
}

static bool deserialize_output(Reader& r, TxOutput& out) {
    out.value = r.u64();
    size_t len = r.compact_size();
    if (len > kMaxTxSize) return false;
    out.locking_script = r.bytes(len);
    return true;
}

bool Transaction::deserialize_no_witness(const Bytes& data) {
    Reader r(data);
    try {
        version = r.u32();
        chain_id = r.u32();
        size_t in_count = r.compact_size();
        if (in_count > kMaxTxInputs) return false;
        inputs.resize(in_count);
        for (auto& in : inputs) {
            in.signature.clear();
            in.public_key.clear();
            in.sig_algorithm = SignatureAlgorithm::kNone;
            in.sig_hash_type = kSigHashAll;
            if (!deserialize_input_no_witness(r, in)) return false;
        }
        size_t out_count = r.compact_size();
        if (out_count > kMaxTxOutputs) return false;
        outputs.resize(out_count);
        for (auto& out : outputs) if (!deserialize_output(r, out)) return false;
        lock_time = r.u32();
        ct_excess.clear();
        ct_fee = 0;
        return r.empty();
    } catch (const SerializeError&) {
        return false;
    }
}

bool Transaction::deserialize_full(const Bytes& data) {
    // Full serialization = no-witness payload + witness section. The no-witness
    // payload already contains compact input/output counts, so the witness section
    // must only append per-input signature material.
    Reader r(data);
    try {
        version = r.u32();
        chain_id = r.u32();
        size_t in_count = r.compact_size();
        if (in_count > kMaxTxInputs) return false;
        inputs.resize(in_count);
        for (auto& in : inputs) {
            if (!deserialize_input_no_witness(r, in)) return false;
        }
        size_t out_count = r.compact_size();
        if (out_count > kMaxTxOutputs) return false;
        outputs.resize(out_count);
        for (auto& out : outputs) if (!deserialize_output(r, out)) return false;
        lock_time = r.u32();
        size_t witness_count = r.compact_size();
        if (witness_count != inputs.size()) return false;
        for (auto& in : inputs) {
            uint16_t alg = r.u16();
            in.sig_algorithm = static_cast<SignatureAlgorithm>(alg);
            in.sig_hash_type = r.u8();
            size_t sig_len = r.compact_size();
            if (sig_len > kMaxTxSize) return false;
            in.signature = r.bytes(sig_len);
            size_t pk_len = r.compact_size();
            if (pk_len > kMaxTxSize) return false;
            in.public_key = r.bytes(pk_len);
        }
        // F83/F84: optional confidential witness suffix.
        ct_excess.clear();
        ct_fee = 0;
        if (!r.empty()) {
            const size_t ex_len = r.compact_size();
            if (ex_len == 32) {
                ct_excess = r.bytes(ex_len); // legacy F83 form, fee 0
            } else if (ex_len == 40) {
                Bytes suffix = r.bytes(ex_len);
                uint64_t f = 0;
                for (int i = 0; i < 8; ++i) f |= static_cast<uint64_t>(suffix[i]) << (8 * i);
                ct_fee = f;
                ct_excess.assign(suffix.begin() + 8, suffix.end());
            } else {
                return false;
            }
        }
        return r.empty();
    } catch (const SerializeError&) {
        return false;
    }
}

Hash256 Transaction::txid() const {
    return hash_with_domain("AUR-TXID-v1", serialize_no_witness());
}

} // namespace aurelia
