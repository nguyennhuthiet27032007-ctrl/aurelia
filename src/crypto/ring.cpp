#include "crypto/ring.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include <memory>
#include <set>

#include "crypto/hash.h"

namespace aurelia {
namespace {

struct BnCtxFree {
    void operator()(BN_CTX* p) const { BN_CTX_free(p); }
};
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxFree>;

struct BnFree {
    void operator()(BIGNUM* p) const { BN_free(p); }
};
using BnPtr = std::unique_ptr<BIGNUM, BnFree>;

struct EcPointFree {
    void operator()(EC_POINT* p) const { EC_POINT_free(p); }
};
using EcPointPtr = std::unique_ptr<EC_POINT, EcPointFree>;

EcPointPtr new_point(EC_GROUP* g) { return EcPointPtr(EC_POINT_new(g)); }

struct EcGroup {
    EC_GROUP* group = nullptr;
    BnPtr order;
    BnPtr field_p;
    EcPointPtr gen;
    EcGroup() {
        group = EC_GROUP_new_by_curve_name(NID_secp256k1);
        if (!group) return;
        order.reset(BN_new());
        field_p.reset(BN_new());
        gen.reset(EC_POINT_new(group));
        if (!EC_GROUP_get_order(group, order.get(), nullptr) ||
            !EC_GROUP_get_curve(group, field_p.get(), nullptr, nullptr, nullptr) ||
            EC_GROUP_get0_generator(group) == nullptr ||
            EC_POINT_copy(gen.get(), EC_GROUP_get0_generator(group)) != 1) {
            group = nullptr;
        }
    }
    ~EcGroup() { EC_GROUP_free(group); }
    EcGroup(const EcGroup&) = delete;
    EcGroup& operator=(const EcGroup&) = delete;
};

EcGroup& ec() {
    static EcGroup g;
    return g;
}

bool ec_ready() { return ec().group != nullptr; }

BnPtr scalar_from_bytes(const Bytes& b) {
    BnPtr s(BN_new());
    if (!b.empty()) BN_bin2bn(b.data(), static_cast<int>(b.size()), s.get());
    BnCtxPtr ctx(BN_CTX_new());
    BN_mod(s.get(), s.get(), ec().order.get(), ctx.get());
    return s;
}

BnPtr random_scalar() {
    BnPtr s(BN_new());
    if (BN_rand_range(s.get(), ec().order.get()) != 1) {
        unsigned char buf[32];
        do {
            if (RAND_bytes(buf, sizeof(buf)) != 1) continue;
            BN_bin2bn(buf, sizeof(buf), s.get());
        } while (BN_cmp(s.get(), ec().order.get()) >= 0);
        BnCtxPtr ctx(BN_CTX_new());
        BN_mod(s.get(), s.get(), ec().order.get(), ctx.get());
    }
    return s;
}

Bytes scalar_to_bytes(const BIGNUM* s) {
    Bytes out(32, 0);
    BN_bn2binpad(s, out.data(), 32);
    return out;
}

bool point_to_bytes(const EC_POINT* p, Bytes& out) {
    out.assign(33, 0);
    BnCtxPtr ctx(BN_CTX_new());
    if (EC_POINT_is_at_infinity(ec().group, p)) return true;
    return EC_POINT_point2oct(ec().group, p, POINT_CONVERSION_COMPRESSED, out.data(), 33,
                              ctx.get()) == 33;
}

EcPointPtr point_from_bytes(const Bytes& b) {
    EcPointPtr p = new_point(ec().group);
    BnCtxPtr ctx(BN_CTX_new());
    if (b.size() != 33) return nullptr;
    bool all_zero = true;
    for (uint8_t v : b) all_zero = all_zero && v == 0;
    if (all_zero) return p;
    if (EC_POINT_oct2point(ec().group, p.get(), b.data(), b.size(), ctx.get()) != 1) {
        return nullptr;
    }
    if (EC_POINT_is_on_curve(ec().group, p.get(), ctx.get()) != 1) return nullptr;
    return p;
}

bool mul_point(EcPointPtr& out, const EC_POINT* point, const BIGNUM* scalar) {
    BnCtxPtr ctx(BN_CTX_new());
    BnPtr red(BN_new());
    BN_mod(red.get(), scalar, ec().order.get(), ctx.get());
    out = new_point(ec().group);
    return EC_POINT_mul(ec().group, out.get(), nullptr, point, red.get(), ctx.get()) == 1;
}

bool point_add(EcPointPtr& out, const EC_POINT* a, const EC_POINT* b) {
    BnCtxPtr ctx(BN_CTX_new());
    out = new_point(ec().group);
    return EC_POINT_add(ec().group, out.get(), a, b, ctx.get()) == 1;
}

// Deterministic hash-to-curve for a ring member public key.
EcPointPtr hash_to_point(const Bytes& pubkey33) {
    EcGroup& e = ec();
    if (!e.group) return nullptr;
    BnCtxPtr ctx(BN_CTX_new());
    BnPtr exp(BN_new());
    BN_copy(exp.get(), e.field_p.get());
    BN_add_word(exp.get(), 1);
    BN_rshift(exp.get(), exp.get(), 2); // (p + 1) / 4
    for (uint32_t counter = 0; counter < 1000; ++counter) {
        Bytes msg;
        const char* domain = "AUR-RING-HP-v1";
        msg.insert(msg.end(), domain, domain + 14);
        msg.insert(msg.end(), pubkey33.begin(), pubkey33.end());
        msg.insert(msg.end(), reinterpret_cast<const uint8_t*>(&counter),
                   reinterpret_cast<const uint8_t*>(&counter) + 4);
        Hash512 digest = sha3_512(msg);
        BnPtr x(BN_new());
        BN_bin2bn(digest.data(), 32, x.get());
        if (BN_cmp(x.get(), e.field_p.get()) >= 0) continue;
        BnPtr rhs(BN_new());
        BnPtr tmp(BN_new());
        BN_mod_mul(tmp.get(), x.get(), x.get(), e.field_p.get(), ctx.get());
        BN_mod_mul(rhs.get(), tmp.get(), x.get(), e.field_p.get(), ctx.get());
        BN_mod_add(rhs.get(), rhs.get(), BN_value_one(), e.field_p.get(), ctx.get());
        BnPtr y(BN_new());
        BN_mod_exp(y.get(), rhs.get(), exp.get(), e.field_p.get(), ctx.get());
        BnPtr y2(BN_new());
        BN_mod_mul(y2.get(), y.get(), y.get(), e.field_p.get(), ctx.get());
        if (BN_cmp(y2.get(), rhs.get()) != 0) continue;
        if (BN_is_odd(y.get())) BN_sub(y.get(), e.field_p.get(), y.get());
        EcPointPtr pt = new_point(e.group);
        if (EC_POINT_set_compressed_coordinates(e.group, pt.get(), x.get(), 0, ctx.get()) != 1) {
            continue;
        }
        if (EC_POINT_is_on_curve(e.group, pt.get(), ctx.get()) == 1) return pt;
    }
    return nullptr;
}

BnPtr mlsag_challenge(const Bytes& message32, const Bytes& pub33, const Bytes& l33,
                      const Bytes& r33, const Bytes& image33) {
    Bytes msg;
    const char* domain = "AUR-MLSAG-v1";
    msg.insert(msg.end(), domain, domain + 12);
    msg.insert(msg.end(), message32.begin(), message32.end());
    msg.insert(msg.end(), pub33.begin(), pub33.end());
    msg.insert(msg.end(), l33.begin(), l33.end());
    msg.insert(msg.end(), r33.begin(), r33.end());
    msg.insert(msg.end(), image33.begin(), image33.end());
    Hash512 digest = sha3_512(msg);
    return scalar_from_bytes(Bytes(digest.begin(), digest.begin() + 32));
}

} // namespace

Bytes ring_secret_from_seed(const Bytes& seed32) {
    if (seed32.size() != 32 || !ec_ready()) return {};
    Bytes msg;
    const char* domain = "AUR-RING-SECRET-v1";
    msg.insert(msg.end(), domain, domain + 18);
    msg.insert(msg.end(), seed32.begin(), seed32.end());
    Hash512 digest = sha3_512(msg);
    BnPtr s = scalar_from_bytes(Bytes(digest.begin(), digest.begin() + 32));
    return scalar_to_bytes(s.get());
}

Bytes ring_pubkey_from_secret(const Bytes& secret32) {
    if (!ec_ready() || secret32.size() != 32) return {};
    BnPtr s = scalar_from_bytes(secret32);
    if (BN_is_zero(s.get())) return {};
    EcPointPtr p;
    if (!mul_point(p, ec().gen.get(), s.get())) return {};
    Bytes out;
    return point_to_bytes(p.get(), out) ? out : Bytes{};
}

Bytes ring_message_for(const Transaction& tx, size_t input_index) {
    Bytes msg;
    const char* domain = "AUR-RING-MSG-v1";
    msg.insert(msg.end(), domain, domain + 15);
    Hash256 id = tx.txid();
    msg.insert(msg.end(), id.begin(), id.end());
    const uint32_t idx = static_cast<uint32_t>(input_index);
    msg.insert(msg.end(), reinterpret_cast<const uint8_t*>(&idx),
               reinterpret_cast<const uint8_t*>(&idx) + 4);
    Hash512 digest = sha3_512(msg);
    return Bytes(digest.begin(), digest.begin() + 32);
}

Bytes serialize_ring_proof(const RingProofInfo& proof) {
    Bytes out;
    out.push_back(static_cast<uint8_t>(proof.members.size()));
    for (const auto& m : proof.members) out.insert(out.end(), m.begin(), m.end());
    out.insert(out.end(), proof.key_image.begin(), proof.key_image.end());
    out.insert(out.end(), proof.challenge.begin(), proof.challenge.end());
    for (const auto& s : proof.responses) out.insert(out.end(), s.begin(), s.end());
    return out;
}

bool parse_ring_proof(const Bytes& blob, RingProofInfo& out) {
    if (blob.empty()) return false;
    const size_t m = blob[0];
    if (m < 1 || m > 64) return false;
    const size_t expect = 1 + m * 33 + 33 + 32 + m * 32;
    if (blob.size() != expect) return false;
    out.members.clear();
    size_t off = 1;
    for (size_t i = 0; i < m; ++i) {
        out.members.emplace_back(blob.begin() + static_cast<std::ptrdiff_t>(off),
                                 blob.begin() + static_cast<std::ptrdiff_t>(off + 33));
        off += 33;
    }
    out.key_image.assign(blob.begin() + static_cast<std::ptrdiff_t>(off),
                         blob.begin() + static_cast<std::ptrdiff_t>(off + 33));
    off += 33;
    out.challenge.assign(blob.begin() + static_cast<std::ptrdiff_t>(off),
                         blob.begin() + static_cast<std::ptrdiff_t>(off + 32));
    off += 32;
    out.responses.clear();
    for (size_t i = 0; i < m; ++i) {
        out.responses.emplace_back(blob.begin() + static_cast<std::ptrdiff_t>(off),
                                   blob.begin() + static_cast<std::ptrdiff_t>(off + 32));
        off += 32;
    }
    return true;
}

bool ring_sign(const Bytes& message32, const std::vector<Bytes>& member_pubs, size_t signer_idx,
               const Bytes& secret32, Bytes& proof_blob_out, Bytes& key_image_out) {
    if (!ec_ready() || message32.size() != 32 || member_pubs.empty() ||
        signer_idx >= member_pubs.size() || secret32.size() != 32) {
        return false;
    }
    EcGroup& e = ec();
    BnCtxPtr ctx(BN_CTX_new());
    const size_t m = member_pubs.size();
    std::vector<EcPointPtr> pubs;
    std::vector<EcPointPtr> hp;
    std::set<Bytes> seen;
    for (const auto& enc : member_pubs) {
        EcPointPtr p = point_from_bytes(enc);
        if (!p) return false;
        if (!seen.insert(enc).second) return false; // duplicate member
        EcPointPtr h = hash_to_point(enc);
        if (!h) return false;
        pubs.push_back(std::move(p));
        hp.push_back(std::move(h));
    }
    BnPtr x = scalar_from_bytes(secret32);
    if (BN_is_zero(x.get())) return false;
    // The signer's public key must match the secret.
    {
        Bytes expect;
        EcPointPtr pp;
        if (!mul_point(pp, e.gen.get(), x.get()) || !point_to_bytes(pp.get(), expect)) {
            return false;
        }
        if (expect != member_pubs[signer_idx]) return false;
    }
    EcPointPtr image;
    if (!mul_point(image, hp[signer_idx].get(), x.get())) return false;
    Bytes image_enc;
    if (!point_to_bytes(image.get(), image_enc)) return false;
    BnPtr alpha = random_scalar();
    EcPointPtr l_signer, r_signer;
    if (!mul_point(l_signer, e.gen.get(), alpha.get())) return false;
    if (!mul_point(r_signer, hp[signer_idx].get(), alpha.get())) return false;
    Bytes l_enc, r_enc;
    if (!point_to_bytes(l_signer.get(), l_enc) || !point_to_bytes(r_signer.get(), r_enc)) {
        return false;
    }
    std::vector<BnPtr> responses(m);
    BnPtr c = mlsag_challenge(message32, member_pubs[signer_idx], l_enc, r_enc, image_enc);
    Bytes c0; // challenge arriving at index 0 (recorded when the loop reaches it)
    for (size_t k = 1; k < m; ++k) {
        const size_t i = (signer_idx + k) % m;
        if (i == 0) c0 = scalar_to_bytes(c.get());
        responses[i] = random_scalar();
        EcPointPtr li, ri;
        {
            EcPointPtr t1, t2;
            if (!mul_point(t1, e.gen.get(), responses[i].get())) return false;
            if (!mul_point(t2, pubs[i].get(), c.get())) return false;
            if (!point_add(li, t1.get(), t2.get())) return false;
            EcPointPtr u1, u2;
            if (!mul_point(u1, hp[i].get(), responses[i].get())) return false;
            if (!mul_point(u2, image.get(), c.get())) return false;
            if (!point_add(ri, u1.get(), u2.get())) return false;
        }
        Bytes le, re;
        if (!point_to_bytes(li.get(), le) || !point_to_bytes(ri.get(), re)) return false;
        c = mlsag_challenge(message32, member_pubs[i], le, re, image_enc);
    }
    if (signer_idx == 0) c0 = scalar_to_bytes(c.get()); // challenge wrapped back to 0
    BnPtr s_signer(BN_new());
    BN_mod_mul(s_signer.get(), c.get(), x.get(), e.order.get(), ctx.get());
    BN_mod_sub(s_signer.get(), alpha.get(), s_signer.get(), e.order.get(), ctx.get());
    responses[signer_idx] = std::move(s_signer);
    RingProofInfo proof;
    proof.members = member_pubs;
    proof.key_image = image_enc;
    proof.challenge = c0;
    for (auto& s : responses) proof.responses.push_back(scalar_to_bytes(s.get()));
    proof_blob_out = serialize_ring_proof(proof);
    key_image_out = image_enc;
    return true;
}

bool ring_verify(const Bytes& message32, const Bytes& expected_member_pub,
                 const Bytes& proof_blob, Bytes& key_image_out) {
    if (!ec_ready() || message32.size() != 32) return false;
    RingProofInfo proof;
    if (!parse_ring_proof(proof_blob, proof)) return false;
    EcGroup& e = ec();
    BnCtxPtr ctx(BN_CTX_new());
    const size_t m = proof.members.size();
    bool found = false;
    std::set<Bytes> seen;
    std::vector<EcPointPtr> pubs;
    std::vector<EcPointPtr> hp;
    for (const auto& enc : proof.members) {
        if (enc == expected_member_pub) found = true;
        if (!seen.insert(enc).second) return false;
        EcPointPtr p = point_from_bytes(enc);
        EcPointPtr h = p ? hash_to_point(enc) : nullptr;
        if (!p || !h) return false;
        pubs.push_back(std::move(p));
        hp.push_back(std::move(h));
    }
    if (!found) return false;
    EcPointPtr image = point_from_bytes(proof.key_image);
    if (!image) return false;
    BnPtr c = scalar_from_bytes(proof.challenge);
    for (size_t i = 0; i < m; ++i) {
        BnPtr si = scalar_from_bytes(proof.responses[i]);
        EcPointPtr li, ri;
        {
            EcPointPtr t1, t2;
            if (!mul_point(t1, e.gen.get(), si.get())) return false;
            if (!mul_point(t2, pubs[i].get(), c.get())) return false;
            if (!point_add(li, t1.get(), t2.get())) return false;
            EcPointPtr u1, u2;
            if (!mul_point(u1, hp[i].get(), si.get())) return false;
            if (!mul_point(u2, image.get(), c.get())) return false;
            if (!point_add(ri, u1.get(), u2.get())) return false;
        }
        Bytes le, re;
        if (!point_to_bytes(li.get(), le) || !point_to_bytes(ri.get(), re)) return false;
        c = mlsag_challenge(message32, proof.members[i], le, re, proof.key_image);
    }
    if (scalar_to_bytes(c.get()) != proof.challenge) return false;
    key_image_out = proof.key_image;
    return true;
}

} // namespace aurelia
