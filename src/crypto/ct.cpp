#include "crypto/ct.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include <array>
#include <memory>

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
    EcPointPtr gen_h;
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
            return;
        }
        gen_h = hash_to_point_h();
        if (!gen_h || !order || !field_p || !gen) group = nullptr;
    }
    ~EcGroup() { EC_GROUP_free(group); }
    EcGroup(const EcGroup&) = delete;
    EcGroup& operator=(const EcGroup&) = delete;

    // Nothing-up-my-sleeve H: x from SHA3-512("AUR-CT-H-v1" || counter),
    // y = sqrt(x^3 + 7) mod p (secp256k1 p == 3 mod 4, so the sqrt is
    // rhs^((p+1)/4)); even y chosen. Deterministic and public.
    EcPointPtr hash_to_point_h() {
        EcPointPtr pt = new_point(group);
        BnCtxPtr ctx(BN_CTX_new());
        BnPtr exp(BN_new());
        BN_copy(exp.get(), field_p.get());
        BN_add_word(exp.get(), 1);
        BN_rshift(exp.get(), exp.get(), 2); // (p + 1) / 4
        for (uint32_t counter = 0; counter < 1000; ++counter) {
            Bytes msg;
            const char* domain = "AUR-CT-H-v1";
            msg.insert(msg.end(), domain, domain + 11);
            msg.insert(msg.end(), reinterpret_cast<const uint8_t*>(&counter),
                       reinterpret_cast<const uint8_t*>(&counter) + 4);
            Hash512 digest = sha3_512(msg);
            BnPtr x(BN_new());
            BN_bin2bn(digest.data(), 32, x.get());
            if (BN_cmp(x.get(), field_p.get()) >= 0) continue;
            BnPtr rhs(BN_new());
            BnPtr tmp(BN_new());
            BN_mod_mul(tmp.get(), x.get(), x.get(), field_p.get(), ctx.get());
            BN_mod_mul(rhs.get(), tmp.get(), x.get(), field_p.get(), ctx.get());
            BN_mod_add(rhs.get(), rhs.get(), BN_value_one(), field_p.get(), ctx.get());
            BnPtr y(BN_new());
            BN_mod_exp(y.get(), rhs.get(), exp.get(), field_p.get(), ctx.get());
            BnPtr y2(BN_new());
            BN_mod_mul(y2.get(), y.get(), y.get(), field_p.get(), ctx.get());
            if (BN_cmp(y2.get(), rhs.get()) != 0) continue; // no sqrt for this x
            if (BN_is_odd(y.get())) BN_sub(y.get(), field_p.get(), y.get());
            // y is even by construction (odd case negated above).
            (void)y;
            if (EC_POINT_set_compressed_coordinates(group, pt.get(), x.get(), 0, ctx.get()) !=
                1) {
                continue;
            }
            if (EC_POINT_is_on_curve(group, pt.get(), ctx.get()) == 1) return pt;
        }
        return nullptr;
    }
};

EcGroup& ec() {
    static EcGroup g;
    return g;
}

bool ec_ready() {
    EcGroup& e = ec();
    return e.group != nullptr && e.gen_h != nullptr;
}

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
        // Never silently emit a zero/weak blinding (it would leak the
        // bit it blinds): fall back to RAND_bytes with rejection.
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
    Bytes out(kCtScalarSize, 0);
    BN_bn2binpad(s, out.data(), static_cast<int>(out.size()));
    return out;
}

bool point_to_bytes(const EC_POINT* p, Bytes& out) {
    out.assign(kCtPointSize, 0);
    BnCtxPtr ctx(BN_CTX_new());
    if (EC_POINT_is_at_infinity(ec().group, p)) return true; // all-zero = infinity
    const size_t n = EC_POINT_point2oct(ec().group, p, POINT_CONVERSION_COMPRESSED, out.data(),
                                        out.size(), ctx.get());
    return n == kCtPointSize;
}

EcPointPtr point_from_bytes(const Bytes& b) {
    EcPointPtr p = new_point(ec().group);
    BnCtxPtr ctx(BN_CTX_new());
    if (b.size() != kCtPointSize) return nullptr;
    bool all_zero = true;
    for (uint8_t v : b) all_zero = all_zero && v == 0;
    if (all_zero) return p; // infinity
    if (EC_POINT_oct2point(ec().group, p.get(), b.data(), b.size(), ctx.get()) != 1) {
        return nullptr;
    }
    if (EC_POINT_is_on_curve(ec().group, p.get(), ctx.get()) != 1) return nullptr;
    return p;
}

// out = (scalar mod n) * point
bool mul_point(EcPointPtr& out, const EC_POINT* point, const BIGNUM* scalar) {
    BnCtxPtr ctx(BN_CTX_new());
    BnPtr red(BN_new());
    BN_mod(red.get(), scalar, ec().order.get(), ctx.get());
    out = new_point(ec().group);
    return EC_POINT_mul(ec().group, out.get(), nullptr, point, red.get(), ctx.get()) == 1;
}

// out = value*G + blinding*H
bool commit_point(EcPointPtr& out, const BIGNUM* value, const BIGNUM* blinding) {
    BnCtxPtr ctx(BN_CTX_new());
    EcPointPtr ph;
    if (!mul_point(ph, ec().gen_h.get(), blinding)) return false;
    out = new_point(ec().group);
    if (EC_POINT_mul(ec().group, out.get(), value, nullptr, nullptr, ctx.get()) != 1) {
        return false;
    }
    return EC_POINT_add(ec().group, out.get(), out.get(), ph.get(), ctx.get()) == 1;
}

BnPtr challenge_scalar(const Bytes& value_commitment, uint32_t bit_index, const Bytes& a0,
                       const Bytes& a1) {
    Bytes msg;
    const char* domain = "AUR-CT-RANGE-v1";
    msg.insert(msg.end(), domain, domain + 15);
    msg.insert(msg.end(), value_commitment.begin(), value_commitment.end());
    msg.insert(msg.end(), reinterpret_cast<const uint8_t*>(&bit_index),
               reinterpret_cast<const uint8_t*>(&bit_index) + 4);
    msg.insert(msg.end(), a0.begin(), a0.end());
    msg.insert(msg.end(), a1.begin(), a1.end());
    Hash512 digest = sha3_512(msg);
    return scalar_from_bytes(Bytes(digest.begin(), digest.begin() + 32));
}

bool point_add(EcPointPtr& out, const EC_POINT* a, const EC_POINT* b) {
    BnCtxPtr ctx(BN_CTX_new());
    out = new_point(ec().group);
    return EC_POINT_add(ec().group, out.get(), a, b, ctx.get()) == 1;
}

bool point_neg_add(EcPointPtr& out, const EC_POINT* a, const EC_POINT* b) {
    // out = a - b
    BnCtxPtr ctx(BN_CTX_new());
    EcPointPtr neg = new_point(ec().group);
    EC_POINT_copy(neg.get(), b);
    EC_POINT_invert(ec().group, neg.get(), ctx.get());
    return point_add(out, a, neg.get());
}

} // namespace

Bytes ct_random_scalar() {
    if (!ec_ready()) return {};
    return scalar_to_bytes(random_scalar().get());
}

Bytes pedersen_commit(uint64_t value, const Bytes& blinding32) {
    if (!ec_ready() || blinding32.size() != kCtScalarSize) return {};
    unsigned char vb[8];
    for (int i = 0; i < 8; ++i) vb[i] = static_cast<unsigned char>(value >> (8 * i));
    BnPtr v(BN_new());
    BN_lebin2bn(vb, 8, v.get());
    BnPtr r = scalar_from_bytes(blinding32);
    EcPointPtr pt;
    if (!commit_point(pt, v.get(), r.get())) return {};
    Bytes out;
    return point_to_bytes(pt.get(), out) ? out : Bytes{};
}

Bytes ct_public_commitment(uint64_t value) {
    return pedersen_commit(value, Bytes(kCtScalarSize, 0));
}

bool ct_create_range_proof(uint64_t value, const Bytes& blinding32, Bytes& value_commitment_out,
                           Bytes& proof_out) {
    if (!ec_ready() || blinding32.size() != kCtScalarSize) return false;
    value_commitment_out = pedersen_commit(value, blinding32);
    if (value_commitment_out.size() != kCtPointSize) return false;
    EcGroup& e = ec();
    BnCtxPtr ctx(BN_CTX_new());
    Bytes proof;
    proof.reserve(kCtRangeProofSize);
    std::array<BnPtr, 64> bit_blindings;
    std::array<EcPointPtr, 64> bit_points;
    // The outer blinding must equal sum(2^i * r_i) for the verifier's
    // sum check: pick r_0..r_62 randomly and derive r_63 from the
    // caller-supplied blinding.
    {
        BnPtr acc(BN_new());
        BN_set_word(acc.get(), 0);
        BnPtr target = scalar_from_bytes(blinding32);
        for (uint32_t i = 0; i < 63; ++i) {
            bit_blindings[i] = random_scalar();
            BnPtr pow2(BN_new());
            BN_set_word(pow2.get(), 1);
            BN_lshift(pow2.get(), pow2.get(), i);
            BnPtr term(BN_new());
            BN_mod_mul(term.get(), bit_blindings[i].get(), pow2.get(), e.order.get(),
                       ctx.get());
            BN_mod_add(acc.get(), acc.get(), term.get(), e.order.get(), ctx.get());
        }
        bit_blindings[63].reset(BN_new());
        BN_mod_sub(bit_blindings[63].get(), target.get(), acc.get(), e.order.get(), ctx.get());
        // r_63 enters the sum with weight 2^63: divide it out.
        BnPtr pow63(BN_new());
        BN_set_word(pow63.get(), 1);
        BN_lshift(pow63.get(), pow63.get(), 63);
        BnPtr inv63(BN_new());
        BN_mod_inverse(inv63.get(), pow63.get(), e.order.get(), ctx.get());
        BN_mod_mul(bit_blindings[63].get(), bit_blindings[63].get(), inv63.get(),
                   e.order.get(), ctx.get());
    }
    for (uint32_t i = 0; i < 64; ++i) {
        const uint64_t bit = (value >> i) & 1ULL;
        BnPtr bv(BN_new());
        BN_set_word(bv.get(), static_cast<BN_ULONG>(bit));
        if (!commit_point(bit_points[i], bv.get(), bit_blindings[i].get())) return false;
        Bytes enc;
        if (!point_to_bytes(bit_points[i].get(), enc)) return false;
        proof.insert(proof.end(), enc.begin(), enc.end());
    }
    for (uint32_t i = 0; i < 64; ++i) {
        const uint64_t bit = (value >> i) & 1ULL;
        const BIGNUM* ri = bit_blindings[i].get();
        // Real branch: A_real = w*H.
        BnPtr w = random_scalar();
        EcPointPtr a_real;
        if (!mul_point(a_real, e.gen_h.get(), w.get())) return false;
        // Simulated branch (1-bit): A_sim = z_sim*H - e_sim*(C_i - (1-bit)*G)
        BnPtr e_sim = random_scalar();
        BnPtr z_sim = random_scalar();
        EcPointPtr target; // C_i - (1-bit)*G
        if (bit == 0) {
            if (!point_neg_add(target, bit_points[i].get(), e.gen.get())) return false;
        } else {
            target = new_point(e.group);
            EC_POINT_copy(target.get(), bit_points[i].get());
        }
        EcPointPtr a_sim;
        {
            EcPointPtr zh;
            if (!mul_point(zh, e.gen_h.get(), z_sim.get())) return false;
            EcPointPtr ec_part;
            if (!mul_point(ec_part, target.get(), e_sim.get())) return false;
            if (!point_neg_add(a_sim, zh.get(), ec_part.get())) return false;
        }
        Bytes real_enc, sim_enc;
        if (!point_to_bytes(a_real.get(), real_enc) || !point_to_bytes(a_sim.get(), sim_enc)) {
            return false;
        }
        const Bytes& enc0 = bit == 0 ? real_enc : sim_enc;
        const Bytes& enc1 = bit == 1 ? real_enc : sim_enc;
        BnPtr echal = challenge_scalar(value_commitment_out, i, enc0, enc1);
        BnPtr e_real(BN_new());
        BN_mod_sub(e_real.get(), echal.get(), e_sim.get(), e.order.get(), ctx.get());
        BnPtr z_real(BN_new());
        BN_mod_mul(z_real.get(), e_real.get(), ri, e.order.get(), ctx.get());
        BN_mod_add(z_real.get(), z_real.get(), w.get(), e.order.get(), ctx.get());
        const BnPtr& e0 = bit == 0 ? e_real : e_sim;
        const BnPtr& z0 = bit == 0 ? z_real : z_sim;
        const BnPtr& z1 = bit == 1 ? z_real : z_sim;
        proof.insert(proof.end(), enc0.begin(), enc0.end());
        proof.insert(proof.end(), enc1.begin(), enc1.end());
        Bytes e0b = scalar_to_bytes(e0.get());
        Bytes z0b = scalar_to_bytes(z0.get());
        Bytes z1b = scalar_to_bytes(z1.get());
        proof.insert(proof.end(), e0b.begin(), e0b.end());
        proof.insert(proof.end(), z0b.begin(), z0b.end());
        proof.insert(proof.end(), z1b.begin(), z1b.end());
    }
    if (proof.size() != kCtRangeProofSize) return false;
    proof_out = std::move(proof);
    return true;
}

bool ct_verify_range_proof(const Bytes& value_commitment33, const Bytes& proof) {
    if (!ec_ready() || value_commitment33.size() != kCtPointSize ||
        proof.size() != kCtRangeProofSize) {
        return false;
    }
    EcGroup& e = ec();
    BnCtxPtr ctx(BN_CTX_new());
    EcPointPtr cval = point_from_bytes(value_commitment33);
    if (!cval) return false;
    // Sum check: sum_i 2^i * C_i == C.
    {
        EcPointPtr sum = new_point(e.group); // infinity
        for (uint32_t i = 0; i < 64; ++i) {
            Bytes enc(proof.begin() + i * kCtPointSize,
                      proof.begin() + (i + 1) * kCtPointSize);
            EcPointPtr ci = point_from_bytes(enc);
            if (!ci) return false;
            BnPtr two_pow(BN_new());
            BN_set_word(two_pow.get(), 1);
            BN_lshift(two_pow.get(), two_pow.get(), i);
            EcPointPtr scaled;
            if (!mul_point(scaled, ci.get(), two_pow.get())) return false;
            EcPointPtr next;
            if (!point_add(next, sum.get(), scaled.get())) return false;
            sum = std::move(next);
        }
        if (EC_POINT_cmp(e.group, sum.get(), cval.get(), ctx.get()) != 0) return false;
    }
    const size_t rec_off = 64 * kCtPointSize;
    constexpr size_t kRec = 2 * 33 + 3 * 32;
    for (uint32_t i = 0; i < 64; ++i) {
        const uint8_t* rec = proof.data() + rec_off + i * kRec;
        Bytes a0(rec, rec + 33);
        Bytes a1(rec + 33, rec + 66);
        Bytes e0b(rec + 66, rec + 98);
        Bytes z0b(rec + 98, rec + 130);
        Bytes z1b(rec + 130, rec + 162);
        Bytes enc_ci(proof.begin() + i * kCtPointSize,
                     proof.begin() + (i + 1) * kCtPointSize);
        EcPointPtr ci = point_from_bytes(enc_ci);
        EcPointPtr pa0 = point_from_bytes(a0);
        EcPointPtr pa1 = point_from_bytes(a1);
        if (!ci || !pa0 || !pa1) return false;
        BnPtr echal = challenge_scalar(value_commitment33, i, a0, a1);
        BnPtr e0 = scalar_from_bytes(e0b);
        BnPtr z0 = scalar_from_bytes(z0b);
        BnPtr z1 = scalar_from_bytes(z1b);
        BnPtr e1(BN_new());
        BN_mod_sub(e1.get(), echal.get(), e0.get(), e.order.get(), ctx.get());
        // A0 == z0*H - e0*C_i
        {
            EcPointPtr lhs;
            if (!mul_point(lhs, e.gen_h.get(), z0.get())) return false;
            EcPointPtr rhs;
            if (!mul_point(rhs, ci.get(), e0.get())) return false;
            EcPointPtr expect;
            if (!point_neg_add(expect, lhs.get(), rhs.get())) return false;
            if (EC_POINT_cmp(e.group, expect.get(), pa0.get(), ctx.get()) != 0) {
                return false;
            }
        }
        // A1 == z1*H - e1*(C_i - G)
        {
            EcPointPtr target;
            if (!point_neg_add(target, ci.get(), e.gen.get())) return false;
            EcPointPtr lhs;
            if (!mul_point(lhs, e.gen_h.get(), z1.get())) return false;
            EcPointPtr rhs;
            if (!mul_point(rhs, target.get(), e1.get())) return false;
            EcPointPtr expect;
            if (!point_neg_add(expect, lhs.get(), rhs.get())) return false;
            if (EC_POINT_cmp(e.group, expect.get(), pa1.get(), ctx.get()) != 0) {
                return false;
            }
        }
    }
    return true;
}

bool ct_balance_ok(const std::vector<Bytes>& in_commitments,
                   const std::vector<Bytes>& out_commitments, const Bytes& excess32,
                   uint64_t fee) {
    if (!ec_ready() || excess32.size() != kCtScalarSize) return false;
    EcPointPtr lhs = new_point(ec().group);
    for (const Bytes& enc : in_commitments) {
        EcPointPtr p = point_from_bytes(enc);
        if (!p) return false;
        EcPointPtr next;
        if (!point_add(next, lhs.get(), p.get())) return false;
        lhs = std::move(next);
    }
    EcPointPtr rhs = new_point(ec().group);
    for (const Bytes& enc : out_commitments) {
        EcPointPtr p = point_from_bytes(enc);
        if (!p) return false;
        EcPointPtr next;
        if (!point_add(next, rhs.get(), p.get())) return false;
        rhs = std::move(next);
    }
    BnPtr x = scalar_from_bytes(excess32);
    EcPointPtr xh;
    if (!mul_point(xh, ec().gen_h.get(), x.get())) return false;
    EcPointPtr total;
    if (!point_add(total, rhs.get(), xh.get())) return false;
    if (fee != 0) {
        unsigned char vb[8];
        for (int i = 0; i < 8; ++i) vb[i] = static_cast<unsigned char>(fee >> (8 * i));
        BnPtr feeb(BN_new());
        BN_lebin2bn(vb, 8, feeb.get());
        EcPointPtr fg(new_point(ec().group));
        BnCtxPtr fctx(BN_CTX_new());
        if (EC_POINT_mul(ec().group, fg.get(), feeb.get(), nullptr, nullptr, fctx.get()) != 1) {
            return false;
        }
        EcPointPtr total2;
        if (!point_add(total2, total.get(), fg.get())) return false;
        total = std::move(total2);
    }
    BnCtxPtr ctx(BN_CTX_new());
    return EC_POINT_cmp(ec().group, lhs.get(), total.get(), ctx.get()) == 0;
}


Bytes ct_excess_for(const std::vector<Bytes>& in_blindings,
                    const std::vector<Bytes>& out_blindings) {
    if (!ec_ready()) return {};
    EcGroup& e = ec();
    BnCtxPtr ctx(BN_CTX_new());
    BnPtr acc(BN_new());
    BN_set_word(acc.get(), 0);
    auto add = [&](const Bytes& b, bool subtract) {
        if (b.empty()) return;
        BnPtr v = scalar_from_bytes(b);
        if (subtract) {
            BN_mod_sub(acc.get(), acc.get(), v.get(), e.order.get(), ctx.get());
        } else {
            BN_mod_add(acc.get(), acc.get(), v.get(), e.order.get(), ctx.get());
        }
    };
    for (const Bytes& b : in_blindings) add(b, false);
    for (const Bytes& b : out_blindings) add(b, true);
    return scalar_to_bytes(acc.get());
}

} // namespace aurelia
