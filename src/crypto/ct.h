#pragma once

#include <cstdint>
#include <vector>

#include "util/bytes.h"

namespace aurelia {

// ---------------------------------------------------------------------------
// F83 confidential amounts for anonymous payments (script v3).
//
// Pedersen commitments over secp256k1 (OpenSSL EC): C = v*G + r*H, with
// G the curve generator and H a nothing-up-my-sleeve point (hash-to-curve,
// domain "AUR-CT-H-v1"). Commitments are additively homomorphic, so a
// transaction balances iff sum(in) == sum(out) + excess*H for a witness
// excess scalar known only to the signer — values never appear on chain.
// Public (non-CT) coins participate with blinding 0: C = value*G.
//
// Range proofs: each CT output carries a proof that its value lies in
// [0, 2^64). Construction: the value is decomposed into 64 bit
// commitments C_i = b_i*G + r_i*H with sum(2^i * C_i) == C, and each bit
// carries a Fiat-Shamir OR-proof (Sigma protocol) that C_i opens to 0 or
// to G. Sound under the discrete-log assumption; proof size is
// 64 * (33B bit commitment + 162B OR proof) = 12.480 bytes per output
// (v1 sizing tradeoff, documented in F83 report).
// ---------------------------------------------------------------------------

constexpr size_t kCtPointSize = 33;        // compressed secp256k1 point
constexpr size_t kCtScalarSize = 32;       // scalar mod group order
constexpr size_t kCtRangeProofSize = 64 * (33 + 2 * 33 + 3 * 32);

// C = value*G + blinding*H (blinding is a 32-byte big-endian scalar).
// Empty return on failure. The all-zero 33-byte encoding is the point
// at infinity (only reachable for value==0 && blinding==0).
Bytes pedersen_commit(uint64_t value, const Bytes& blinding32);

// Commitment for a public plaintext value: pedersen_commit(value, 0).
Bytes ct_public_commitment(uint64_t value);

// Creates value commitment + range proof for `value` opened by
// `blinding32`. False on failure.
bool ct_create_range_proof(uint64_t value, const Bytes& blinding32,
                           Bytes& value_commitment_out, Bytes& proof_out);

// Verifies a range proof against a 33-byte value commitment.
bool ct_verify_range_proof(const Bytes& value_commitment33, const Bytes& proof);

// Balance equation: sum(in_commitments) == sum(out_commitments) +
// fee*G + excess*H, excess a 32-byte big-endian scalar. All
// commitments are 33-byte compressed points (all-zero encodes
// infinity). F84: fee is the explicit CT transaction fee (0 = F83).
bool ct_balance_ok(const std::vector<Bytes>& in_commitments,
                   const std::vector<Bytes>& out_commitments, const Bytes& excess32,
                   uint64_t fee = 0);

// Random 32-byte scalar in [0, group_order).
Bytes ct_random_scalar();

// Excess blinding for a CT transaction: (sum(in_blindings) -
// sum(out_blindings)) mod group order. Empty 32-byte entries count as 0.
Bytes ct_excess_for(const std::vector<Bytes>& in_blindings,
                    const std::vector<Bytes>& out_blindings);

} // namespace aurelia
