#pragma once

#include <cstdint>
#include <vector>

#include "primitives/transaction.h"
#include "util/bytes.h"

namespace aurelia {

// ---------------------------------------------------------------------------
// F84 ring signatures (MLSAG over secp256k1) for sender anonymity.
//
// A ring spend proves ownership of ONE member key among a set of decoy
// public keys without revealing which, and publishes a key image
// I = x*Hp(P_real) that links repeat spends of the same key (double-spend
// detection) without revealing P_real. Hp is a deterministic
// hash-to-curve map (domain "AUR-RING-HP-v1").
// Ring keys live beside Ed25519 one-time keys: the ring secret is derived
// from the one-time seed (SHA3-512("AUR-RING-SECRET-v1" || seed)), so
// scanning a CT coin recovers both spend capabilities from its sealed
// payload. Consensus accepts ring spends only for v4 (ring) CT coins.
// ---------------------------------------------------------------------------

constexpr uint8_t kSigHashRing = 0x03; // TxInput.sig_hash_type for ring spends

Bytes ring_secret_from_seed(const Bytes& seed32);
Bytes ring_pubkey_from_secret(const Bytes& secret32); // 33B compressed, empty on failure

// MLSAG message for a ring input: SHA3-512("AUR-RING-MSG-v1" || txid ||
// input_index u32le). txid excludes witness, so it is stable before and
// after signing yet commits to all inputs/outputs.
Bytes ring_message_for(const Transaction& tx, size_t input_index);

struct RingProofInfo {
    std::vector<Bytes> members;  // 33B compressed pubs, ring order
    Bytes key_image;             // 33B compressed
    Bytes challenge;             // c0, 32B scalar
    std::vector<Bytes> responses; // s_i, 32B scalars
};

// Signs with secret32 (signer's scalar) at signer_idx. member_pubs are
// 33-byte compressed points; the signer's pub must be at signer_idx.
bool ring_sign(const Bytes& message32, const std::vector<Bytes>& member_pubs,
               size_t signer_idx, const Bytes& secret32, Bytes& proof_blob_out,
               Bytes& key_image_out);

// Verifies a proof blob for `message32`; expected_member_pub must be one
// of the ring members (the spent coin's ring key). On success returns
// the key image.
bool ring_verify(const Bytes& message32, const Bytes& expected_member_pub,
                 const Bytes& proof_blob, Bytes& key_image_out);

// Parses a proof blob without cryptographic verification (registry
// collection after validation). Blob: count u8 || members(33*m) ||
// key_image(33) || c0(32) || responses(32*m).
bool parse_ring_proof(const Bytes& blob, RingProofInfo& out);
Bytes serialize_ring_proof(const RingProofInfo& proof);

} // namespace aurelia
