#pragma once

#include <cstdint>
#include <vector>

#include "crypto/signature.h"
#include "primitives/outpoint.h"
#include "util/bytes.h"
#include "util/serialize.h"

namespace aurelia {

constexpr uint32_t kTxVersion1 = 1;
constexpr uint8_t kSigHashAll = 0x01;
// F69 aggregate sighash: ONE signature by input 0's key authorizes ALL
// inputs, which must all spend coins with the identical locking script
// (same key). The aggregate digest commits to the full no-witness tx
// (every outpoint, every output, chain_id) plus each spent coin's value
// and locking script, so the single signature cannot be transplanted to
// a different coin set or output set. Inputs 1.. carry empty witness.
constexpr uint8_t kSigHashAggregate = 0x02;
constexpr uint32_t kMaxTxOutputs = 100000;
constexpr uint32_t kMaxTxInputs = 100000;
constexpr size_t kMaxTxSize = 1 << 20; // 1 MiB MVP policy limit

struct TxInput {
    OutPoint previous;
    uint32_t sequence = 0;
    SignatureAlgorithm sig_algorithm = SignatureAlgorithm::kNone;
    uint8_t sig_hash_type = kSigHashAll;
    Bytes signature;
    Bytes public_key;

    bool is_coinbase() const { return previous.is_null(); }
};

struct TxOutput {
    uint64_t value = 0;
    Bytes locking_script;
};

struct Transaction {
    uint32_t version = kTxVersion1;
    uint32_t chain_id = 0;
    std::vector<TxInput> inputs;
    std::vector<TxOutput> outputs;
    uint32_t lock_time = 0;
    // F84: explicit confidential-tx fee (plaintext u64, charged via
    // the balance equation as fee*G; 0 for public txs where the fee
    // is implicit in input/output sums). Serialized only inside the
    // ct_excess witness suffix (fee||excess); see transaction.cpp.
    uint64_t ct_fee = 0;
    // F83: confidential-tx balance witness — 32-byte excess blinding
    // scalar x with sum(in_commitments) == sum(out_commitments) + x*H.
    // Empty for non-confidential txs (never serialized then, so public
    // transaction bytes are unchanged). Serialized as a trailing
    // witness-section suffix; covered by weight, excluded from txid
    // (x is uniquely determined by the commitments, see validation).
    Bytes ct_excess;

    bool is_coinbase() const;
    Bytes serialize_no_witness() const;
    Bytes serialize_full() const;
    bool deserialize_full(const Bytes& data);
    bool deserialize_no_witness(const Bytes& data);
    Hash256 txid() const;
    size_t serialized_size() const { return serialize_full().size(); }
    // F69 witness-discounted block weight (SegWit-formula adapted to PQ
    // signature sizes): weight = 4*stripped_size + witness_size, where the
    // stripped size is the txid preimage (serialize_no_witness) and the
    // witness is everything the full serialization adds (signatures +
    // public keys). Witness bytes never enter the UTXO set or the merkle
    // tree (txid excludes them by design), so they are priced at 1/4 of
    // base bytes. Invariant used for relay limits: serialized_size() <=
    // weight(), so a weight-bounded block always fits the net payload cap.
    size_t stripped_size() const { return serialize_no_witness().size(); }
    size_t witness_size() const { return serialized_size() - stripped_size(); }
    size_t weight() const { return 4 * stripped_size() + witness_size(); }
};

Hash256 hash_with_domain(const char* domain, const Bytes& payload);

} // namespace aurelia
