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

    bool is_coinbase() const;
    Bytes serialize_no_witness() const;
    Bytes serialize_full() const;
    bool deserialize_full(const Bytes& data);
    bool deserialize_no_witness(const Bytes& data);
    Hash256 txid() const;
    size_t serialized_size() const { return serialize_full().size(); }
};

Hash256 hash_with_domain(const char* domain, const Bytes& payload);

} // namespace aurelia
