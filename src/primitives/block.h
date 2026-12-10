#pragma once

#include <cstdint>
#include <vector>

#include "consensus/params.h"
#include "primitives/merkle.h"
#include "primitives/transaction.h"
#include "util/bytes.h"
#include "util/serialize.h"

namespace aurelia {

constexpr uint32_t kBlockVersion1 = 1;
constexpr size_t kMaxBlockTransactions = 100000;

struct BlockHeader {
    uint32_t version = kBlockVersion1;
    Hash512 previous_hash{};
    Hash512 merkle_root{};
    uint64_t timestamp = 0;
    Target target{};
    uint64_t nonce = 0;
    uint32_t tx_count = 0;

    Bytes serialize() const;
    bool deserialize(const Bytes& data);
    Hash512 hash() const;
};

struct Block {
    BlockHeader header;
    std::vector<Transaction> transactions;

    Bytes serialize() const;
    bool deserialize(const Bytes& data);
    Hash512 merkle_root_from_transactions() const;
    bool check_tx_count() const { return header.tx_count == transactions.size(); }
};

} // namespace aurelia
