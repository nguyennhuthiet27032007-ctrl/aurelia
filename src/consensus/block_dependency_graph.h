#pragma once

#include <cstdint>
#include <vector>

#include "primitives/block.h"
#include "primitives/outpoint.h"

namespace aurelia {

// F80: UTXO dependency graph of a block's non-coinbase transactions.
// An edge producer -> consumer exists when a transaction spends an
// outpoint created by another transaction in the same block. Nodes are
// grouped into execution levels (Kahn topological layers): transactions
// in one level have no ancestor relationship with each other and may be
// validated concurrently against (parent UTXO view + outputs of all
// earlier levels). Deterministic by construction: levels and node
// order derive only from block contents, never from thread scheduling
// or hash-map iteration order.

struct TxDependencyNode {
    uint32_t tx_index = 0; // index inside Block::transactions (>= 1)
    std::vector<uint32_t> parents;
    std::vector<uint32_t> children;
    std::vector<OutPoint> inputs;
    std::vector<OutPoint> outputs;
};

struct BlockDependencyGraph {
    std::vector<TxDependencyNode> nodes; // one per non-coinbase tx, tx_index ascending
    std::vector<std::vector<uint32_t>> execution_levels; // tx indices per level

    // Anomaly flags. Any of these makes the graph unsuitable for the
    // parallel path; validation then falls back to the sequential
    // reference path, which produces the canonical verdict/error.
    bool has_double_spend = false;     // two txs spend the same outpoint
    bool has_duplicate_txid = false;   // same txid twice in the block
    bool has_backward_edge = false;    // consumer precedes its producer in block order
    bool has_cycle = false;            // dependency cycle (cryptographically infeasible, still checked)

    bool clean() const {
        return !has_double_spend && !has_duplicate_txid && !has_backward_edge && !has_cycle;
    }
};

BlockDependencyGraph build_dependency_graph(const Block& block);

} // namespace aurelia
