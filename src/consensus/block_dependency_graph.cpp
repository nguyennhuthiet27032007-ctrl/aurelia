#include "consensus/block_dependency_graph.h"

#include <map>
#include <set>

namespace aurelia {

BlockDependencyGraph build_dependency_graph(const Block& block) {
    BlockDependencyGraph g;
    const size_t n = block.transactions.size();
    if (n <= 1) return g;

    std::vector<Hash256> txids(n);
    std::map<Hash256, uint32_t> producer_by_txid;
    std::map<OutPoint, uint32_t> producer_by_outpoint;
    for (uint32_t i = 0; i < n; ++i) {
        txids[i] = block.transactions[i].txid();
        if (!producer_by_txid.emplace(txids[i], i).second) g.has_duplicate_txid = true;
        const auto& tx = block.transactions[i];
        for (uint32_t oi = 0; oi < tx.outputs.size(); ++oi) {
            producer_by_outpoint.emplace(OutPoint{txids[i], oi}, i);
        }
    }

    g.nodes.reserve(n - 1);
    std::map<OutPoint, uint32_t> first_consumer;
    for (uint32_t i = 1; i < n; ++i) {
        TxDependencyNode node;
        node.tx_index = i;
        const Transaction& tx = block.transactions[i];
        std::set<uint32_t> parents;
        for (const auto& in : tx.inputs) {
            node.inputs.push_back(in.previous);
            if (!first_consumer.emplace(in.previous, i).second) g.has_double_spend = true;
            auto pit = producer_by_outpoint.find(in.previous);
            if (pit != producer_by_outpoint.end()) {
                parents.insert(pit->second);
                if (pit->second > i) g.has_backward_edge = true;
                if (pit->second == i) g.has_cycle = true;
            }
        }
        for (uint32_t oi = 0; oi < tx.outputs.size(); ++oi) {
            node.outputs.emplace_back(txids[i], oi);
        }
        node.parents.assign(parents.begin(), parents.end());
        g.nodes.push_back(std::move(node));
    }

    // Children adjacency + Kahn levels over non-coinbase nodes.
    // A coinbase parent (index 0) is a satisfied root: it never blocks
    // leveling (spending a same-block coinbase output is immature and
    // rejected during validation, exactly as sequentially).
    std::map<uint32_t, size_t> indeg;
    for (const auto& node : g.nodes) {
        size_t d = 0;
        for (uint32_t p : node.parents) {
            if (p == 0) continue;
            ++d;
            g.nodes[p - 1].children.push_back(node.tx_index);
        }
        indeg[node.tx_index] = d;
    }
    std::set<uint32_t> ready;
    for (const auto& node : g.nodes) {
        if (indeg[node.tx_index] == 0) ready.insert(node.tx_index);
    }
    size_t processed = 0;
    while (!ready.empty()) {
        std::vector<uint32_t> level(ready.begin(), ready.end());
        std::vector<uint32_t> next;
        for (uint32_t idx : level) {
            ++processed;
            for (uint32_t ch : g.nodes[idx - 1].children) {
                if (--indeg[ch] == 0) next.push_back(ch);
            }
        }
        g.execution_levels.push_back(std::move(level));
        // Consume this level: ready must not retain processed nodes,
        // or Kahn loops forever re-adding the same level.
        ready.clear();
        ready.insert(next.begin(), next.end());
    }
    if (processed != g.nodes.size()) g.has_cycle = true;
    return g;
}

} // namespace aurelia
