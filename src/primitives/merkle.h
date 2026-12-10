#pragma once

#include <vector>

#include "crypto/hash.h"
#include "util/bytes.h"

namespace aurelia {

// Merkle tree over transaction ids. Leaf = SHA3-512("AUR-MERKLE-LEAF-v1" || txid).
// Node  = SHA3-512("AUR-MERKLE-NODE-v1" || left || right). Odd nodes are duplicated.
Hash512 merkle_root(const std::vector<Hash256>& txids);
Hash512 merkle_leaf(const Hash256& txid);
// True if the odd-node duplication rule makes this txid list ambiguous: a
// different list (e.g. with the last txid duplicated) would hash to the same
// root. Detected when any merkle level combines two identical hashes, or an
// odd-sized level ends with two identical hashes (CVE-2012-2459 pattern).
bool merkle_is_mutated(const std::vector<Hash256>& txids);

// Single-pass equivalent of (merkle_is_mutated + merkle_root): computes leaf
// hashes once, reports mutation ambiguity with the same rules as
// merkle_is_mutated, and otherwise returns the root. Returns false iff the
// txid list is mutated (root_out untouched in that case).
bool merkle_root_checked(const std::vector<Hash256>& txids, Hash512& root_out);

} // namespace aurelia
