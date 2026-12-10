#pragma once

// F55 snapshot manifest: a small, auditable text record binding a UTXO
// snapshot to a specific block. The checksum detects accidental corruption
// and naive tampering; it does NOT by itself authenticate anything — the
// cryptographic binding comes from smt_root/mmr_root being recomputed
// from the actual UTXO set and compared (NodeContext::
// verify_snapshot_manifest), and the block hash ties the state to the
// canonical chain history. Trusting a manifest still requires trusting
// that the named block is canonical (consensus), which is exactly the
// separation documented in docs/STATE_ARCHITECTURE_F55.md.

#include <cstdint>
#include <string>

#include "crypto/hash.h"
#include "util/bytes.h"

namespace aurelia {

struct SnapshotManifest {
    uint32_t version = 1;
    std::string network_name;
    uint32_t chain_id = 0;
    uint64_t height = 0;
    Hash512 block_hash{};
    Hash512 smt_root{};
    Hash512 mmr_utxo_root{};
    uint64_t utxo_count = 0;
    uint64_t spent_count = 0;
};

Bytes serialize_snapshot_manifest(const SnapshotManifest& manifest);
bool parse_snapshot_manifest(const Bytes& data, SnapshotManifest& out, std::string& err);

// Atomic write (tmp + rename, .bak rotation like other F54/F55 files).
bool write_snapshot_manifest_file(const std::string& path, const SnapshotManifest& manifest,
                                  std::string& err);
bool read_snapshot_manifest_file(const std::string& path, SnapshotManifest& out, std::string& err);

} // namespace aurelia
