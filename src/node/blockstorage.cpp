#include "node/blockstorage.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

#include <cstring>

#include "crypto/hash.h"
#include "script/script.h"
#include "util/serialize.h"

#include <leveldb/db.h>
#include <leveldb/options.h>
#include <leveldb/write_batch.h>

namespace aurelia {

namespace {

constexpr uint32_t kMaxBlockRecord = 16u * 1024u * 1024u;
// Hard cap on decompressed snapshot payload: a corrupt/hostile stored value
// must not expand without bound (decompression resource exhaustion).
constexpr size_t kMaxSnapshotDecompressed = 256u * 1024u * 1024u;
const std::string kCountKey = "meta/count";
const std::string kVersionKey = "meta/version";
const std::string kChainIdKey = "meta/chain_id"; // F50 network stamp
constexpr uint64_t kLegacyChainId = 2; // unstamped pre-F50 databases are regtest
// On-disk format version. An absent version key means a legacy database
// written before versioning existed; writable opens upgrade it in place.
constexpr uint64_t kStorageFormatVersion = 1;
// UTXO snapshot record format: u64 format version, then the v1 payload
// (height index, tip header, chainwork, coin entries), then a trailing
// SHA3-256 checksum over everything before it. Bump the version and add a
// migration step in load_utxo_snapshot for future format changes.
constexpr uint64_t kSnapshotFormatVersion = 1;
// Snapshot format v2: "AURSNAP2" magic || u64 version=2 || zlib(inner v1
// payload without its version field) || sha3-256(all preceding bytes).
// Absence of the magic means legacy v1 format (migration path in load).
constexpr uint64_t kSnapshotFormatVersion2 = 2;
const char kSnapshotMagicV2[] = "AURSNAP2";
// Snapshot format v3 (F70): like v2, plus a trailing revealed-key index
// section (commitment -> pubkey) after the coin entries, so a
// snapshot-seeded node validates omitted-pubkey spends exactly like a
// full-history node. v2 snapshots load with an empty index (documented
// limitation: their nodes then require pubkeys for pre-snapshot keys).
constexpr uint64_t kSnapshotFormatVersion3 = 3;
const char kSnapshotMagicV3[] = "AURSNAP3";
// Snapshot format v4 (F84): like v3, plus a trailing spent ring
// key-image section (sorted set order = deterministic bytes).
constexpr uint64_t kSnapshotFormatVersion4 = 4;
const char kSnapshotMagicV4[] = "AURSNAP4";
const std::string kSnapshotKey = "s";
const std::string kSnapshotPrevKey = "s_prev";
const std::string kPruneKey = "meta/prune_through";

void append_u64be(std::string& out, uint64_t v) {
    for (int i = 7; i >= 0; --i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xffu));
}

std::string encode_u64be(uint64_t v) {
    std::string out;
    append_u64be(out, v);
    return out;
}

uint64_t decode_u64be(const std::string& s) {
    uint64_t v = 0;
    for (char c : s) v = (v << 8) | static_cast<uint64_t>(static_cast<unsigned char>(c));
    return v;
}

bool read_meta_u64(leveldb::DB* db, const std::string& key, uint64_t& out) {
    std::string v;
    auto st = db->Get(leveldb::ReadOptions(), key, &v);
    if (!st.ok() || v.size() != 8) return false;
    out = decode_u64be(v);
    return true;
}

std::string height_key(uint64_t index) {
    std::string k = "h";
    append_u64be(k, index);
    return k;
}

std::string hash_key(const Hash512& hash) {
    std::string k = "x";
    k.append(reinterpret_cast<const char*>(hash.data()), hash.size());
    return k;
}

// F68: retained block headers ("h" || hash512, 65-byte keys — height keys
// share the 'h' prefix but are 9 bytes, so the two never collide).
std::string header_key(const Hash512& hash) {
    std::string k = "h";
    k.append(reinterpret_cast<const char*>(hash.data()), hash.size());
    return k;
}

std::string tx_key(const Hash256& txid) {
    std::string k = "t";
    k.append(reinterpret_cast<const char*>(txid.data()), txid.size());
    return k;
}

std::string addr_key(const Bytes& locking_script, uint64_t index) {
    std::string k = "a";
    k.append(reinterpret_cast<const char*>(locking_script.data()), locking_script.size());
    append_u64be(k, index);
    return k;
}

std::string canonical_key(uint64_t chain_height) {
    std::string k = "c";
    append_u64be(k, chain_height);
    return k;
}

std::string undo_key(uint64_t index) {
    std::string k = "u";
    append_u64be(k, index);
    return k;
}

void write_coin_entries(Writer& w, const std::vector<std::pair<OutPoint, Coin>>& entries) {
    w.compact_size(entries.size());
    for (const auto& [op, coin] : entries) {
        w.bytes(op.txid);
        w.u32(op.index);
        w.u64(coin.value);
        w.compact_size(coin.locking_script.size());
        w.bytes(coin.locking_script);
        w.u32(coin.height);
        w.u8(coin.coinbase ? 1 : 0);
    }
}

bool read_coin_entries(Reader& r, std::vector<std::pair<OutPoint, Coin>>& entries) {
    const size_t n = r.compact_size();
    if (n > 10000000) return false;
    entries.clear();
    entries.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        OutPoint op;
        Coin coin;
        if (!r.bytes_into(op.txid)) return false;
        op.index = r.u32();
        coin.value = r.u64();
        const size_t slen = r.compact_size();
        if (slen > kMaxBlockRecord) return false;
        coin.locking_script = r.bytes(slen);
        coin.height = r.u32();
        coin.coinbase = r.u8() != 0;
        entries.emplace_back(op, coin);
    }
    return true;
}

// Minimal LZSS codec for snapshot payloads (self-contained; no external
// compression dependency). Token stream: control byte < 128 = literal run
// of (byte+1) bytes; control byte >= 128 = match of length (byte&0x7F)+3
// followed by a little-endian u16 window offset minus 1 (window 64 KiB).
Bytes lzss_compress(const Bytes& input) {
    Bytes out;
    const size_t n = input.size();
    std::vector<int32_t> head(8192, -1);
    auto hash3 = [&](size_t i) {
        const uint32_t v =
            static_cast<uint32_t>(input[i]) | (static_cast<uint32_t>(input[i + 1]) << 8) |
            (static_cast<uint32_t>(input[i + 2]) << 16);
        return static_cast<size_t>((v * 2654435761u >> 19) & 8191u);
    };
    size_t lit_start = 0;
    size_t i = 0;
    auto flush_literals = [&](size_t end) {
        while (lit_start < end) {
            const size_t chunk = std::min<size_t>(end - lit_start, 128);
            out.push_back(static_cast<uint8_t>(chunk - 1));
            out.insert(out.end(), input.begin() + static_cast<std::ptrdiff_t>(lit_start),
                       input.begin() + static_cast<std::ptrdiff_t>(lit_start + chunk));
            lit_start += chunk;
        }
    };
    while (i + 2 < n) {
        const uint32_t h = static_cast<uint32_t>(hash3(i));
        const int32_t cand = head[h];
        head[h] = static_cast<int32_t>(i);
        if (cand < 0 || i - static_cast<size_t>(cand) > 65535) {
            ++i;
            continue;
        }
        size_t len = 0;
        while (i + len < n && len < 130 &&
               input[static_cast<size_t>(cand) + len] == input[i + len]) {
            ++len;
        }
        if (len < 3) {
            ++i;
            continue;
        }
        flush_literals(i);
        out.push_back(static_cast<uint8_t>(0x80u | (len - 3)));
        const uint16_t off = static_cast<uint16_t>(i - static_cast<size_t>(cand) - 1);
        out.push_back(static_cast<uint8_t>(off & 0xff));
        out.push_back(static_cast<uint8_t>(off >> 8));
        for (size_t k = 1; k < len && i + k + 2 < n; ++k) {
            head[hash3(i + k)] = static_cast<int32_t>(i + k);
        }
        i += len;
        lit_start = i;
    }
    flush_literals(n);
    return out;
}

bool lzss_decompress(const Bytes& input, Bytes& output) {
    output.clear();
    size_t i = 0;
    while (i < input.size()) {
        const uint8_t tag = input[i++];
        if (tag < 128) {
            const size_t len = static_cast<size_t>(tag) + 1;
            if (i + len > input.size()) return false;
            output.insert(output.end(), input.begin() + static_cast<std::ptrdiff_t>(i),
                          input.begin() + static_cast<std::ptrdiff_t>(i + len));
            i += len;
            if (output.size() > kMaxSnapshotDecompressed) return false;
        } else {
            if (i + 2 > input.size()) return false;
            const size_t len = (tag & 0x7f) + 3;
            const size_t off =
                (static_cast<size_t>(input[i]) | (static_cast<size_t>(input[i + 1]) << 8)) + 1;
            i += 2;
            if (off == 0 || off > output.size()) return false;
            if (output.size() + len > kMaxSnapshotDecompressed) return false;
            for (size_t k = 0; k < len; ++k) {
                output.push_back(output[output.size() - off]);
            }
        }
    }
    return true;
}

std::string serialize_undo(const std::vector<std::pair<OutPoint, Coin>>& spent) {
    Writer w;
    write_coin_entries(w, spent);
    Bytes bytes = w.take();
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

bool deserialize_undo(const std::string& data, std::vector<std::pair<OutPoint, Coin>>& out) {
    try {
        const Bytes payload(data.begin(), data.end());
        Reader r(payload);
        if (!read_coin_entries(r, out)) return false;
        return r.empty();
    } catch (const SerializeError&) {
        out.clear();
        return false;
    }
}

} // namespace

BlockStorage::~BlockStorage() { close(); }

uint64_t BlockStorage::stored_count() const {
    if (!db_) return 0;
    std::string v;
    auto st = db_->Get(leveldb::ReadOptions(), kCountKey, &v);
    if (!st.ok() || v.size() != 8) return 0;
    return decode_u64be(v);
}

bool BlockStorage::open(const std::string& path, bool append, std::string& err, uint32_t chain_id) {
    close();
    path_ = path;
    // LevelDB::Open creates the leaf directory but not its parents; create
    // them so a storage path in a not-yet-existing directory works (the unit
    // tests run under ctest with cwd=build/test, where "build/<name>.aub"
    // has no parent yet). Errors surface via the Open below if unrecoverable.
    {
        std::error_code ec;
        const auto parent = std::filesystem::path(path_).parent_path();
        if (!parent.empty()) std::filesystem::create_directories(parent, ec);
    }
    leveldb::Options opts;
    opts.create_if_missing = true;
    opts.paranoid_checks = true;
    if (!append) {
        auto ds = leveldb::DestroyDB(path_, leveldb::Options());
        if (!ds.ok()) {
            err = "cannot destroy existing block storage: " + ds.ToString();
            return false;
        }
    }
    leveldb::DB* db = nullptr;
    auto st = leveldb::DB::Open(opts, path_, &db);
    if (!st.ok() || !db) {
        err = "cannot open block storage: " + st.ToString();
        return false;
    }
    db_ = db;
    uint64_t version = 0;
    const bool has_version = read_meta_u64(db_, kVersionKey, version);
    // Migration ladder: absent version = legacy DB predating versioning
    // (stamped to current below); version 1 = current. Future versions must
    // add an explicit migration step here before the rejection below.
    if (has_version && version != kStorageFormatVersion) {
        err = "unsupported block storage format version " + std::to_string(version);
        close();
        return false;
    }
    if (!has_version) {
        // Fresh database, or a legacy database written before versioning
        // existed (no version key, records may already be present): stamp
        // the current format version in place.
        leveldb::WriteOptions wo;
        wo.sync = true;
        auto vs = db_->Put(wo, kVersionKey, encode_u64be(kStorageFormatVersion));
        if (!vs.ok()) {
            err = "cannot stamp block storage version: " + vs.ToString();
            close();
            return false;
        }
    }
    // Network stamp (F50): a database identifies the network it belongs to
    // so a node configured for another network refuses it instead of
    // silently replaying a foreign chain. Unstamped databases predate the
    // stamp: they are legacy regtest (all pre-F50 writes were regtest), and
    // are adopted (stamped) only by a regtest node; a mainnet/testnet node
    // refuses them when they already contain data rather than guess.
    {
        uint64_t stamped_chain = 0;
        const bool has_stamp = read_meta_u64(db_, kChainIdKey, stamped_chain);
        if (has_stamp && stamped_chain != chain_id) {
            err = "network mismatch: storage at " + path_ + " belongs to chain_id " +
                  std::to_string(stamped_chain) + ", this node is chain_id " +
                  std::to_string(chain_id) + " - refusing to open a wrong-network database";
            close();
            return false;
        }
        if (!has_stamp) {
            const bool has_data = stored_count() > 0 ||
                                  read_meta_u64(db_, kPruneKey, stamped_chain);
            if (has_data && chain_id != kLegacyChainId) {
                err = "network mismatch: unstamped legacy storage at " + path_ +
                      " is assumed regtest (chain_id " + std::to_string(kLegacyChainId) +
                      ") but this node is chain_id " + std::to_string(chain_id) +
                      " - refusing to guess the network of existing data";
                close();
                return false;
            }
            leveldb::WriteOptions wo;
            wo.sync = true;
            const auto ss = db_->Put(wo, kChainIdKey, encode_u64be(chain_id));
            if (!ss.ok()) {
                err = "cannot stamp storage chain_id: " + ss.ToString();
                close();
                return false;
            }
        }
    }
    read_only_ = false;
    count_ = stored_count();
    return true;
}

bool BlockStorage::open_read(const std::string& path) {
    close();
    path_ = path;
    leveldb::Options opts;
    opts.create_if_missing = false;
    leveldb::DB* db = nullptr;
    auto st = leveldb::DB::Open(opts, path_, &db);
    if (!st.ok() || !db) {
        delete db;
        return false;
    }
    db_ = db;
    uint64_t version = 0;
    if (read_meta_u64(db_, kVersionKey, version) && version != kStorageFormatVersion) {
        close();
        return false;
    }
    read_only_ = true;
    count_ = stored_count();
    return true;
}

#ifdef AURELIA_FAULT_INJECT
// Test-only fault injection (built only with -DAURELIA_FAULT_INJECT=ON):
// AURELIA_CRASH_AT=<point> aborts the process at a named storage write
// point; AURELIA_FAIL_WRITES_AFTER=<n> makes the n-th subsequent LevelDB
// batch write fail once with a simulated disk-full error, so callers'
// error paths (no half-applied state, no prune-on-failed-snapshot) can be
// exercised without filling a real disk.
static void fault_crash_point(const char* point) {
    const char* env = std::getenv("AURELIA_CRASH_AT");
    if (env && std::string_view(point) == std::string_view(env)) {
        std::fprintf(stderr, "FAULT-INJECT crash at %s\n", point);
        std::fflush(stderr);
        std::abort();
    }
}
static bool fault_write_should_fail() {
    static long remaining = -2;
    if (remaining == -2) {
        remaining = -1;
        if (const char* env = std::getenv("AURELIA_FAIL_WRITES_AFTER")) {
            try {
                remaining = std::stol(env);
            } catch (...) {
                remaining = -1;
            }
        }
    }
    if (remaining > 0 && --remaining == 0) {
        remaining = -1; // one-shot
        return true;
    }
    return false;
}
#endif

bool BlockStorage::append_block(const Block& block, std::string& err) {
    return append_block_with_undo(block, {}, err);
}

bool BlockStorage::append_block_with_undo(const Block& block,
                                          const std::vector<std::pair<OutPoint, Coin>>& spent_coins,
                                          std::string& err,
                                          const std::vector<std::pair<uint64_t, uint64_t>>& canonical_updates) {
    if (!db_) {
        err = "block storage is not open";
        return false;
    }
    if (read_only_) {
        err = "block storage is read-only";
        return false;
    }
    Bytes payload = block.serialize();
    if (payload.size() > kMaxBlockRecord) {
        err = "block record too large";
        return false;
    }
    const uint64_t index = stored_count();
    leveldb::WriteBatch batch;
    batch.Put(height_key(index),
              std::string(reinterpret_cast<const char*>(payload.data()), payload.size()));
    batch.Put(hash_key(block.header.hash()), encode_u64be(index));
    {
        const Bytes hdr = block.header.serialize();
        batch.Put(header_key(block.header.hash()),
                  std::string(reinterpret_cast<const char*>(hdr.data()), hdr.size()));
    }
    for (const auto& tx : block.transactions) {
        batch.Put(tx_key(tx.txid()), encode_u64be(index));
    }
    for (const auto& tx : block.transactions) {
        for (const auto& out : tx.outputs) {
            batch.Put(addr_key(out.locking_script, index), "");
        }
    }
    for (const auto& [chain_height, append_index] : canonical_updates) {
        batch.Put(canonical_key(chain_height), encode_u64be(append_index));
    }
    batch.Put(undo_key(index), serialize_undo(spent_coins));
    batch.Put(kCountKey, encode_u64be(index + 1));
#ifdef AURELIA_FAULT_INJECT
    fault_crash_point("append_before_write");
    if (fault_write_should_fail()) {
        err = "simulated disk full (fault injection): append block write";
        return false;
    }
#endif
    leveldb::WriteOptions wo;
    wo.sync = true; // durable before returning: crash-safe append
    auto st = db_->Write(wo, &batch);
    if (!st.ok()) {
        err = "leveldb write failed: " + st.ToString();
        return false;
    }
    count_ = index + 1;
#ifdef AURELIA_FAULT_INJECT
    fault_crash_point("append_after_write");
#endif
    return true;
}

bool BlockStorage::read_undo_at(uint64_t offset,
                                std::vector<std::pair<OutPoint, Coin>>& spent_out,
                                std::string& err) const {
    err.clear();
    spent_out.clear();
    if (!db_) {
        err = "block storage is not open";
        return false;
    }
    std::string value;
    auto st = db_->Get(leveldb::ReadOptions(), undo_key(offset), &value);
    if (!st.ok()) {
        // Blocks appended before undo records existed have no undo key;
        // treat as empty undo rather than an error.
        return true;
    }
    if (!deserialize_undo(value, spent_out)) {
        err = "undo record deserialize failed at index " + std::to_string(offset);
        spent_out.clear();
        return false;
    }
    return true;
}

bool BlockStorage::store_utxo_snapshot(uint64_t height_index, const BlockHeader& tip_header,
                                       const BigUInt& chainwork, const CoinsView& utxo,
                                       const RevealedKeys& revealed, std::string& err) {
    return store_utxo_snapshot(height_index, tip_header, chainwork, utxo, revealed,
                               std::set<Bytes>{}, err);
}

bool BlockStorage::store_utxo_snapshot(uint64_t height_index, const BlockHeader& tip_header,
                                       const BigUInt& chainwork, const CoinsView& utxo,
                                       const RevealedKeys& revealed,
                                       const std::set<Bytes>& key_images, std::string& err) {
    if (!db_) {
        err = "block storage is not open";
        return false;
    }
    if (read_only_) {
        err = "block storage is read-only";
        return false;
    }
    std::vector<std::pair<OutPoint, Coin>> entries;
    entries.reserve(utxo.size());
    for (const auto& [op, coin] : utxo.coins()) entries.emplace_back(op, coin);
    Writer w;
    w.u64(height_index);
    Bytes header_bytes = tip_header.serialize();
    w.compact_size(header_bytes.size());
    w.bytes(header_bytes);
    Bytes work_bytes = chainwork.to_bytes_be(0);
    w.compact_size(work_bytes.size());
    w.bytes(work_bytes);
    write_coin_entries(w, entries);
    // F70 v3 trailing section: revealed-key index (std::map order is
    // deterministic, so identical states snapshot byte-identically).
    w.compact_size(revealed.size());
    for (const auto& [commitment, pubkey] : revealed) {
        w.compact_size(commitment.size());
        w.bytes(commitment);
        w.compact_size(pubkey.size());
        w.bytes(pubkey);
    }
    // F84 v4 trailing section: spent ring key images (std::set order).
    w.compact_size(key_images.size());
    for (const auto& image : key_images) {
        w.compact_size(image.size());
        w.bytes(image);
    }
    Bytes inner_payload = w.take();
    Bytes compressed = lzss_compress(inner_payload);
    Writer vw;
    vw.bytes(kSnapshotMagicV4, 8);
    vw.u64(kSnapshotFormatVersion4);
    vw.bytes(compressed);
    Bytes payload = vw.take();
    const Hash256 sum = sha3_256(payload);
    payload.insert(payload.end(), sum.begin(), sum.end());
    // Disk-space guard: refuse to start the snapshot write when free space
    // cannot comfortably hold it (the batch also carries the previous
    // snapshot copy, plus WAL overhead). Failing here leaves the previous
    // snapshot and all block data untouched, and callers must not prune on
    // a failed snapshot. AURELIA_SNAPSHOT_MIN_FREE_BYTES overrides the
    // requirement (used by tests to exercise the guard deterministically).
    {
        uint64_t min_free = static_cast<uint64_t>(payload.size()) * 2 + (64ull << 20);
        if (const char* e = std::getenv("AURELIA_SNAPSHOT_MIN_FREE_BYTES")) {
            try {
                min_free = std::stoull(e);
            } catch (...) {
            }
        }
        std::error_code ec;
        const auto space = std::filesystem::space(path_, ec);
        if (!ec && space.available < min_free) {
            err = "insufficient disk space for snapshot: need at least " +
                  std::to_string(min_free) + " bytes free, have " +
                  std::to_string(space.available);
            return false;
        }
    }
#ifdef AURELIA_FAULT_INJECT
    fault_crash_point("snap_before_write");
#endif
    leveldb::WriteBatch batch;
    std::string previous;
    if (db_->Get(leveldb::ReadOptions(), kSnapshotKey, &previous).ok()) {
        batch.Put(kSnapshotPrevKey, previous);
    }
    batch.Put(kSnapshotKey,
              std::string(reinterpret_cast<const char*>(payload.data()), payload.size()));
#ifdef AURELIA_FAULT_INJECT
    if (fault_write_should_fail()) {
        err = "simulated disk full (fault injection): snapshot write";
        return false;
    }
#endif
    leveldb::WriteOptions wo;
    wo.sync = true;
    auto st = db_->Write(wo, &batch);
    if (!st.ok()) {
        err = "leveldb snapshot write failed: " + st.ToString();
        return false;
    }
#ifdef AURELIA_FAULT_INJECT
    fault_crash_point("snap_after_write");
#endif
    return true;
}

bool BlockStorage::load_utxo_snapshot(uint64_t& height_index, BlockHeader& tip_header,
                                      BigUInt& chainwork, CoinsView& utxo,
                                      RevealedKeys& revealed, std::string& err) const {
    std::set<Bytes> discarded;
    return load_utxo_snapshot(height_index, tip_header, chainwork, utxo, revealed, discarded, err);
}

bool BlockStorage::load_utxo_snapshot(uint64_t& height_index, BlockHeader& tip_header,
                                      BigUInt& chainwork, CoinsView& utxo,
                                      RevealedKeys& revealed, std::set<Bytes>& key_images,
                                      std::string& err) const {
    err.clear();
    if (!db_) {
        err = "block storage is not open";
        return false;
    }
    std::string value;
    auto st = db_->Get(leveldb::ReadOptions(), kSnapshotKey, &value);
    const bool have_latest = st.ok();
    if (!have_latest && !db_->Get(leveldb::ReadOptions(), kSnapshotPrevKey, &value).ok()) {
        return false; // no snapshot stored
    }
    auto try_parse = [&](const std::string& candidate) -> bool {
    value = candidate;
    try {
        if (value.size() < 40) {
            err = "snapshot too short";
            return false;
        }
        const Bytes body(value.begin(), value.end() - 32);
        const Hash256 expect_sum = sha3_256(body);
        const Bytes stored_sum(value.end() - 32, value.end());
        if (stored_sum.size() != expect_sum.size() ||
            std::memcmp(stored_sum.data(), expect_sum.data(), expect_sum.size()) != 0) {
            err = "snapshot checksum mismatch";
            return false;
        }
        Bytes payload;
        const bool is_v4 = body.size() >= 8 && std::memcmp(body.data(), kSnapshotMagicV4, 8) == 0;
        const bool is_v3 =
            !is_v4 && body.size() >= 8 && std::memcmp(body.data(), kSnapshotMagicV3, 8) == 0;
        const bool is_v2 =
            !is_v3 && !is_v4 && body.size() >= 8 && std::memcmp(body.data(), kSnapshotMagicV2, 8) == 0;
        if (is_v2 || is_v3 || is_v4) {
            Reader vr(body);
            vr.bytes(8);
            const uint64_t snap_version = vr.u64();
            const uint64_t expected =
                is_v4 ? kSnapshotFormatVersion4 : (is_v3 ? kSnapshotFormatVersion3 : kSnapshotFormatVersion2);
            if (snap_version != expected) {
                err = "unsupported snapshot format version " + std::to_string(snap_version);
                return false;
            }
            const Bytes compressed = vr.bytes(vr.remaining());
            if (!lzss_decompress(compressed, payload)) {
                err = "snapshot decompression failed";
                return false;
            }
        } else {
            payload = body;
        }
        Reader r(payload);
        if (!is_v2 && !is_v3 && !is_v4) {
            // Legacy v1 layout starts with its own version u64.
            const uint64_t snap_version = r.u64();
            if (snap_version != kSnapshotFormatVersion) {
                err = "unsupported snapshot format version " + std::to_string(snap_version);
                return false;
            }
        }
        height_index = r.u64();
        const size_t hlen = r.compact_size();
        Bytes header_bytes = r.bytes(hlen);
        if (!tip_header.deserialize(header_bytes)) {
            err = "snapshot tip header corrupt";
            return false;
        }
        const size_t wlen = r.compact_size();
        Bytes work_bytes = r.bytes(wlen);
        chainwork = BigUInt::from_bytes_be(work_bytes);
        std::vector<std::pair<OutPoint, Coin>> entries;
        if (!read_coin_entries(r, entries)) {
            err = "snapshot UTXO corrupt";
            return false;
        }
        revealed.clear();
        key_images.clear();
        if (is_v3 || is_v4) {
            const size_t count = r.compact_size();
            if (count > 10000000) {
                err = "snapshot revealed-key index corrupt";
                return false;
            }
            for (size_t i = 0; i < count; ++i) {
                const size_t clen = r.compact_size();
                if (clen != kScriptCommitmentLen) {
                    err = "snapshot revealed-key commitment corrupt";
                    return false;
                }
                Bytes commitment = r.bytes(clen);
                const size_t plen = r.compact_size();
                if (plen > (1u << 20)) {
                    err = "snapshot revealed-key pubkey corrupt";
                    return false;
                }
                Bytes pubkey = r.bytes(plen);
                revealed.emplace(std::move(commitment), std::move(pubkey));
            }
        }
        if (is_v4) {
            const size_t icount = r.compact_size();
            if (icount > 10000000) {
                err = "snapshot key-image index corrupt";
                return false;
            }
            for (size_t i = 0; i < icount; ++i) {
                const size_t ilen = r.compact_size();
                if (ilen != 33) {
                    err = "snapshot key-image corrupt";
                    return false;
                }
                key_images.insert(r.bytes(ilen));
            }
        }
        if (!r.empty()) {
            err = "snapshot UTXO corrupt";
            return false;
        }
        utxo = CoinsView();
        for (auto& [op, coin] : entries) utxo.add(op, coin);
        if (utxo.size() != entries.size()) {
            err = "snapshot UTXO has duplicate outpoints";
            return false;
        }
        const uint64_t stored = stored_count();
        if (stored > 0 && height_index >= stored) {
            err = "snapshot height beyond stored blocks";
            return false;
        }
        return true;
    } catch (const SerializeError&) {
        err = "snapshot deserialize failed";
        return false;
    }
    };
    if (try_parse(value)) return true;
    if (have_latest) {
        std::string prev_value;
        if (db_->Get(leveldb::ReadOptions(), kSnapshotPrevKey, &prev_value).ok()) {
            const std::string first_err = err;
            if (try_parse(prev_value)) {
                err.clear();
                return true;
            }
            err = first_err;
        }
    }
    return false;
}

uint64_t BlockStorage::prune_through() const {
    if (!db_) return 0;
    uint64_t v = 0;
    return read_meta_u64(db_, kPruneKey, v) ? v : 0;
}

bool BlockStorage::store_header_if_absent(const BlockHeader& header) {
    if (!db_ || read_only_) return false;
    const std::string key = header_key(header.hash());
    std::string existing;
    if (db_->Get(leveldb::ReadOptions(), key, &existing).ok()) return true;
    const Bytes hdr = header.serialize();
    leveldb::WriteOptions wo;
    wo.sync = true;
    return db_->Put(wo, key,
                    std::string(reinterpret_cast<const char*>(hdr.data()), hdr.size()))
        .ok();
}

bool BlockStorage::load_all_headers(std::map<Hash512, BlockHeader>& out) const {
    out.clear();
    if (!db_) return false;
    leveldb::ReadOptions ro;
    leveldb::Iterator* it = db_->NewIterator(ro);
    it->Seek("h");
    for (; it->Valid(); it->Next()) {
        const std::string k = it->key().ToString();
        if (k.empty() || k[0] != 'h') break;
        if (k.size() != 65) continue; // height keys share the prefix (9 bytes)
        BlockHeader hdr;
        const std::string v = it->value().ToString();
        if (hdr.deserialize(Bytes(v.begin(), v.end()))) {
            Hash512 hash;
            std::memcpy(hash.data(), k.data() + 1, hash.size());
            out.emplace(hash, hdr);
        }
    }
    const bool ok = it->status().ok();
    delete it;
    return ok;
}

bool BlockStorage::prune_below(uint64_t index, std::string& err) {
    if (!db_) {
        err = "block storage is not open";
        return false;
    }
    if (read_only_) {
        err = "block storage is read-only";
        return false;
    }
    const uint64_t from = prune_through();
    if (index <= from) return true;
    if (index > stored_count()) {
        err = "prune index beyond stored blocks";
        return false;
    }
    leveldb::WriteBatch batch;
    for (uint64_t i = from; i < index; ++i) {
        batch.Delete(height_key(i));
        batch.Delete(undo_key(i));
        // Hash index entries are intentionally kept: hash -> height lookups
        // keep working while body reads for pruned heights fail cleanly.
    }
    batch.Put(kPruneKey, encode_u64be(index));
#ifdef AURELIA_FAULT_INJECT
    fault_crash_point("prune_before_write");
    if (fault_write_should_fail()) {
        err = "simulated disk full (fault injection): prune write";
        return false;
    }
#endif
    leveldb::WriteOptions wo;
    wo.sync = true;
    auto st = db_->Write(wo, &batch);
    if (!st.ok()) {
        err = "leveldb prune failed: " + st.ToString();
        return false;
    }
#ifdef AURELIA_FAULT_INJECT
    fault_crash_point("prune_after_write");
#endif
    return true;
}

bool BlockStorage::read_block_at(uint64_t offset, Block& out, std::string& err) const {
    err.clear();
    if (!db_) {
        err = "block storage is not open";
        return false;
    }
    std::string value;
    auto st = db_->Get(leveldb::ReadOptions(), height_key(offset), &value);
    if (!st.ok()) {
        err = "block record missing at index " + std::to_string(offset);
        return false;
    }
    if (value.size() > kMaxBlockRecord) {
        err = "block record too large at index " + std::to_string(offset);
        return false;
    }
    Bytes payload(value.begin(), value.end());
    if (!out.deserialize(payload)) {
        err = "block deserialize failed at index " + std::to_string(offset);
        return false;
    }
    return true;
}

std::vector<Block> BlockStorage::read_all(std::string& err) const {
    std::vector<Block> blocks;
    err.clear();
    if (!db_) return blocks;
    const uint64_t n = stored_count();
    const uint64_t first = prune_through();
    if (first > n) {
        err = "prune horizon beyond stored blocks";
        return blocks;
    }
    blocks.reserve(static_cast<size_t>(std::min<uint64_t>(n - first, 1u << 20)));
    for (uint64_t i = first; i < n; ++i) {
        Block block;
        std::string read_err;
        if (!read_block_at(i, block, read_err)) {
            // Stop at the first gap/corrupt record and return the intact
            // prefix; ChainState re-validates every returned block anyway.
            err = read_err + "; tail ignored";
            break;
        }
        blocks.push_back(std::move(block));
    }
    return blocks;
}

bool BlockStorage::find_tx_index(const Hash256& txid, uint64_t& offset) const {
    if (!db_) return false;
    std::string v;
    auto st = db_->Get(leveldb::ReadOptions(), tx_key(txid), &v);
    if (!st.ok() || v.size() != 8) return false;
    offset = decode_u64be(v);
    return true;
}

uint64_t BlockStorage::block_count() const { return stored_count(); }

bool BlockStorage::load_canonical_index(uint64_t chain_height, uint64_t& append_index) const {
    if (!db_) return false;
    std::string v;
    auto st = db_->Get(leveldb::ReadOptions(), canonical_key(chain_height), &v);
    if (!st.ok() || v.size() != 8) return false;
    append_index = decode_u64be(v);
    return true;
}

std::vector<uint64_t> BlockStorage::find_script_blocks(const Bytes& locking_script) const {
    std::vector<uint64_t> result;
    if (!db_) return result;
    const std::string prefix =
        "a" + std::string(reinterpret_cast<const char*>(locking_script.data()),
                          locking_script.size());
    std::unique_ptr<leveldb::Iterator> it(db_->NewIterator(leveldb::ReadOptions()));
    for (it->Seek(prefix); it->Valid(); it->Next()) {
        const std::string k = it->key().ToString();
        if (k.size() < prefix.size() || std::memcmp(k.data(), prefix.data(), prefix.size()) != 0) {
            break;
        }
        if (k.size() != prefix.size() + 8) continue;
        result.push_back(decode_u64be(k.substr(prefix.size())));
    }
    std::sort(result.begin(), result.end());
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

bool BlockStorage::find_block_offset(const Hash512& hash, uint64_t& offset) const {
    if (!db_) return false;
    std::string v;
    auto st = db_->Get(leveldb::ReadOptions(), hash_key(hash), &v);
    if (!st.ok() || v.size() != 8) return false;
    offset = decode_u64be(v);
    return true;
}

void BlockStorage::close() {
    delete db_;
    db_ = nullptr;
    read_only_ = false;
    count_ = 0;
}

} // namespace aurelia
