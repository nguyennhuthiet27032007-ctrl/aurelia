#include "node/snapshot_manifest.h"

#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>

#include "crypto/hash.h"

namespace aurelia {

namespace {

template <size_t N>
std::string to_hex32(const std::array<uint8_t, N>& h) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(N * 2);
    for (const uint8_t b : h) {
        out += digits[b >> 4];
        out += digits[b & 0x0f];
    }
    return out;
}

bool from_hex32(const std::string& s, Hash512& out) {
    if (s.size() != 128) return false;
    const Bytes raw = hex_decode(s);
    if (raw.size() != 64) return false;
    std::copy(raw.begin(), raw.end(), out.begin());
    return true;
}

} // namespace

Bytes serialize_snapshot_manifest(const SnapshotManifest& m) {
    std::ostringstream body;
    body << "version=" << m.version << "\n"
         << "network=" << m.network_name << "\n"
         << "chain_id=" << m.chain_id << "\n"
         << "height=" << m.height << "\n"
         << "block_hash=" << to_hex32(m.block_hash) << "\n"
         << "smt_root=" << to_hex32(m.smt_root) << "\n"
         << "mmr_utxo_root=" << to_hex32(m.mmr_utxo_root) << "\n"
         << "utxo_count=" << m.utxo_count << "\n"
         << "spent_count=" << m.spent_count << "\n";
    const std::string text = body.str();
    const Hash256 sum = sha3_256(Bytes(text.begin(), text.end()));
    const std::string full = text + "checksum=" + to_hex32(sum) + "\n";
    return Bytes(full.begin(), full.end());
}

bool parse_snapshot_manifest(const Bytes& data, SnapshotManifest& out, std::string& err) {
    const std::string text(data.begin(), data.end());
    // Split off the trailing checksum line and verify it over the body.
    const size_t sum_pos = text.rfind("\nchecksum=");
    if (sum_pos == std::string::npos) {
        err = "manifest missing checksum line";
        return false;
    }
    const std::string body = text.substr(0, sum_pos + 1);
    std::string sum_hex = text.substr(sum_pos + 1 + 9);
    while (!sum_hex.empty() && (sum_hex.back() == '\n' || sum_hex.back() == '\r')) sum_hex.pop_back();
    const Hash256 expect = sha3_256(Bytes(body.begin(), body.end()));
    if (sum_hex != to_hex32(expect)) {
        err = "manifest checksum mismatch (corrupt or tampered data)";
        return false;
    }
    std::map<std::string, std::string> fields;
    std::istringstream lines(body);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.empty()) continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            err = "manifest line without '='";
            return false;
        }
        fields[line.substr(0, eq)] = line.substr(eq + 1);
    }
    auto require = [&](const char* key) -> const std::string* {
        const auto it = fields.find(key);
        return it == fields.end() ? nullptr : &it->second;
    };
    const std::string* version_s = require("version");
    const std::string* network_s = require("network");
    const std::string* chain_s = require("chain_id");
    const std::string* height_s = require("height");
    const std::string* block_s = require("block_hash");
    const std::string* smt_s = require("smt_root");
    const std::string* mmr_s = require("mmr_utxo_root");
    const std::string* utxo_s = require("utxo_count");
    const std::string* spent_s = require("spent_count");
    if (!version_s || !network_s || !chain_s || !height_s || !block_s || !smt_s || !mmr_s ||
        !utxo_s || !spent_s) {
        err = "manifest missing required fields";
        return false;
    }
    try {
        out.version = static_cast<uint32_t>(std::stoul(*version_s));
        out.chain_id = static_cast<uint32_t>(std::stoul(*chain_s));
        out.height = std::stoull(*height_s);
        out.utxo_count = std::stoull(*utxo_s);
        out.spent_count = std::stoull(*spent_s);
    } catch (...) {
        err = "manifest numeric field malformed";
        return false;
    }
    if (out.version != 1) {
        err = "unsupported snapshot manifest version";
        return false;
    }
    out.network_name = *network_s;
    if (!from_hex32(*block_s, out.block_hash) || !from_hex32(*smt_s, out.smt_root) ||
        !from_hex32(*mmr_s, out.mmr_utxo_root)) {
        err = "manifest hash field malformed";
        return false;
    }
    return true;
}

bool write_snapshot_manifest_file(const std::string& path, const SnapshotManifest& manifest,
                                  std::string& err) {
    const std::string tmp = path + ".tmp";
    const std::string bak = path + ".bak";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            err = "cannot open snapshot manifest tmp file";
            return false;
        }
        const Bytes data = serialize_snapshot_manifest(manifest);
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        out.flush();
        if (!out) {
            err = "snapshot manifest tmp write failed";
            return false;
        }
    }
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) {
        std::filesystem::remove(bak, ec);
        ec.clear();
        std::filesystem::rename(path, bak, ec);
        if (ec) {
            err = "cannot rotate snapshot manifest: " + ec.message();
            return false;
        }
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        err = "cannot install snapshot manifest: " + ec.message();
        return false;
    }
    return true;
}

bool read_snapshot_manifest_file(const std::string& path, SnapshotManifest& out, std::string& err) {
    auto try_read = [&](const std::string& p) {
        std::ifstream in(p, std::ios::binary);
        if (!in) return false;
        Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        return parse_snapshot_manifest(data, out, err);
    };
    if (try_read(path)) return true;
    const std::string first_err = err;
    if (try_read(path + ".bak")) return true;
    err = first_err + " (and .bak fallback failed: " + err + ")";
    return false;
}

} // namespace aurelia
