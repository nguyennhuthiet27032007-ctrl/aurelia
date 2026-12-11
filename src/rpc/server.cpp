#include "rpc/server.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <sodium.h>
#include <sstream>
#include <thread>

#include "consensus/chainwork.h"
#include "consensus/subsidy.h"
#include "kernel/chainstate.h"
#include "node/context.h"
#include "wallet/wallet.h"
#include "net/net.h"

namespace aurelia {

static bool read_http_headers(TcpConnection& conn, std::string& out, std::string& err) {
    out.clear();
    // Overall deadline, not just per-byte socket timeouts: without it a peer
    // dripping one byte every few seconds (slow-loris) would pin this
    // single-threaded server indefinitely.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (out.size() < 16384) {
        if (std::chrono::steady_clock::now() > deadline) {
            err = "header read timed out";
            return false;
        }
        char c = 0;
        if (!conn.recv_exact(reinterpret_cast<uint8_t*>(&c), 1, err)) return false;
        out.push_back(c);
        if (out.size() >= 4 && out.compare(out.size() - 4, 4, "\r\n\r\n") == 0) return true;
        if (out.size() >= 2 && out.compare(out.size() - 2, 2, "\n\n") == 0) return true;
    }
    err = "headers too large";
    return false;
}

static bool find_header_value(const std::string& headers, const char* name, std::string& value) {
    const size_t name_len = std::char_traits<char>::length(name);
    size_t pos = 0;
    while (pos < headers.size()) {
        size_t eol = headers.find('\n', pos);
        if (eol == std::string::npos) eol = headers.size();
        std::string line = headers.substr(pos, eol - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() > name_len && line[name_len] == ':') {
            bool match = true;
            for (size_t i = 0; i < name_len; ++i) {
                const auto a = static_cast<unsigned char>(line[i]);
                const auto b = static_cast<unsigned char>(name[i]);
                if (std::tolower(a) != std::tolower(b)) {
                    match = false;
                    break;
                }
            }
            if (match) {
                size_t v = name_len + 1;
                while (v < line.size() && (line[v] == ' ' || line[v] == '\t')) ++v;
                value = line.substr(v);
                return true;
            }
        }
        pos = eol + 1;
    }
    return false;
}

bool parse_rpc_request_head(const std::string& headers, RpcRequestHead& out) {
    out = RpcRequestHead{};
    std::istringstream iss(headers);
    std::string request_line;
    if (!std::getline(iss, request_line)) return false;
    std::istringstream rl(request_line);
    std::string version;
    if (!(rl >> out.method >> out.target >> version)) return false;
    const size_t q = out.target.find('?');
    if (q != std::string::npos) {
        out.query = out.target.substr(q + 1);
        out.target = out.target.substr(0, q);
    }
    (void)find_header_value(headers, "authorization", out.authorization);
    return !out.method.empty() && !out.target.empty();
}

static void endpoint_limit(const std::string& target, std::string& cls, double& burst,
                           double& refill) {
    // Per-endpoint-class limits: storage-scanning endpoints (tx/block/height
    // lookups) are far more expensive than header reads, so they get a
    // smaller bucket than light endpoints.
    if (target.rfind("/tx", 0) == 0 || target.rfind("/block", 0) == 0 ||
        target.rfind("/height/", 0) == 0) {
        cls = "heavy";
        burst = 60.0;
        refill = 5.0;
    } else if (target.rfind("/explorer", 0) == 0) {
        cls = "explorer";
        burst = 60.0;
        refill = 5.0;
    } else if (target == "/" || target == "/info" || target == "/health" ||
               target == "/blockcount" || target == "/mempool" || target == "/mempoolstats" ||
               target == "/feeestimate" || target == "/metrics" || target == "/stats") {
        cls = "light";
        burst = 300.0;
        refill = 50.0;
    } else {
        cls = "other";
        burst = 120.0;
        refill = 20.0;
    }
}

static bool send_http_typed(TcpConnection& conn, int status, const std::string& body,
                            const std::string& content_type, std::string& err) {
    std::ostringstream os;
    os << "HTTP/1.0 " << status << " ";
    if (status == 200) os << "OK";
    else if (status == 401) os << "Unauthorized";
    else if (status == 404) os << "Not Found";
    else if (status == 405) os << "Method Not Allowed";
    else if (status == 429) os << "Too Many Requests";
    else if (status == 503) os << "Service Unavailable";
    else os << "Error";
    os << "\r\nContent-Type: " << content_type << "\r\nContent-Length: " << body.size()
       << "\r\nConnection: close\r\n\r\n" << body;
    std::string wire = os.str();
    return conn.send_all(reinterpret_cast<const uint8_t*>(wire.data()), wire.size(), err);
}

static bool send_http(TcpConnection& conn, int status, const std::string& body, std::string& err) {
    return send_http_typed(conn, status, body, "application/json", err);
}

static std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(c); }
        else if (c == '\n') out += "\\n";
        else out.push_back(c);
    }
    return out;
}

static bool hash256_from_hex(const std::string& hex, Hash256& out) {
    Bytes bytes = hex_decode(hex);
    if (bytes.size() != out.size()) return false;
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return true;
}

static bool hash512_from_hex(const std::string& hex, Hash512& out) {
    Bytes bytes = hex_decode(hex);
    if (bytes.size() != out.size()) return false;
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return true;
}

struct ChainStats {
    uint32_t chain_id = 0;
    uint32_t height = 0;
    std::string tip_hex;
    uint64_t issued = 0;
    size_t utxos = 0;
    std::string chainwork_hex;
    size_t sampled_blocks = 0;
    uint64_t sample_timespan_seconds = 0;
    std::string rate_hex;    // empty when insufficient history
    std::string rate_dec;    // exact decimal H/s, empty when insufficient
    std::string scaled_rate; // short display form, e.g. "1.23 M"
};

static std::string hex_to_decimal(const std::string& hex_in) {
    std::string hex = hex_in;
    const size_t first_nz = hex.find_first_not_of('0');
    if (first_nz == std::string::npos) return "0";
    if (first_nz > 0) hex = hex.substr(first_nz);
    std::vector<int> digits{0};
    for (char c : hex) {
        int v = (c >= '0' && c <= '9') ? c - '0'
                : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                                         : c - 'A' + 10;
        int carry = v;
        for (int i = static_cast<int>(digits.size()) - 1; i >= 0; --i) {
            const int x = digits[i] * 16 + carry;
            digits[i] = x % 10;
            carry = x / 10;
        }
        while (carry > 0) {
            digits.insert(digits.begin(), carry % 10);
            carry /= 10;
        }
    }
    std::string out;
    for (int d : digits) out.push_back(static_cast<char>('0' + d));
    return out;
}

static std::string scaled_hashrate(const std::string& dec) {
    static const char* units[] = {"", "k", "M", "G", "T", "P"};
    const size_t len = dec.size();
    if (len <= 3) return dec;
    size_t exp = (len - 1) / 3;
    if (exp > 5) exp = 5;
    const size_t int_digits = len - exp * 3;
    std::string out = dec.substr(0, int_digits);
    if (int_digits < len) {
        out += ".";
        out += dec.substr(int_digits, 2);
    }
    out += " ";
    out += units[exp];
    return out;
}

// Same estimate as the CLI `stats` command: expected hashes/sec from the
// sum of per-block work over the in-memory chain window (<= 2016 blocks)
// divided by its timestamp timespan. This is an estimate derived from
// targets and timestamps, NOT a measurement of local mining performance.
static ChainStats compute_chain_stats(NodeContext& node) {
    ChainStats s;
    const ChainState& chain = node.chain();
    const ConsensusParams& params = chain.params();
    s.chain_id = params.chain_id;
    s.height = chain.height();
    s.tip_hex = hex_encode(chain.tip_hash());
    s.issued = total_issued_after(params, s.height);
    s.utxos = chain.utxo().size();
    s.chainwork_hex = chain.tip_chainwork().to_hex();
    BigUInt work_sum(0);
    uint64_t oldest_ts = chain.tip().header.timestamp;
    size_t sampled = 0;
    // Walk by height through storage (canonical index), not the in-memory
    // chain: after a snapshot restore the in-memory chain holds only the
    // tip entry, which would shrink the sample window to a single block.
    // The retained (unpruned) window is what storage can serve.
    for (uint32_t h = s.height; h >= 1 && sampled < 2016; --h) {
        Block b;
        std::string lerr;
        if (!node.load_block_by_height(h, b, lerr)) break;
        work_sum = work_sum.add(work_for_target(b.header.target));
        oldest_ts = b.header.timestamp;
        ++sampled;
        if (h == 1) break;
    }
    s.sampled_blocks = sampled;
    s.sample_timespan_seconds =
        sampled > 1 ? chain.tip().header.timestamp - oldest_ts : 0;
    if (s.sample_timespan_seconds > 0 && sampled > 1) {
        s.rate_hex = (work_sum / BigUInt(s.sample_timespan_seconds)).to_hex();
        s.rate_dec = hex_to_decimal(s.rate_hex);
        s.scaled_rate = scaled_hashrate(s.rate_dec);
    }
    return s;
}

static std::pair<int, std::string> route(NodeContext& node, const std::string& method,
                                         const std::string& path, const std::string& query = "") {
    if (method != "GET") return {405, "{\"error\":\"method not allowed\"}"};
    const ConsensusParams& params = node.chain().params();
    const BlockHeader& tip = node.chain().tip().header;
    if (path == "/" || path == "/info" || path == "/health") {
        std::ostringstream os;
        os << "{\"network\":\"" << params.network_name << "\",\"genesis\":\""
           << hex_encode(genesis_hash_for(params)) << "\",\"chain_id\":" << params.chain_id
           << ",\"height\":" << node.chain().height()
           << ",\"tip\":\"" << hex_encode(node.chain().tip_hash()) << "\""
           << ",\"utxos\":" << node.chain().utxo().size()
           << ",\"issued\":" << total_issued_after(params, node.chain().height())
           << ",\"mempool\":" << node.mempool().size()
           << ",\"timestamp\":" << tip.timestamp
           << ",\"target\":\"" << target_to_hex(tip.target) << "\"}";
        return {200, os.str()};
    }
    if (path == "/blockcount") {
        return {200, "{\"height\":" + std::to_string(node.chain().height()) + "}"};
    }
    if (path == "/mempool") {
        return {200, "{\"count\":" + std::to_string(node.mempool().size()) + "}"};
    }
    if (path == "/mempoolstats") {
        // F68: fee-rate summary over admitted transactions (observer-only,
        // like /mempool; valued against the current UTXO view).
        const auto stats = node.mempool().fee_stats(node.chain().utxo());
        unsigned __int128 total = stats.total_fees;
        std::string total_str = total == 0 ? "0" : "";
        while (total > 0) {
            total_str = static_cast<char>('0' + static_cast<int>(total % 10)) + total_str;
            total /= 10;
        }
        std::ostringstream os;
        os << "{\"count\":" << stats.count
           << ",\"orphans\":" << node.mempool().orphan_count()
           << ",\"skipped_missing_inputs\":" << stats.skipped_missing_inputs
           << ",\"total_fees\":\"" << total_str << "\""
           << ",\"min_fee_per_kb\":" << stats.min_fee_per_kb
           << ",\"median_fee_per_kb\":" << stats.median_fee_per_kb
           << ",\"max_fee_per_kb\":" << stats.max_fee_per_kb << "}";
        return {200, os.str()};
    }
    if (path == "/feeestimate") {
        // F68: mempool-based fee-rate estimate for confirmation within
        // `blocks` blocks (default 6). Observer-only; estimate quality
        // depends on current mempool depth (0 when empty).
        size_t target_blocks = 6;
        const std::string key = "blocks=";
        const size_t pos = query.find(key);
        if (pos != std::string::npos) {
            try {
                target_blocks = std::stoul(query.substr(pos + key.size()));
            } catch (...) {
                return {400, "{\"error\":\"bad blocks parameter\"}"};
            }
            if (target_blocks == 0 || target_blocks > 1008) {
                return {400, "{\"error\":\"blocks out of range 1..1008\"}"};
            }
        }
        const auto stats = node.mempool().fee_stats(node.chain().utxo());
        const uint64_t estimate =
            node.mempool().estimate_fee_per_kb(node.chain().utxo(), target_blocks,
                                                params.max_block_weight);
        std::ostringstream os;
        os << "{\"blocks\":" << target_blocks
           << ",\"fee_per_kb\":" << estimate
           << ",\"mempool_count\":" << stats.count
           << ",\"orphans\":" << node.mempool().orphan_count() << "}";
        return {200, os.str()};
    }
    if (path == "/metrics") {
        // F68: Prometheus-style text exposition for scrapers (observer-only,
        // same auth/rate-limit class as /info). Values are node-local
        // observations, never consensus inputs.
        std::ostringstream os;
        os << "# HELP aurelia_height Current canonical chain height\n"
           << "# TYPE aurelia_height gauge\n"
           << "aurelia_height " << node.chain().height() << "\n"
           << "# HELP aurelia_utxos Live UTXO count at tip\n"
           << "# TYPE aurelia_utxos gauge\n"
           << "aurelia_utxos " << node.chain().utxo().size() << "\n"
           << "# HELP aurelia_mempool_transactions Transactions currently admitted\n"
           << "# TYPE aurelia_mempool_transactions gauge\n"
           << "aurelia_mempool_transactions " << node.mempool().size() << "\n"
           << "# HELP aurelia_mempool_orphans Chained transactions parked as orphans\n"
           << "# TYPE aurelia_mempool_orphans gauge\n"
           << "aurelia_mempool_orphans " << node.mempool().orphan_count() << "\n"
           << "# HELP aurelia_mempool_bytes Serialized bytes of admitted transactions\n"
           << "# TYPE aurelia_mempool_bytes gauge\n"
           << "aurelia_mempool_bytes " << node.mempool().total_bytes() << "\n"
           << "# HELP aurelia_tip_timestamp Tip block timestamp (seconds)\n"
           << "# TYPE aurelia_tip_timestamp gauge\n"
           << "aurelia_tip_timestamp " << node.chain().tip().header.timestamp << "\n";
        return {200, os.str()};
    }
    if (path == "/mmrroot") {
        // Informational MMR roots (F53). Explicitly NOT a consensus input:
        // validation never consults these values.
        std::ostringstream os;
        os << "{\"network\":\"" << params.network_name << "\",\"chain_id\":" << params.chain_id
           << ",\"genesis\":\"" << hex_encode(genesis_hash_for(params))
           << "\",\"utxo_root\":\"" << hex_encode(node.utxo_accumulator_root(false))
           << "\",\"spent_root\":\"" << hex_encode(node.utxo_accumulator_root(true))
           << "\",\"utxo_count\":" << node.accumulator_utxo_count()
           << ",\"spent_count\":" << node.accumulator_spent_count()
           << ",\"spent_complete\":" << (node.accumulator_spent_complete() ? "true" : "false")
           << ",\"smt_root\":\"" << hex_encode(node.smt_root()) << "\""
           << ",\"mode\":\"informational-not-consensus\"}";
        return {200, os.str()};
    }
    if (path == "/relaystats") {
        std::ostringstream os;
        os << "{\"network\":\"" << params.network_name << "\",\"chain_id\":" << params.chain_id
           << ",\"compact_attempts\":" << node.compact_attempts()
           << ",\"compact_success\":" << node.compact_success()
           << ",\"compact_fallbacks\":" << node.compact_fallbacks()
           << ",\"compact_missing_txs\":" << node.compact_missing_txs()
           << ",\"inv_pulled_txs\":" << node.inv_pulled_txs()
           << ",\"mempool\":" << node.mempool().size() << "}";
        return {200, os.str()};
    }
    if (path == "/stats") {
        const ChainStats s = compute_chain_stats(node);
        std::ostringstream os;
        os << "{\"network\":\"" << params.network_name << "\",\"genesis\":\""
           << hex_encode(genesis_hash_for(params)) << "\",\"chain_id\":" << s.chain_id
           << ",\"height\":" << s.height
           << ",\"tip\":\"" << s.tip_hex << "\""
           << ",\"issued\":" << s.issued
           << ",\"utxos\":" << s.utxos
           << ",\"chainwork_hex\":\"" << s.chainwork_hex << "\""
           << ",\"sampled_blocks\":" << s.sampled_blocks
           << ",\"sample_timespan_seconds\":" << s.sample_timespan_seconds
           << ",\"est_hashrate_work_per_second_hex\":"
           << (s.rate_hex.empty() ? "null" : "\"" + s.rate_hex + "\"")
           << ",\"est_hashrate_hps\":"
           << (s.rate_dec.empty() ? "null" : s.rate_dec)
           << ",\"hashrate_kind\":\"estimated_from_block_targets\""
           << ",\"mempool\":" << node.mempool().size() << "}";
        return {200, os.str()};
    }
    if (path == "/block") {
        std::ostringstream os;
        os << "{\"height\":" << node.chain().height()
           << ",\"hash\":\"" << hex_encode(node.chain().tip_hash()) << "\""
           << ",\"timestamp\":" << tip.timestamp
           << ",\"tx_count\":" << tip.tx_count
           << ",\"target\":\"" << target_to_hex(tip.target) << "\"" << "}";
        return {200, os.str()};
    }
    if (path.rfind("/height/", 0) == 0) {
        uint32_t height = 0;
        try {
            const std::string num = path.substr(8);
            if (num.empty() || num.find_first_not_of("0123456789") != std::string::npos) {
                throw std::invalid_argument("bad height");
            }
            height = static_cast<uint32_t>(std::stoul(num));
        } catch (...) { return {404, "{\"error\":\"bad height\"}"}; }
        Block found_block;
        std::string err;
        if (node.load_block_by_height(height, found_block, err)) {
            const BlockHeader& h = found_block.header;
            std::ostringstream os;
            os << "{\"height\":" << height
               << ",\"hash\":\"" << hex_encode(h.hash()) << "\""
               << ",\"timestamp\":" << h.timestamp
               << ",\"tx_count\":" << h.tx_count << "}";
            return {200, os.str()};
        }
        return {404, "{\"error\":\"block not found\"}"};
    }
    if (path.rfind("/tx/", 0) == 0) {
        Hash256 wanted;
        if (!hash256_from_hex(path.substr(4), wanted)) return {404, "{\"error\":\"bad txid\"}"};
        Transaction found_tx;
        uint32_t height = 0;
        std::string err;
        if (node.find_transaction(wanted, found_tx, height, err)) {
            std::ostringstream os;
            os << "{\"txid\":\"" << hex_encode(found_tx.txid()) << "\""
               << ",\"height\":" << height
               << ",\"version\":" << found_tx.version
               << ",\"chain_id\":" << found_tx.chain_id
               << ",\"inputs\":" << found_tx.inputs.size()
               << ",\"outputs\":" << found_tx.outputs.size() << "}";
            return {200, os.str()};
        }
        return {404, "{\"error\":\"transaction not found\"}"};
    }
    if (path.rfind("/txhex/", 0) == 0) {
        Hash256 wanted;
        if (!hash256_from_hex(path.substr(7), wanted)) return {404, "{\"error\":\"bad txid\"}"};
        Transaction found_tx;
        uint32_t height = 0;
        std::string err;
        if (node.find_transaction(wanted, found_tx, height, err)) {
            return {200, "{\"txid\":\"" + hex_encode(found_tx.txid()) +
                            "\",\"height\":" + std::to_string(height) +
                            ",\"hex\":\"" + hex_encode(found_tx.serialize_full()) + "\"}"};
        }
        return {404, "{\"error\":\"transaction not found\"}"};
    }
    if (path.rfind("/block/", 0) == 0) {
        std::string hash = path.substr(7);
        if (hash == hex_encode(node.chain().tip_hash())) {
            std::ostringstream os;
            os << "{\"height\":" << node.chain().height()
               << ",\"hash\":\"" << hash << "\""
               << ",\"timestamp\":" << tip.timestamp
               << ",\"tx_count\":" << tip.tx_count << "}";
            return {200, os.str()};
        }
        Hash512 wanted;
        if (!hash512_from_hex(hash, wanted)) return {404, "{\"error\":\"bad hash\"}"};
        Block found_block;
        std::string err;
        if (node.load_block_by_hash(wanted, found_block, err)) {
            const BlockHeader& h = found_block.header;
            std::ostringstream os;
            os << "{\"hash\":\"" << hash << "\""
               << ",\"timestamp\":" << h.timestamp
               << ",\"tx_count\":" << h.tx_count
               << ",\"target\":\"" << target_to_hex(h.target) << "\"}";
            return {200, os.str()};
        }
        return {404, "{\"error\":\"block not found\"}"};
    }
    if (path.rfind("/blockhex/", 0) == 0) {
        std::string hash = path.substr(10);
        Hash512 wanted;
        if (!hash512_from_hex(hash, wanted)) return {404, "{\"error\":\"bad hash\"}"};
        Block found_block;
        std::string err;
        if (node.load_block_by_hash(wanted, found_block, err)) {
            return {200, "{\"hash\":\"" + hash + "\",\"hex\":\"" + hex_encode(found_block.serialize()) + "\"}"};
        }
        return {404, "{\"error\":\"block not found\"}"};
    }
    if (path.rfind("/address/", 0) == 0) {
        SignatureAlgorithm alg = SignatureAlgorithm::kNone;
        Bytes commitment;
        const std::string address = path.substr(9);
        if (!decode_address(address, alg, commitment, params.address_prefix)) {
            return {404, "{\"error\":\"bad address for this network\"}"};
        }
        const Bytes script = make_p2sig_locking_script_commitment(alg, commitment);
        unsigned __int128 balance = 0;
        size_t count = 0;
        for (const auto& [op, coin] : node.chain().utxo().coins()) {
            if (coin.locking_script == script) {
                balance += coin.value;
                ++count;
            }
        }
        std::ostringstream os;
        os << "{\"address\":\"" << json_escape(address) << "\",\"alg\":"
           << static_cast<unsigned>(alg) << ",\"commitment\":\"" << hex_encode(commitment)
           << "\",\"balance\":" << static_cast<uint64_t>(balance) << ",\"utxos\":" << count
           << ",\"txs\":[";
        bool first_tx = true;
        for (const auto& [h, tx] : node.transactions_for_script(script, 50)) {
            os << (first_tx ? "" : ",") << "{\"txid\":\"" << hex_encode(tx.txid())
               << "\",\"height\":" << h << "}";
            first_tx = false;
        }
        os << "]}";
        return {200, os.str()};
    }
    return {404, "{\"error\":\"not found\",\"path\":\"" + json_escape(path) + "\"}"};
}

bool RpcServer::rate_limited_allowed(const std::string& key, double burst, double refill_per_sec) {
    constexpr size_t kMaxTrackedKeys = 10000;
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(rate_mutex_);
    if (rate_buckets_.size() >= kMaxTrackedKeys) {
        for (auto it = rate_buckets_.begin(); it != rate_buckets_.end();) {
            if (now - it->second.last > std::chrono::seconds(60)) {
                it = rate_buckets_.erase(it);
            } else {
                ++it;
            }
        }
        if (rate_buckets_.size() >= kMaxTrackedKeys) return true; // fail open; handler cap still applies
    }
    auto it = rate_buckets_.find(key);
    if (it == rate_buckets_.end()) {
        rate_buckets_.emplace(key, TokenBucket{burst - 1.0, now});
        return true;
    }
    const double elapsed = std::chrono::duration<double>(now - it->second.last).count();
    it->second.last = now;
    it->second.tokens = std::min(burst, it->second.tokens + elapsed * refill_per_sec);
    if (it->second.tokens >= 1.0) {
        it->second.tokens -= 1.0;
        return true;
    }
    return false;
}

void RpcServer::note_violation(const std::string& key) {
    constexpr int kBanViolations = 50;
    constexpr auto kBanWindow = std::chrono::seconds(300);
    constexpr auto kBanDuration = std::chrono::seconds(60);
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(rate_mutex_);
    if (ban_states_.size() >= 10000 && ban_states_.find(key) == ban_states_.end()) {
        // Bound memory under IP churn: drop expired bans, then stop tracking
        // new keys (handler cap and rate buckets still apply).
        for (auto it = ban_states_.begin(); it != ban_states_.end();) {
            if (now > it->second.banned_until && now - it->second.first_violation > kBanWindow) {
                it = ban_states_.erase(it);
            } else {
                ++it;
            }
        }
        if (ban_states_.size() >= 10000) return;
    }
    BanState& st = ban_states_[key];
    if (st.violations == 0 || now - st.first_violation > kBanWindow) {
        st.violations = 0;
        st.first_violation = now;
    }
    if (++st.violations >= kBanViolations) {
        st.banned_until = now + kBanDuration;
        st.violations = 0;
    }
}

bool RpcServer::is_banned(const std::string& key) {
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(rate_mutex_);
    auto it = ban_states_.find(key);
    return it != ban_states_.end() && it->second.banned_until > now;
}

int RpcServer::run(uint16_t port, std::string& err) {
    // Transport security (see doc/RPC.md): TLS certificate+key envs enable
    // TLS (self-signed is acceptable for regtest/dev; point them at a real
    // CA chain in production). Plaintext is refused unless explicitly opted
    // in with AURELIA_RPC_ALLOW_PLAIN=1 for local development only.
    const char* cert_env = std::getenv("AURELIA_RPC_TLS_CERT");
    const char* key_env = std::getenv("AURELIA_RPC_TLS_KEY");
    const char* plain_env = std::getenv("AURELIA_RPC_ALLOW_PLAIN");
    const bool have_cert = cert_env && *cert_env;
    const bool have_key = key_env && *key_env;
    const bool allow_plain = plain_env && plain_env[0] == '1';
    if (have_cert != have_key) {
        err = "RPC TLS requires both AURELIA_RPC_TLS_CERT and AURELIA_RPC_TLS_KEY";
        std::cerr << "rpc: " << err << "\n";
        return 1;
    }
    if (!have_cert && !allow_plain) {
        err = "refusing plaintext RPC: set AURELIA_RPC_TLS_CERT/AURELIA_RPC_TLS_KEY "
              "(self-signed is acceptable for regtest) or AURELIA_RPC_ALLOW_PLAIN=1 "
              "for local development only";
        std::cerr << "rpc: " << err << "\n";
        return 1;
    }
    TcpListener listener;
    if (!listener.listen(port, err)) return 1;
    if (have_cert && std::getenv("AURELIA_RPC_TLS_AUTOPROVISION") &&
        std::getenv("AURELIA_RPC_TLS_AUTOPROVISION")[0] == '1') {
        if (!ensure_self_signed_cert(cert_env, key_env, "localhost", err)) {
            std::cerr << "rpc: " << err << "\n";
            return 1;
        }
        std::cout << "rpc: self-signed TLS certificate provisioned (regtest/dev)\n";
    }
    if (have_cert && !listener.enable_tls(cert_env, key_env, err)) {
        std::cerr << "rpc: " << err << "\n";
        return 1;
    }
    if (!have_cert) {
        std::cout << "warning: RPC plaintext allowed by AURELIA_RPC_ALLOW_PLAIN=1 "
                     "(local dev/regtest only — never in production)\n";
    }
    std::cout << "rpc listening on port " << port << (have_cert ? " (TLS)" : " (plaintext)") << "\n";
    while (true) {
        auto* conn = new TcpConnection();
        if (!listener.accept(*conn, err)) {
            delete conn;
            if (err.rfind("tls:", 0) == 0) {
                std::cerr << "rpc tls handshake failed: " << err << "\n";
                continue;
            }
            std::cerr << "rpc accept failed: " << err << "\n";
            return 1;
        }
        // Thread-per-connection: header reads are slow (deadline-bounded) and
        // must not block other clients. Chain reads inside handle_client are
        // serialized with the node mutex; socket I/O stays outside the lock.
        std::thread([this, conn, keep_alive = keep_alive_]() {
            handle_client(*conn);
            conn->close();
            delete conn;
        }).detach();
    }
}

void RpcServer::handle_client(TcpConnection& conn) {
    constexpr int kMaxRpcHandlers = 64;
    if (active_handlers_.fetch_add(1) >= kMaxRpcHandlers) {
        active_handlers_.fetch_sub(1);
        std::string cap_err;
        (void)send_http_typed(conn, 503, "{\"error\":\"too many connections\"}", "application/json",
                              cap_err);
        return;
    }
    struct ActiveGuard {
        std::atomic<int>& counter;
        ~ActiveGuard() { counter.fetch_sub(1); }
    } active_guard{active_handlers_};
    std::string err;
    std::string headers;
    if (!read_http_headers(conn, headers, err)) {
        (void)send_http(conn, 400, "{\"error\":\"bad request\"}", err);
        return;
    }
        RpcRequestHead head;
        std::string method, target;
        if (parse_rpc_request_head(headers, head)) {
            method = head.method;
            target = head.target;
        }
        const std::string peer_key = conn.peer_address();
        if (is_banned(peer_key)) {
            (void)send_http_typed(conn, 429, "{\"error\":\"ip temporarily banned\"}", "application/json",
                                  err);
            return;
        }
        {
            std::string cls;
            double burst = 0.0;
            double refill = 0.0;
            endpoint_limit(target, cls, burst, refill);
            if (!rate_limited_allowed(peer_key + "|" + cls, burst, refill)) {
                note_violation(peer_key);
                (void)send_http_typed(conn, 429, "{\"error\":\"rate limited\"}", "application/json", err);
                return;
            }
        }
        // Optional bearer-token auth: when AURELIA_RPC_TOKEN is set, every
        // request must carry "Authorization: Bearer <token>". Unset keeps the
        // legacy open-observer behavior for local regtest only.
        if (const char* token_env = std::getenv("AURELIA_RPC_TOKEN"); token_env && *token_env) {
            const std::string auth = head.authorization;
            bool ok = auth.rfind("Bearer ", 0) == 0;
            const std::string provided = ok ? auth.substr(7) : std::string();
            const std::string expected(token_env);
            ok = ok && provided.size() == expected.size() &&
                 sodium_memcmp(provided.data(), expected.data(), expected.size()) == 0;
            if (!ok) {
                (void)send_http_typed(conn, 401, "{\"error\":\"unauthorized\"}", "application/json",
                                      err);
                return;
            }
        }
        if (method == "GET" && target == "/explorer") {
            std::lock_guard<std::recursive_mutex> lock(node_.mutex());
            const ConsensusParams& params = node_.chain().params();
            const BlockHeader& tip = node_.chain().tip().header;
            const uint32_t height = node_.chain().height();
            const ChainStats stats = compute_chain_stats(node_);
            std::ostringstream html;
            html << "<!doctype html><html><head><meta charset='utf-8'><title>Aurelia Explorer</title>"
                 << "<style>body{font-family:monospace;background:#111;color:#eee;padding:2em}"
                 << "table{border-collapse:collapse}td,th{border:1px solid #444;padding:.4em}"
                 << "input{background:#222;color:#eee;border:1px solid #444;padding:.3em}"
                 << "button{background:#333;color:#eee;border:1px solid #666;padding:.3em}</style>"
                 << "</head><body><h1>Aurelia Explorer</h1><table>"
                 << "<tr><th>network</th><td>" << params.network_name << "</td></tr>"
                 << "<tr><th>chain_id</th><td>" << params.chain_id << "</td></tr>"
                 << "<tr><th>genesis</th><td>" << hex_encode(genesis_hash_for(params)) << "</td></tr>"
                 << "<tr><th>height</th><td>" << height << "</td></tr>"
                 << "<tr><th>tip</th><td><a href=\"/explorer/block/" << hex_encode(node_.chain().tip_hash())
                 << "\">" << hex_encode(node_.chain().tip_hash()) << "</a></td></tr>"
                 << "<tr><th>utxos</th><td>" << node_.chain().utxo().size() << "</td></tr>"
                 << "<tr><th>issued</th><td>" << total_issued_after(params, height) << "</td></tr>"
                 << "<tr><th>mempool</th><td>" << node_.mempool().size() << "</td></tr>"
                 << "<tr><th>timestamp</th><td>" << tip.timestamp << "</td></tr>"
                 << "<tr><th>target</th><td>" << target_to_hex(tip.target) << "</td></tr>"
                 << "<tr><th>est. hashrate</th><td>"
                 << (stats.rate_dec.empty()
                         ? "n/a (insufficient block history)"
                         : stats.scaled_rate + " H/s (" + stats.rate_dec + " H/s exact)")
                 << "</td></tr>"
                 << "<tr><th>hashrate sample</th><td>last " << stats.sampled_blocks
                 << " blocks over " << stats.sample_timespan_seconds
                 << "s; estimated from block targets+timestamps, not measured local mining</td></tr>"
                 << "</table><h2>Lookup</h2>"
                 << "<form onsubmit=\"location.href='/explorer/block/'+this.elements.h.value;return false;\">"
                 << "<input name=\"h\" size=\"68\" placeholder=\"block hash (128 hex)\"> <button>Block</button></form>"
                 << "<form onsubmit=\"location.href='/explorer/tx/'+this.elements.h.value;return false;\">"
                 << "<input name=\"h\" size=\"68\" placeholder=\"txid (64 hex)\"> <button>Transaction</button></form>"
                 << "<form onsubmit=\"location.href='/explorer/height/'+this.elements.h.value;return false;\">"
                 << "<input name=\"h\" size=\"68\" placeholder=\"height (decimal)\"> <button>Height</button></form>"
                 << "<h2>Recent blocks</h2><ul>";
            const uint32_t first_recent = height > 10 ? height - 9 : 1;
            for (uint32_t h = height; height > 0 && h >= first_recent; --h) {
                Block b;
                std::string lerr;
                if (!node_.load_block_by_height(h, b, lerr)) break;
                html << "<li><a href=\"/explorer/block/" << hex_encode(b.header.hash()) << "\">#" << h
                     << "</a> txs=" << b.header.tx_count << "</li>";
                if (h == first_recent) break;
            }
            html << "</ul><p>Observer-only. Data comes from the node's own chainstate/storage.</p></body></html>";
            (void)send_http_typed(conn, 200, html.str(), "text/html; charset=utf-8", err);
            return;
        }
        if (method == "GET" && target.rfind("/explorer/height/", 0) == 0) {
            std::lock_guard<std::recursive_mutex> lock(node_.mutex());
            uint32_t wanted = 0;
            try {
                const std::string num = target.substr(17);
                if (num.empty() || num.find_first_not_of("0123456789") != std::string::npos) {
                    throw std::invalid_argument("bad height");
                }
                wanted = static_cast<uint32_t>(std::stoul(num));
            } catch (...) {
                (void)send_http_typed(conn, 404, "<h1>404 bad height</h1>", "text/html; charset=utf-8", err);
                return;
            }
            Block found_block;
            std::string lerr;
            if (!node_.load_block_by_height(wanted, found_block, lerr)) {
                (void)send_http_typed(conn, 404, "<h1>404 block not found</h1>", "text/html; charset=utf-8", err);
                return;
            }
            const BlockHeader& h = found_block.header;
            std::ostringstream os;
            os << "<!doctype html><html><head><meta charset='utf-8'><title>Block</title>"
               << "<style>body{font-family:monospace;background:#111;color:#eee;padding:2em}"
               << "table{border-collapse:collapse}td,th{border:1px solid #444;padding:.4em}</style></head><body>"
               << "<h1>Block</h1><table>"
               << "<tr><th>height</th><td>" << wanted << "</td></tr>"
               << "<tr><th>hash</th><td><a href=\"/explorer/block/" << hex_encode(h.hash()) << "\">"
               << hex_encode(h.hash()) << "</a></td></tr>"
               << "<tr><th>previous</th><td>" << hex_encode(h.previous_hash) << "</td></tr>"
               << "<tr><th>merkle_root</th><td>" << hex_encode(h.merkle_root) << "</td></tr>"
               << "<tr><th>timestamp</th><td>" << h.timestamp << "</td></tr>"
               << "<tr><th>tx_count</th><td>" << h.tx_count << "</td></tr>"
               << "</table><h2>Transactions</h2><ul>";
            for (const auto& tx : found_block.transactions) {
                os << "<li><a href=\"/explorer/tx/" << hex_encode(tx.txid()) << "\">" << hex_encode(tx.txid())
                   << "</a> inputs=" << tx.inputs.size() << " outputs=" << tx.outputs.size() << "</li>";
            }
            os << "</ul><p><a href=\"/explorer\">back</a></p></body></html>";
            (void)send_http_typed(conn, 200, os.str(), "text/html; charset=utf-8", err);
            return;
        }
        if (method == "GET" && target.rfind("/explorer/block/", 0) == 0) {
            std::lock_guard<std::recursive_mutex> lock(node_.mutex());
            Hash512 wanted;
            if (!hash512_from_hex(target.substr(16), wanted)) {
                (void)send_http_typed(conn, 404, "<h1>404 bad block hash</h1>", "text/html; charset=utf-8", err);
                return;
            }
            Block found_block;
            std::string lerr;
            if (!node_.load_block_by_hash(wanted, found_block, lerr)) {
                (void)send_http_typed(conn, 404, "<h1>404 block not found</h1>", "text/html; charset=utf-8", err);
                return;
            }
            const BlockHeader& h = found_block.header;
            std::ostringstream os;
            os << "<!doctype html><html><head><meta charset='utf-8'><title>Block</title>"
               << "<style>body{font-family:monospace;background:#111;color:#eee;padding:2em}"
               << "table{border-collapse:collapse}td,th{border:1px solid #444;padding:.4em}</style></head><body>"
               << "<h1>Block</h1><table>"
               << "<tr><th>hash</th><td>" << hex_encode(h.hash()) << "</td></tr>"
               << "<tr><th>previous</th><td>" << hex_encode(h.previous_hash) << "</td></tr>"
               << "<tr><th>merkle_root</th><td>" << hex_encode(h.merkle_root) << "</td></tr>"
               << "<tr><th>timestamp</th><td>" << h.timestamp << "</td></tr>"
               << "<tr><th>tx_count</th><td>" << h.tx_count << "</td></tr>"
               << "</table><h2>Transactions</h2><ul>";
            for (const auto& tx : found_block.transactions) {
                os << "<li><a href=\"/explorer/tx/" << hex_encode(tx.txid()) << "\">" << hex_encode(tx.txid())
                   << "</a> inputs=" << tx.inputs.size() << " outputs=" << tx.outputs.size() << "</li>";
            }
            os << "</ul><p><a href=\"/explorer\">back</a></p></body></html>";
            (void)send_http_typed(conn, 200, os.str(), "text/html; charset=utf-8", err);
            return;
        }
        if (method == "GET" && target.rfind("/explorer/tx/", 0) == 0) {
            std::lock_guard<std::recursive_mutex> lock(node_.mutex());
            Hash256 wanted;
            if (!hash256_from_hex(target.substr(13), wanted)) {
                (void)send_http_typed(conn, 404, "<h1>404 bad txid</h1>", "text/html; charset=utf-8", err);
                return;
            }
            Transaction found_tx;
            uint32_t found_height = 0;
            std::string lerr;
            if (!node_.find_transaction(wanted, found_tx, found_height, lerr)) {
                (void)send_http_typed(conn, 404, "<h1>404 transaction not found</h1>",
                                      "text/html; charset=utf-8", err);
                return;
            }
            std::ostringstream os;
            os << "<!doctype html><html><head><meta charset='utf-8'><title>Transaction</title>"
               << "<style>body{font-family:monospace;background:#111;color:#eee;padding:2em}"
               << "table{border-collapse:collapse}td,th{border:1px solid #444;padding:.4em}</style></head><body>"
               << "<h1>Transaction</h1><table>"
               << "<tr><th>txid</th><td>" << hex_encode(found_tx.txid()) << "</td></tr>"
               << "<tr><th>height</th><td>" << found_height << "</td></tr>"
               << "<tr><th>version</th><td>" << found_tx.version << "</td></tr>"
               << "<tr><th>chain_id</th><td>" << found_tx.chain_id << "</td></tr>"
               << "</table><h2>Inputs</h2><ul>";
            for (const auto& in : found_tx.inputs) {
                os << "<li>" << hex_encode(in.previous.txid) << ":" << in.previous.index << "</li>";
            }
            os << "</ul><h2>Outputs</h2><ul>";
            for (const auto& out : found_tx.outputs) {
                os << "<li>value=" << out.value << " script=" << hex_encode(out.locking_script) << "</li>";
            }
            os << "</ul><p><a href=\"/explorer\">back</a></p></body></html>";
            (void)send_http_typed(conn, 200, os.str(), "text/html; charset=utf-8", err);
            return;
        }
        if (method == "GET" && target.rfind("/explorer/address/", 0) == 0) {
            std::lock_guard<std::recursive_mutex> lock(node_.mutex());
            SignatureAlgorithm alg = SignatureAlgorithm::kNone;
            Bytes commitment;
            const std::string address = target.substr(18);
            if (!decode_address(address, alg, commitment, node_.chain().params().address_prefix)) {
                (void)send_http_typed(conn, 404, "<h1>404 bad address for this network</h1>", "text/html; charset=utf-8", err);
                return;
            }
            const Bytes script = make_p2sig_locking_script_commitment(alg, commitment);
            unsigned __int128 balance = 0;
            std::ostringstream os;
            os << "<!doctype html><html><head><meta charset='utf-8'><title>Address</title>"
               << "<style>body{font-family:monospace;background:#111;color:#eee;padding:2em}"
               << "table{border-collapse:collapse}td,th{border:1px solid #444;padding:.4em}</style></head><body>"
               << "<h1>Address</h1><table>"
               << "<tr><th>address</th><td>" << json_escape(address) << "</td></tr>"
               << "<tr><th>alg</th><td>" << static_cast<unsigned>(alg) << "</td></tr>"
               << "<tr><th>commitment</th><td>" << hex_encode(commitment) << "</td></tr>"
               << "</table><h2>UTXOs</h2><ul>";
            size_t count = 0;
            for (const auto& [op, coin] : node_.chain().utxo().coins()) {
                if (coin.locking_script == script) {
                    balance += coin.value;
                    ++count;
                    os << "<li>" << hex_encode(op.txid) << ":" << op.index << " value=" << coin.value
                       << "</li>";
                }
            }
            os << "</ul><h2>Transactions</h2><ul>";
            for (const auto& [h, tx] : node_.transactions_for_script(script, 50)) {
                os << "<li><a href=\"/explorer/tx/" << hex_encode(tx.txid()) << "\">"
                   << hex_encode(tx.txid()) << "</a> height=" << h << "</li>";
            }
            os << "</ul><table><tr><th>balance</th><td>" << static_cast<uint64_t>(balance)
               << "</td></tr><tr><th>utxos</th><td>" << count
               << "</td></tr></table><p><a href=\"/explorer\">back</a></p></body></html>";
            (void)send_http_typed(conn, 200, os.str(), "text/html; charset=utf-8", err);
            return;
        }
        std::pair<int, std::string> result;
        {
            std::lock_guard<std::recursive_mutex> lock(node_.mutex());
            result = route(node_, method, target, head.query);
        }
        (void)send_http(conn, result.first, result.second, err);
}

} // namespace aurelia
