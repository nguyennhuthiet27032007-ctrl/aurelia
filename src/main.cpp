#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstring>
#if !defined(_WIN32) && defined(__has_include) && __has_include(<termios.h>)
#include <termios.h>
#include <unistd.h>
#endif
#ifdef _WIN32
#include <conio.h>
#endif
#include <cstdint>
#include <iostream>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <random>
#include <sodium.h>
#include <string>
#include <thread>
#include <vector>

#include "consensus/chainwork.h"
#include "consensus/chainwork.h"
#include "consensus/subsidy.h"
#include "crypto/hash.h"
#include "init.h"
#include "kernel/chainstate.h"
#include "mining/gpu_miner.h"
#include "crypto/ct.h"
#include "crypto/ring.h"
#include "mining/miner.h"
#include "net/iblt.h"
#include "net/sync_tuning.h"
#include "net/sync_scheduler.h"
#include "net/net.h"
#include "node/blockstorage.h"
#include "node/context.h"
#include "node/doctor.h"
#include "rpc/server.h"
#include "wallet/store.h"
#include "wallet/wallet.h"

using namespace aurelia;

static std::atomic<bool> g_shutdown{false};
static std::atomic<int> g_peer_count{0};

// Per-IP inbound connection bookkeeping (Sybil/flood resistance): at most
// 8 concurrent connections from one source IP.
static std::mutex g_ip_mutex;
static std::map<std::string, int> g_ip_counts;

static bool ip_acquire(const std::string& ip) {
    if (ip.empty()) return true;
    std::lock_guard<std::mutex> lock(g_ip_mutex);
    int& c = g_ip_counts[ip];
    if (c >= 8) return false;
    ++c;
    return true;
}

static void ip_release(const std::string& ip) {
    if (ip.empty()) return;
    std::lock_guard<std::mutex> lock(g_ip_mutex);
    auto it = g_ip_counts.find(ip);
    if (it != g_ip_counts.end() && --it->second <= 0) g_ip_counts.erase(it);
}

// Temporary IP bans for repeated handshake failures / score exhaustion.
static std::map<std::string, std::chrono::steady_clock::time_point> g_ip_bans;
static std::map<std::string, int> g_ip_hs_fails;

static bool ip_banned(const std::string& ip) {
    if (ip.empty()) return false;
    std::lock_guard<std::mutex> lock(g_ip_mutex);
    auto it = g_ip_bans.find(ip);
    return it != g_ip_bans.end() && it->second > std::chrono::steady_clock::now();
}

static void ip_ban(const std::string& ip, std::chrono::seconds duration) {
    if (ip.empty()) return;
    std::lock_guard<std::mutex> lock(g_ip_mutex);
    g_ip_bans[ip] = std::chrono::steady_clock::now() + duration;
    g_ip_hs_fails.erase(ip);
}

static void ip_note_handshake_failure(const std::string& ip) {
    if (ip.empty()) return;
    bool ban = false;
    {
        std::lock_guard<std::mutex> lock(g_ip_mutex);
        if (++g_ip_hs_fails[ip] >= 10) {
            ban = true;
            g_ip_hs_fails.erase(ip);
        }
    }
    if (ban) ip_ban(ip, std::chrono::seconds(300));
}

static void ip_handshake_reset(const std::string& ip) {
    if (ip.empty()) return;
    std::lock_guard<std::mutex> lock(g_ip_mutex);
    g_ip_hs_fails.erase(ip);
}
static void on_shutdown_signal(int) { g_shutdown = true; }

// Active network for this process (F50). Defaults to regtest for backward
// compatibility with every existing invocation/script; --network or
// AURELIA_NETWORK selects another network explicitly. Never falls back to
// mainnet silently: unknown names are rejected in main() before dispatch.
static const ConsensusParams* g_active_params = &regtest_params();
static const ConsensusParams& active_params() { return *g_active_params; }

static void print_usage(const char* argv0) {
    std::cout << "usage:\n"
              << "  " << argv0 << " [--network mainnet|testnet|regtest] <command> [args]  (default network: regtest; env AURELIA_NETWORK also works)\n"
              << "  " << argv0 << " info [chain_id]\n"
              << "  " << argv0 << " demo <blocks> [chain_id]\n"
              << "  " << argv0 << " serve <port> [storage_path]\n"
              << "  " << argv0 << " push <host> <port> <blocks> [storage_path]\n"
              << "  " << argv0 << " fetch <host> <port> <from> <to> [storage_path]\n"
              << "  " << argv0 << " gettx <host> <port> <txid_hex>\n"
              << "  " << argv0 << " sync <host> <port> [storage_path]\n"
              << "  " << argv0 << " headers <host> <port> [storage_path]\n"
              << "  " << argv0 << " rpc <port> [storage_path]\n"
              << "  " << argv0 << " witness <host> <port> <txid_hex> <index>\n"
              << "  " << argv0 << " wallet new <path> [ed25519|mldsa]\n"
              << " wallet backup <path> <backup_path>\n"
              << " wallet restore <backup_path> <path>\n"
              << "  " << argv0 << " wallet newenc <path> <password> [ed25519|mldsa]\n"
              << " stats [storage_path]\n"
              << " utxodigest [storage_path]\n"
              << "  " << argv0 << " wallet info <path> [password]\n"
              << "  " << argv0 << " wallet balance <wallet> [storage] [password]\n"
              << "  " << argv0 << " wallet send <wallet> <to_address> <amount> [storage] [password]\n"
              << " txbroadcast <host> <port> <wallet> <to_address> <amount> [storage] [password]\n"
              << "  " << argv0 << " mine <blocks> <wallet> [storage] [password]\n"
              << "  " << argv0 << " poolserve <port> <storage> <wallet> [password]\n"
              << "  " << argv0 << " poolmine <host> <port>\n"
              << "  " << argv0 << " snapshot export <storage> <outdir>\n"
              << "  " << argv0 << " snapshot import <bundle_dir> <storage>\n"
              << "  " << argv0 << " doctor <storage> [--repair]\n"
              << "  " << argv0 << " version\n";
}

static int cmd_utxodigest(const std::string& storage_path) {
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    std::string err;
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    std::cout << "height=" << node.chain().height() << "\n"
              << "tip=" << hex_encode(node.tip_hash()) << "\n"
              << "utxos=" << node.chain().utxo().size() << "\n"
              << "digest=" << utxo_digest_hex(node.chain().utxo()) << "\n";
    return 0;
}

// F85: storage self-diagnosis (and optional snapshot repair from replay).
static int cmd_doctor(const std::string& storage_path, bool repair) {
    std::error_code ec;
    if (!std::filesystem::exists(storage_path, ec)) {
        std::cerr << "doctor: storage path does not exist: " << storage_path << "\n";
        return 2;
    }
    DoctorReport rep;
    try {
        rep = diagnose_storage(storage_path, active_params(), repair);
    } catch (const std::exception& e) {
        std::cerr << "doctor: diagnosis failed with exception: " << e.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "doctor: diagnosis failed with unknown exception\n";
        return 1;
    }
    if (!rep.opened) {
        std::cerr << "doctor: cannot open storage: " << rep.repair_err << "\n";
        return 2;
    }
    std::cout << "doctor: blocks=" << rep.stored_blocks << "\n";
    if (!rep.snapshot_present) {
        std::cout << "doctor: snapshot=absent\n";
    } else if (!rep.snapshot_loads) {
        std::cout << "doctor: snapshot=corrupt (" << rep.snapshot_err << ")\n";
    } else {
        std::cout << "doctor: snapshot=ok height=" << rep.snapshot_height << "\n";
    }
    if (rep.replay_ok) {
        std::cout << "doctor: replay=ok height=" << rep.replay_height << "\n";
    } else {
        std::cout << "doctor: replay=failed (" << rep.replay_err << ")\n";
    }
    if (rep.snapshot_loads && rep.replay_ok) {
        std::cout << "doctor: snapshot_vs_replay=" << (rep.snapshot_matches_replay ? "match" : "MISMATCH") << "\n";
    }
    std::cout << "doctor: canonical_index=" << (rep.canonical_index_ok ? "ok" : "check") << "\n";
    if (rep.repaired) {
        std::cout << "doctor: snapshot repaired from replay\n";
    } else if (repair && !rep.repair_err.empty()) {
        std::cout << "doctor: repair failed: " << rep.repair_err << "\n";
    }
    const bool healthy = rep.healthy() || rep.repaired;
    std::cout << "doctor: " << (healthy ? "healthy" : "UNHEALTHY") << "\n";
    return healthy ? 0 : 1;
}

static int cmd_stats(const std::string& storage_path) {
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    std::string err;
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    const uint32_t height = node.chain().height();
    // Work sum over the last <=2016 blocks for a hashrate estimate
    // (expected hashes per second over the sampled window).
    BigUInt work_sum(0);
    uint64_t oldest_ts = node.chain().tip().header.timestamp;
    size_t sampled = 0;
    // Walk by height through storage (canonical index): after a snapshot
    // restore the in-memory chain holds only the tip entry, and pruned
    // nodes still retain their most recent window on disk.
    for (uint32_t h = height; h >= 1 && sampled < 2016; --h) {
        Block blk;
        if (!node.load_block_by_height(h, blk, err)) break;
        work_sum = work_sum.add(work_for_target(blk.header.target));
        oldest_ts = blk.header.timestamp;
        ++sampled;
        if (h == 1) break;
    }
    const uint64_t timespan = sampled > 1 ? node.chain().tip().header.timestamp - oldest_ts : 0;
    std::string rate_str = "n/a";
    if (timespan > 0 && sampled > 1) {
        rate_str = (work_sum / BigUInt(timespan)).to_hex();
    }
    std::cout << "chain_id=" << params.chain_id << "\n"
              << "height=" << height << "\n"
              << "tip=" << hex_encode(node.tip_hash()) << "\n"
              << "issued=" << total_issued_after(params, height) << "\n"
              << "utxos=" << node.chain().utxo().size() << "\n"
              << "chainwork_hex=" << node.chain().tip_chainwork().to_hex() << "\n"
              << "sampled_blocks=" << sampled << "\n"
              << "sample_timespan_seconds=" << timespan << "\n"
              << "est_hashrate_work_per_second_hex=" << rate_str << "\n";
    return 0;
}

static int cmd_info(uint32_t chain_id) {
    const ConsensusParams* selected = select_params(chain_id);
    if (!selected) {
        std::cerr << "unknown chain_id " << chain_id << " (valid: "
                  << mainnet_params().chain_id << "=mainnet, "
                  << testnet_params().chain_id << "=testnet, "
                  << regtest_params().chain_id << "=regtest)\n";
        return 1;
    }
    const ConsensusParams& params = *selected;
    ChainState chain(params);
    std::string err;
    if (!chain.initialize(err)) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    std::cout << "chain_id=" << params.chain_id << "\n";
    std::cout << "total_supply_units=" << params.total_supply_units << "\n";
    std::cout << "emission_blocks=" << params.emission_blocks << "\n";
    std::cout << "block_interval=" << params.block_interval_seconds << "\n";
    std::cout << "genesis=" << hex_encode(chain.tip_hash()) << "\n";
    std::cout << "genesis_target=" << target_to_hex(chain.tip().header.target) << "\n";
    std::cout << "issued_at_genesis=" << total_issued_after(params, 0) << "\n";
    return 0;
}

static std::vector<Transaction> select_mining_txs(NodeContext& node, const ConsensusParams& params);

static int cmd_demo(uint64_t blocks, uint32_t chain_id) {
    const ConsensusParams* selected = select_params(chain_id);
    if (!selected) {
        std::cerr << "unknown chain_id " << chain_id << " (valid: "
                  << mainnet_params().chain_id << "=mainnet, "
                  << testnet_params().chain_id << "=testnet, "
                  << regtest_params().chain_id << "=regtest)\n";
        return 1;
    }
    const ConsensusParams& params = *selected;
    NodeContext node(params);
    std::string err;
    if (!node.initialize(err)) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    auto wallet = create_wallet_key(params.allow_legacy_signatures
                                        ? SignatureAlgorithm::kEd25519Legacy
                                        : SignatureAlgorithm::kMlDsa65);
    if (!wallet) {
        std::cerr << "wallet key generation unavailable for selected params\n";
        return 1;
    }
    // F66-A001: timestamp must be tip+interval per block (as in mine/send
    // below). The previous form (tip_at_start + interval*height) compounds
    // quadratically across separate invocations and eventually puts every
    // mined block beyond now+max_future — bricking honest chain growth.
    for (uint64_t i = 0; i < blocks; ++i) {
        uint64_t height = node.chain().height() + 1;
        uint64_t timestamp = node.chain().tip().header.timestamp + params.block_interval_seconds;
        Block block;
        if (!mine_block(params, node.chain(), wallet->locking_script,
                        select_mining_txs(node, params), timestamp, 0, 1000000,
                        block, err)) {
            std::cerr << "mining failed at height " << height << ": " << err << "\n";
            return 1;
        }
        uint64_t now = 0; // 0 = ChainState uses the current system time
        if (!node.accept_block(block, now, err)) {
            std::cerr << "accept failed at height " << height << ": " << err << "\n";
            return 1;
        }
        if ((height % 500) == 0) std::cout << "height=" << height << "\n";
    }
    std::cout << "height=" << node.chain().height() << "\n";
    std::cout << "tip=" << hex_encode(node.chain().tip_hash()) << "\n";
    std::cout << "utxos=" << node.chain().utxo().size() << "\n";
    std::cout << "issued=" << total_issued_after(params, node.chain().height()) << "\n";
    std::cout << "address=" << wallet->address << "\n";
    return 0;
}

static HelloPayload make_hello(const NodeContext& node) {
    HelloPayload hello;
    hello.chain_id = node.chain_id();
    // v6 = genesis-aware + compact-block capable (AUTH2 mandatory since v2).
    // Gossip-capable clients raise this to 7 at their call sites.
    hello.version = 6;
    hello.height = node.chain_height();
    hello.tip_hash = node.tip_hash();
    hello.genesis_hash = genesis_hash_for(node.chain().params());
    // F64-04: draw the AUTH2 handshake nonce from libsodium's CSPRNG rather
    // than std::random_device, whose quality varies across stdlib/platform
    // implementations (historically deterministic on some MinGW builds).
    // The peer's fresh nonce still dominates replay resistance, but the
    // local contribution must be unpredictable too.
    ensure_crypto_init();
    randombytes_buf(&hello.nonce, sizeof(hello.nonce));
    return hello;
}

static Bytes encode_headers_payload(const std::vector<BlockHeader>& headers);

enum class PeerState { Discovered, Candidate, Connecting, Connected, Verified, Active, Failed, Expired, Banned };

struct PeerBookState {
    std::mutex mutex;
    std::set<std::string> known;
    std::set<std::string> persisted;
    std::string file;
    std::shared_ptr<NodeContext> node;
    int outbound = 0; // guarded by mutex
    // Eviction bookkeeping (guarded by mutex): insertion order counter per
    // entry, used to evict the least recently learned entry at capacity.
    std::map<std::string, uint64_t> last_seen;
    std::map<std::string, std::chrono::steady_clock::time_point> learned_at;
    uint64_t tick = 0;
    std::set<std::string> dialing; // guarded by mutex; eclipse diversity bookkeeping
    std::map<std::string, PeerState> states; // guarded by mutex
    std::map<std::string, double> quality;   // guarded by mutex, 0..1
};

static bool sync_from_peer(const std::string& host, uint16_t port, NodeContext& node, std::string& err,
                           const std::shared_ptr<PeerBookState>& book);

// Canonical peer-book endpoint key (F50): IPv6 hosts are bracketed so
// "[::1]:19001" stays unambiguous next to "127.0.0.1:19001".
static std::string endpoint_key(const std::string& host, uint16_t port) {
    if (host.find(':') != std::string::npos) return "[" + host + "]:" + std::to_string(port);
    return host + ":" + std::to_string(port);
}

// Parses "host:port" or "[ipv6]:port". Unbracketed hosts containing ':'
// (bare IPv6 without port separation) are rejected rather than misparsed.
static bool parse_endpoint(const std::string& entry, std::string& host, uint16_t& port) {
    std::string port_part;
    if (!entry.empty() && entry[0] == '[') {
        const size_t close = entry.find(']');
        if (close == std::string::npos || close + 1 >= entry.size() || entry[close + 1] != ':') {
            return false;
        }
        host = entry.substr(1, close - 1);
        port_part = entry.substr(close + 2);
    } else {
        const size_t colon = entry.rfind(':');
        if (colon == std::string::npos) return false;
        host = entry.substr(0, colon);
        if (host.find(':') != std::string::npos) return false;
        port_part = entry.substr(colon + 1);
    }
    if (host.empty() || port_part.empty()) return false;
    try {
        const long v = std::stol(port_part);
        if (v < 1 || v > 65535) return false;
        port = static_cast<uint16_t>(v);
    } catch (...) {
        return false;
    }
    return true;
}

static void dial_peer_loop(const std::shared_ptr<PeerBookState>& book, std::string host, uint16_t sport) {
    const std::string entry = endpoint_key(host, sport);
    int consecutive_failures = 0;
    bool gave_up = false;
    while (!g_shutdown) {
        std::string serr;
        if (sync_from_peer(host, sport, *book->node, serr, book)) {
            consecutive_failures = 0;
            std::lock_guard<std::mutex> lock(book->mutex);
            {
                double& q = book->quality[entry];
                if (q == 0.0) q = 0.5;
                q = std::min(1.0, q + 0.1);
                book->states[entry] = PeerState::Active;
            }
            if (!book->file.empty() && book->persisted.count(entry) == 0) {
                book->persisted.insert(entry);
                std::ofstream out(book->file, std::ios::app);
                out << entry << "\n";
            }
        } else if (!g_shutdown) {
            std::cerr << "seed sync failed for " << entry << ": " << serr << "\n";
            {
                std::lock_guard<std::mutex> lock(book->mutex);
                double& q = book->quality[entry];
                if (q == 0.0) q = 0.5;
                q = std::max(0.0, q - 0.1);
                book->states[entry] = PeerState::Failed;
            }
            // Peer lifecycle: stop redialing a persistently unreachable peer
            // (entry stays in the book; gossip/restart can revive it).
            if (++consecutive_failures >= 20) {
                std::cerr << "giving up dialing " << entry << " after 20 consecutive failures\n";
                gave_up = true;
                break;
            }
        }
        const int shift = std::min(consecutive_failures, 4);
        std::this_thread::sleep_for(std::chrono::seconds(15 << shift));
    }
    std::lock_guard<std::mutex> lock(book->mutex);
    book->dialing.erase(entry);
    --book->outbound;
    if (gave_up) {
        // Expire the unreachable peer from the book (and rewrite the peers
        // file without it) so dead endpoints do not accumulate forever.
        const bool was_persisted = book->persisted.erase(entry) > 0;
        book->known.erase(entry);
        book->last_seen.erase(entry);
        book->learned_at.erase(entry);
        book->states.erase(entry);
        book->quality.erase(entry);
        if (was_persisted && !book->file.empty()) {
            std::ofstream out(book->file, std::ios::trunc);
            for (const auto& e : book->persisted) out << e << "\n";
        }
        std::cerr << "peer expired from book: " << entry << "\n";
    }
}

// F68: diversity prefix for outbound dial caps — IPv4 /24 (first three
// octets), IPv6 first four hextets (~ /64). Hostnames fall back to the
// full host (the stricter per-host cap still applies).
static std::string peer_diversity_prefix(const std::string& host) {
    if (host.find(':') != std::string::npos) {
        int colons = 0;
        for (size_t i = 0; i < host.size(); ++i) {
            if (host[i] == ':' && ++colons == 4) return host.substr(0, i + 1);
        }
        return host;
    }
    const size_t d1 = host.find('.');
    if (d1 == std::string::npos) return host;
    const size_t d2 = host.find('.', d1 + 1);
    if (d2 == std::string::npos) return host;
    const size_t d3 = host.find('.', d2 + 1);
    if (d3 == std::string::npos) return host;
    return host.substr(0, d3 + 1);
}

static std::string entry_host_of(const std::string& entry) {
    if (!entry.empty() && entry[0] == '[') {
        const size_t close = entry.find(']');
        return close == std::string::npos ? entry : entry.substr(1, close - 1);
    }
    const size_t p = entry.rfind(':');
    return p == std::string::npos ? entry : entry.substr(0, p);
}

static void book_spawn_dial(const std::shared_ptr<PeerBookState>& book, const std::string& host,
                            uint16_t sport) {
    const std::string entry = endpoint_key(host, sport);
    {
        std::lock_guard<std::mutex> lock(book->mutex);
        if (book->outbound >= 16) return;
        const auto qit = book->quality.find(entry);
        if (qit != book->quality.end() && qit->second < 0.2) return; // low-quality peer: don't spend dial slots
        // Eclipse resistance: at most 2 concurrent outbound dials per host.
        int same_host = 0;
        const std::string prefix =
            host.find(':') != std::string::npos ? "[" + host + "]:" : host + ":";
        for (const auto& d : book->dialing) {
            if (d.rfind(prefix, 0) == 0) ++same_host;
        }
        if (same_host >= 2) return;
        // Eclipse resistance: cap concurrent dials per diversity prefix
        // (IPv4 /24, IPv6 first four hextets) — finer than the previous
        // first-octet cap, still simple string bookkeeping.
        {
            const std::string want_prefix = peer_diversity_prefix(host);
            int same_prefix = 0;
            for (const auto& d : book->dialing) {
                if (peer_diversity_prefix(entry_host_of(d)) == want_prefix) ++same_prefix;
            }
            if (same_prefix >= 4) return;
        }
        book->dialing.insert(entry);
        book->states[entry] = PeerState::Connecting;
        ++book->outbound;
    }
    std::thread([book, host, sport]() {
        // F86 exception firewall (see serve loop): a throwing sync round
        // must never take the process down; the loop re-dials shortly.
        try {
            dial_peer_loop(book, host, sport);
        } catch (const std::exception& e) {
            std::cerr << "dial loop exception (" << host << "): " << e.what() << "\n";
        } catch (...) {
            std::cerr << "dial loop unknown exception (" << host << ")\n";
        }
    }).detach();
}

// Adds "host:port" to the book if new/valid, optionally persists immediately
// (gossip-learned entries), and spawns a dial thread. Returns true if new.
static bool book_learn(const std::shared_ptr<PeerBookState>& book, const std::string& host,
                       uint16_t sport, bool persist_now) {
    if (host.empty() || host.size() > 253 || sport == 0) return false;
    for (char c : host) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 32 || u == 127) return false;
    }
    const std::string entry = endpoint_key(host, sport);
    bool added = false;
    bool should_dial = false;
    {
        std::lock_guard<std::mutex> lock(book->mutex);
        if (book->known.count(entry) == 0 && book->known.size() >= 256) {
            // Evict the least recently learned entry to bound the book
            // (its line may remain in the peers file; the in-memory book
            // is the working set and relearns are deduped on load).
            auto victim = book->last_seen.begin();
            for (auto it = book->last_seen.begin(); it != book->last_seen.end(); ++it) {
                if (victim == book->last_seen.end() || it->second < victim->second) victim = it;
            }
            if (victim != book->last_seen.end()) {
                book->known.erase(victim->first);
                book->persisted.erase(victim->first);
                book->last_seen.erase(victim);
            } else if (!book->known.empty()) {
                book->known.erase(book->known.begin());
            }
        }
        if (book->known.insert(entry).second) {
            added = true;
            should_dial = true;
            book->last_seen[entry] = ++book->tick;
            book->learned_at[entry] = std::chrono::steady_clock::now();
            book->states[entry] = PeerState::Candidate;
            if (!book->quality.count(entry)) book->quality[entry] = 0.5;
            if (persist_now && !book->file.empty()) {
                book->persisted.insert(entry);
                std::ofstream out(book->file, std::ios::app);
                out << entry << "\n";
            }
        } else {
            book->last_seen[entry] = ++book->tick;
            book->learned_at[entry] = std::chrono::steady_clock::now();
            // Refresh: gossip re-teaches us this peer; revive dialing if a
            // previous dial loop gave up after repeated failures.
            if (book->dialing.count(entry) == 0) should_dial = true;
            if (book->states[entry] != PeerState::Active) book->states[entry] = PeerState::Candidate;
            if (!book->quality.count(entry)) book->quality[entry] = 0.5;
        }
    }
    if (should_dial) book_spawn_dial(book, host, sport);
    return added;
}

static bool decode_addr_payload(const Bytes& payload,
                                std::vector<std::pair<std::string, uint16_t>>& addrs) {
    try {
        Reader r(payload);
        const size_t n = r.compact_size();
        if (n > 256) return false;
        addrs.clear();
        for (size_t i = 0; i < n; ++i) {
            const size_t hlen = r.compact_size();
            if (hlen == 0 || hlen > 253) return false;
            Bytes hb = r.bytes(hlen);
            const uint16_t port = r.u16();
            if (port == 0) return false;
            addrs.emplace_back(std::string(hb.begin(), hb.end()), port);
        }
        return r.empty();
    } catch (const SerializeError&) {
        return false;
    }
}

static bool send_addr_snapshot(TcpConnection& conn, const std::shared_ptr<PeerBookState>& book,
                               std::string& err) {
    std::vector<std::pair<std::string, uint16_t>> snapshot;
    if (book) {
        std::lock_guard<std::mutex> lock(book->mutex);
        for (const auto& entry : book->known) {
            if (snapshot.size() >= 16) break;
            std::string ehost;
            uint16_t pnum = 0;
            if (parse_endpoint(entry, ehost, pnum)) snapshot.emplace_back(ehost, pnum);
        }
    }
    Writer w;
    w.compact_size(snapshot.size());
    for (const auto& [h, p] : snapshot) {
        w.compact_size(h.size());
        w.bytes(h.data(), h.size());
        w.u16(p);
    }
    return send_net_message(conn, NetMessageType::kAddr, w.take(), err);
}

// Receives the next non-gossip message, learning from (and answering)
// gossip interleaved by the peer. Used by sync clients so unsolicited
// address gossip cannot break request/response flows.
static bool recv_skip_gossip(TcpConnection& conn, NetMessage& out, std::string& err,
                             const std::shared_ptr<PeerBookState>& book) {
    while (true) {
        if (!conn.recv_message(out, err)) return false;
        if (out.type == NetMessageType::kAddr) {
            if (book) {
                std::vector<std::pair<std::string, uint16_t>> addrs;
                if (decode_addr_payload(out.payload, addrs)) {
                    for (const auto& [h, p] : addrs) book_learn(book, h, p, false);
                }
            }
            continue;
        }
        if (out.type == NetMessageType::kGetAddr) {
            if (book) {
                std::string serr;
                (void)send_addr_snapshot(conn, book, serr);
            }
            continue;
        }
        return true;
    }
}

//_gossip-only discovery loop: periodically asks a few known peers for their
//address books without syncing blocks. Learning is deduped by the book set,
//bounded per round, and entries only persist via the dial loop after a
//successful sync (poisoning resistance). Runs independently of the sync
//dial threads but shares the same book/dial lifecycle.
static void discovery_loop(const std::shared_ptr<PeerBookState>& book) {
    std::mt19937 rng(static_cast<unsigned>(
        std::chrono::steady_clock::now().time_since_epoch().count()));
    while (!g_shutdown) {
        std::this_thread::sleep_for(std::chrono::seconds(20));
        if (g_shutdown) break;
        std::vector<std::string> candidates;
        {
            std::lock_guard<std::mutex> lock(book->mutex);
            const auto now = std::chrono::steady_clock::now();
            // Expiration sweep: gossip-only entries not re-learned for >1h.
            for (auto it = book->learned_at.begin(); it != book->learned_at.end();) {
                if (book->persisted.count(it->first) == 0 && book->dialing.count(it->first) == 0 &&
                    now - it->second > std::chrono::hours(1)) {
                    book->known.erase(it->first);
                    book->last_seen.erase(it->first);
                    book->states.erase(it->first);
                    book->quality.erase(it->first);
                    it = book->learned_at.erase(it);
                } else {
                    ++it;
                }
            }
            candidates.assign(book->known.begin(), book->known.end());
        }
        std::shuffle(candidates.begin(), candidates.end(), rng);
        int queried = 0;
        for (const auto& entry : candidates) {
            if (queried >= 3 || g_shutdown) break;
            std::string host;
            uint16_t sport = 0;
            if (!parse_endpoint(entry, host, sport)) continue;
            TcpConnection conn;
            std::string err;
            if (!conn.connect_to(host, sport, err)) continue;
            HelloPayload hello = make_hello(*book->node);
            hello.version = 7; // genesis + compact + gossip-capable client
            HelloPayload remote;
            if (!perform_hello(conn, hello, remote, err)) continue;
            Writer w;
            w.u64(0);
            if (!send_net_message(conn, NetMessageType::kGetAddr, w.take(), err)) continue;
            NetMessage msg;
            if (!conn.recv_message(msg, err) || msg.type != NetMessageType::kAddr) continue;
            ++queried;
            std::vector<std::pair<std::string, uint16_t>> addrs;
            if (decode_addr_payload(msg.payload, addrs)) {
                for (const auto& [h, p] : addrs) book_learn(book, h, p, false);
            }
        }
    }
}

static void handle_peer(TcpConnection& conn, const ConsensusParams& params, NodeContext& node,
                        const std::shared_ptr<PeerBookState>& book) {
    std::string err;
    HelloPayload remote;
    Bytes remote_pub;
    if (!perform_hello(conn, make_hello(node), remote, err, &remote_pub) ||
        remote.chain_id != params.chain_id) {
        std::cerr << "handshake failed: " << err << "\n";
        // Only peers that actually sent bytes count toward the ban: idle
        // connections that simply close must not poison a shared IP.
        if (conn.rx_bytes() > 0) ip_note_handshake_failure(conn.peer_address());
        return;
    }
    ip_handshake_reset(conn.peer_address());
    std::cout << "peer height=" << remote.height << " nonce=" << remote.nonce << "\n";
    if (book && remote.version >= 7) {
        // Gossip-capable peer (v3 sync client): share our known endpoints
        // unsolicited-newstyle. Clients below v3 never receive unsolicited
        // messages, so their request/response flows cannot break.
        (void)send_addr_snapshot(conn, book, err);
    }
    // Address gossip is query/response only (kGetAddr -> kAddr, handled in
    // the message loop below): unsolicited messages here would corrupt the
    // request/response flows of fetch/headers/gettx clients.
    // Peer score: malformed/unknown messages deduct points; at <= 0 the
    // connection is dropped. Syntactically valid but mempool-rejected
    // transactions are NOT penalized (they may be valid for another tip).
    int peer_score = 100;
    size_t inv_wants = 0; // cumulative kGetData requests issued for kInv announcements (F54 cap)
    size_t getdata_served = 0; // cumulative kGetData tx responses served on this connection (F58 cap)
    while (true) {
        NetMessage msg;
        if (!conn.recv_message(msg, err)) break;
        if (msg.type == NetMessageType::kBlock) {
            Block block;
            if (!decode_block_payload(msg.payload, block)) {
                std::cerr << "bad block payload\n";
                break;
            }
            uint64_t now = 0; // 0 = ChainState uses the current system time
            if (!node.accept_block_persist(block, now, err)) {
                if (err.find("duplicate") != std::string::npos) continue;
                std::cerr << "reject block: " << err << "\n";
                // F86: repeated invalid blocks count toward an IP ban --
                // disconnect-only let an attacker reconnect and resend.
                ip_note_handshake_failure(conn.peer_address());
                break;
            }
            std::cout << "height=" << node.chain_height() << "\n";
        } else if (msg.type == NetMessageType::kGetBlock) {
            Block requested;
            bool found = false;
            if (msg.payload.size() == 64) {
                Hash512 hash;
                std::copy(msg.payload.begin(), msg.payload.end(), hash.begin());
                found = node.load_block_by_hash(hash, requested, err);
            } else if (msg.payload.size() >= 8) {
                Reader r(msg.payload);
                uint64_t height = 0;
                try { height = r.u64(); } catch (...) { height = 0; }
                found = node.load_block_by_height(static_cast<uint32_t>(height), requested, err);
            }
            if (found) {
                (void)send_net_message(conn, NetMessageType::kBlock, encode_block_payload(requested), err);
            } else {
                (void)send_net_message(conn, NetMessageType::kBlockNotFound, {}, err);
            }
        } else if (msg.type == NetMessageType::kGetCompactBlock) {
            // Compact relay (F53): serve the compact form to peers that
            // negotiated v6+; older peers get the full block (compat).
            Block requested;
            bool found = false;
            if (msg.payload.size() == 64) {
                Hash512 hash;
                std::copy(msg.payload.begin(), msg.payload.end(), hash.begin());
                found = node.load_block_by_hash(hash, requested, err);
            } else if (msg.payload.size() >= 8) {
                Reader r(msg.payload);
                uint64_t height = 0;
                try { height = r.u64(); } catch (...) { height = 0; }
                found = node.load_block_by_height(static_cast<uint32_t>(height), requested, err);
            }
            if (!found) {
                (void)send_net_message(conn, NetMessageType::kBlockNotFound, {}, err);
            } else if (remote.version >= 6) {
                CompactBlock cb;
                if (build_compact_block(requested, cb)) {
                    (void)send_net_message(conn, NetMessageType::kCompactBlock,
                                           encode_compact_block_payload(cb), err);
                } else {
                    (void)send_net_message(conn, NetMessageType::kBlock,
                                           encode_block_payload(requested), err);
                }
            } else {
                (void)send_net_message(conn, NetMessageType::kBlock, encode_block_payload(requested), err);
            }
        } else if (msg.type == NetMessageType::kGetBlockTx) {
            uint64_t req_height = 0;
            std::vector<uint32_t> indices;
            std::string derr;
            if (!decode_blocktx_request(msg.payload, req_height, indices, derr)) {
                std::cerr << "bad blocktx request: " << derr << "\n";
                break;
            }
            Block requested;
            if (!node.load_block_by_height(static_cast<uint32_t>(req_height), requested, err)) {
                (void)send_net_message(conn, NetMessageType::kBlockNotFound, {}, err);
                continue;
            }
            bool bad_index = false;
            std::vector<Transaction> picked;
            picked.reserve(indices.size());
            for (const uint32_t idx : indices) {
                if (idx >= requested.transactions.size()) {
                    bad_index = true;
                    break;
                }
                picked.push_back(requested.transactions[idx]);
            }
            if (bad_index) {
                std::cerr << "blocktx request index out of range\n";
                break;
            }
            (void)send_net_message(conn, NetMessageType::kBlockTx,
                                   encode_blocktx_response(picked), err);
        } else if (msg.type == NetMessageType::kGetTx) {
            if (msg.payload.size() == 32) {
                Hash256 txid;
                std::copy(msg.payload.begin(), msg.payload.end(), txid.begin());
                Transaction found_tx;
                uint32_t height = 0;
                if (node.find_transaction(txid, found_tx, height, err)) {
                    (void)send_net_message(conn, NetMessageType::kTx, found_tx.serialize_full(), err);
                } else {
                    (void)send_net_message(conn, NetMessageType::kTxNotFound, {}, err);
                }
            }
        } else if (msg.type == NetMessageType::kGetHeaders) {
            uint64_t start = 0;
            if (msg.payload.size() >= 8) {
                Reader r(msg.payload);
                try { start = r.u64(); } catch (...) { start = 0; }
            }
            std::vector<BlockHeader> headers;
            uint64_t tip = node.chain_height();
            // Overflow-safe cap: start is peer-controlled and may be near
            // UINT64_MAX, where start + 2000 would wrap.
            uint64_t end = tip;
            if (start <= tip && tip - start >= 1999) end = start + 1999;
            for (uint64_t h = start; h <= end; ++h) {
                Block b;
                if (!node.load_block_by_height(static_cast<uint32_t>(h), b, err)) break;
                headers.push_back(b.header);
            }
            (void)send_net_message(conn, NetMessageType::kHeaders,
                                   encode_headers_payload(headers), err);
        } else if (msg.type == NetMessageType::kInv) {
            std::vector<Hash256> txids;
            std::string derr;
            if (!decode_inventory(msg.payload, txids, derr)) {
                if ((peer_score -= 15) <= 0) {
                    std::cerr << "peer score exhausted (malformed inventory)\n";
                    { std::string berr; (void)peer_identity_ban_append(remote_pub, berr); }
                    ip_ban(conn.peer_address(), std::chrono::seconds(300));
                    break;
                }
            } else if (txids.empty()) {
                // Inventory request: answer with our mempool txids (cap 2000,
                // txid order from the mempool map).
                std::vector<Hash256> mine;
                {
                    std::lock_guard<std::recursive_mutex> lock(node.mutex());
                    mine = node.mempool().txids();
                }
                if (mine.size() > 2000) mine.resize(2000);
                (void)send_net_message(conn, NetMessageType::kInv, encode_inventory(mine), err);
            } else {
                // Announcement: request only what we lack, bounded per connection.
                std::vector<Hash256> want;
                {
                    std::lock_guard<std::recursive_mutex> lock(node.mutex());
                    for (const auto& id : txids) {
                        if (inv_wants >= 512) break;
                        if (!node.mempool().get(id)) {
                            want.push_back(id);
                            ++inv_wants;
                        }
                    }
                }
                if (!want.empty()) {
                    (void)send_net_message(conn, NetMessageType::kGetData, encode_inventory(want), err);
                }
            }
        } else if (msg.type == NetMessageType::kSketchReq) {
            // F73: sketch our mempool for a one-way pull. Payload is our
            // peer's mempool tx count (u64le) — advisory only; sketch
            // sizing is our choice. Small mempools answer with the plain
            // inventory (<1024 txs: inventory is cheaper than a sketch).
            uint64_t req_count = 0;
            uint64_t hint_cells = 0; // F76 escalation hint (0 = peer heuristic)
            bool ok_req = msg.payload.size() == sizeof(uint64_t) ||
                          msg.payload.size() == 2 * sizeof(uint64_t);
            if (ok_req) {
                try {
                    Reader r(msg.payload);
                    req_count = r.u64();
                    if (msg.payload.size() == 2 * sizeof(uint64_t)) hint_cells = r.u64();
                } catch (const SerializeError&) {
                    ok_req = false;
                }
            }
            if (!ok_req) {
                if ((peer_score -= 15) <= 0) {
                    std::cerr << "peer score exhausted (malformed sketch request)\n";
                    { std::string berr; (void)peer_identity_ban_append(remote_pub, berr); }
                    ip_ban(conn.peer_address(), std::chrono::seconds(300));
                    break;
                }
                continue;
            }
            std::vector<Hash256> mine;
            {
                std::lock_guard<std::recursive_mutex> lock(node.mutex());
                mine = node.mempool().txids();
            }
            size_t cells = iblt_cells_for(mine.size(), static_cast<size_t>(req_count));
            if (hint_cells > 0) {
                cells = std::max(cells, iblt_pow2_ceil(static_cast<size_t>(hint_cells)));
            }
            // Inventory wins when the mempool is small, or when the
            // sketch would cost more than a full inventory (32 B/txid) —
            // e.g. extreme size asymmetry between the two mempools.
            if (mine.size() < 1024 || cells * 42 >= 32 * mine.size()) {
                if (mine.size() > 2000) mine.resize(2000);
                (void)send_net_message(conn, NetMessageType::kInv, encode_inventory(mine), err);
            } else {
                IbltSketch sk = iblt_build(mine, cells);
                (void)send_net_message(conn, NetMessageType::kSketch, encode_iblt_sketch(sk),
                                       err);
            }
        } else if (msg.type == NetMessageType::kSketchBack) {
            // F79 bidirectional sketch: recover what the requester holds
            // that we lack, and back-fetch it via the normal kGetData flow
            // (answers arrive as ordinary kTx messages in this loop).
            IbltSketch sk;
            std::string derr;
            if (!decode_iblt_sketch(msg.payload, sk, derr)) {
                if ((peer_score -= 15) <= 0) {
                    std::cerr << "peer score exhausted (malformed sketch back)\n";
                    { std::string berr; (void)peer_identity_ban_append(remote_pub, berr); }
                    ip_ban(conn.peer_address(), std::chrono::seconds(300));
                    break;
                }
                continue;
            }
            std::vector<Hash256> mine;
            {
                std::lock_guard<std::recursive_mutex> lock(node.mutex());
                mine = node.mempool().txids();
            }
            iblt_subtract(sk, mine);
            std::vector<Hash256> rec;
            if (iblt_decode(sk, rec)) {
                std::vector<Hash256> want;
                {
                    std::lock_guard<std::recursive_mutex> lock(node.mutex());
                    for (const auto& id : rec) {
                        if (!node.mempool().get(id)) want.push_back(id);
                    }
                }
                if (want.size() > 2000) want.resize(2000);
                if (!want.empty()) {
                    (void)send_net_message(conn, NetMessageType::kGetData,
                                           encode_inventory(want), err);
                }
            }
        } else if (msg.type == NetMessageType::kGetData) {
            std::vector<Hash256> txids;
            std::string derr;
            if (!decode_inventory(msg.payload, txids, derr)) {
                if ((peer_score -= 15) <= 0) {
                    std::cerr << "peer score exhausted (malformed getdata)\n";
                    { std::string berr; (void)peer_identity_ban_append(remote_pub, berr); }
                    ip_ban(conn.peer_address(), std::chrono::seconds(300));
                    break;
                }
                continue;
            }
            // Exactly one response per requested txid, in request order:
            // kTx when held in mempool, kTxNotFound otherwise.
            std::vector<std::optional<Transaction>> answers;
            answers.reserve(txids.size());
            {
                std::lock_guard<std::recursive_mutex> lock(node.mutex());
                for (const auto& id : txids) {
                    const Transaction* tx = node.mempool().get(id);
                    answers.push_back(tx ? std::optional<Transaction>(*tx) : std::nullopt);
                }
            }
            for (auto& answer : answers) {
                if (++getdata_served > 10000) {
                    std::cerr << "getdata serve budget exhausted; dropping peer\n";
                    return;
                }
                if (answer) {
                    (void)send_net_message(conn, NetMessageType::kTx, answer->serialize_full(), err);
                } else {
                    (void)send_net_message(conn, NetMessageType::kTxNotFound, {}, err);
                }
            }
        } else if (msg.type == NetMessageType::kWitnessReq) {
            // SMT witness fetch (F56): payload is a 32-byte SMT key. Reply
            // carries our current root + height + the serialized proof; the
            // requester verifies locally (proof is never trusted as-is).
            if (msg.payload.size() != 32) {
                if ((peer_score -= 15) <= 0) {
                    std::cerr << "peer score exhausted (malformed witness request)\n";
                    { std::string berr; (void)peer_identity_ban_append(remote_pub, berr); }
                    ip_ban(conn.peer_address(), std::chrono::seconds(300));
                    break;
                }
                continue;
            }
            Hash256 key;
            std::copy(msg.payload.begin(), msg.payload.end(), key.begin());
            SparseMerkleTree::Proof proof;
            if (node.smt_proof_for_key(key, proof)) {
                Writer w;
                w.bytes(node.smt_root());
                w.u64(node.chain_height());
                const Bytes proof_wire = SparseMerkleTree().serialize_proof(proof);
                w.bytes(proof_wire);
                (void)send_net_message(conn, NetMessageType::kWitness, w.take(), err);
            } else {
                (void)send_net_message(conn, NetMessageType::kTxNotFound, {}, err);
            }
        } else if (msg.type == NetMessageType::kTx) {
            Transaction tx;
            if (tx.deserialize_full(msg.payload)) {
                (void)node.accept_transaction(tx, err);
            } else if ((peer_score -= 15) <= 0) {
                std::cerr << "peer score exhausted (malformed tx)\n";
                { std::string berr; (void)peer_identity_ban_append(remote_pub, berr); }
                ip_ban(conn.peer_address(), std::chrono::seconds(300));
                break;
            }
        } else if (msg.type == NetMessageType::kPing) {
            (void)send_net_message(conn, NetMessageType::kPong, {}, err);
        } else if (msg.type == NetMessageType::kGetAddr) {
            (void)send_addr_snapshot(conn, book, err);
        } else if (msg.type == NetMessageType::kAddr) {
            std::vector<std::pair<std::string, uint16_t>> addrs;
            if (!decode_addr_payload(msg.payload, addrs)) {
                if ((peer_score -= 15) <= 0) {
                    std::cerr << "peer score exhausted (malformed addr gossip)\n";
                    { std::string berr; (void)peer_identity_ban_append(remote_pub, berr); }
                ip_ban(conn.peer_address(), std::chrono::seconds(300));
                    break;
                }
            } else if (book) {
                for (const auto& [h, p] : addrs) book_learn(book, h, p, false);
            }
        } else if ((peer_score -= 15) <= 0) {
            std::cerr << "peer score exhausted (unknown message type)\n";
            { std::string berr; (void)peer_identity_ban_append(remote_pub, berr); }
                ip_ban(conn.peer_address(), std::chrono::seconds(300));
            break;
        }
    }
}

constexpr size_t kHeaderWireSize = 216;

static Bytes encode_headers_payload(const std::vector<BlockHeader>& headers) {
    Writer w;
    w.compact_size(headers.size());
    for (const auto& h : headers) w.bytes(h.serialize());
    return w.take();
}

static bool decode_headers_payload(const Bytes& payload, std::vector<BlockHeader>& headers) {
    Reader r(payload);
    size_t count = 0;
    try { count = r.compact_size(); } catch (...) { return false; }
    if (count > kMaxBlockTransactions || r.remaining() != count * kHeaderWireSize) return false;
    headers.clear();
    headers.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        Bytes raw;
        try { raw = r.bytes(kHeaderWireSize); } catch (...) { return false; }
        BlockHeader h;
        if (!h.deserialize(raw)) return false;
        headers.push_back(h);
    }
    return true;
}

// Header-first sync against one peer; defined below with cmd_sync.
static bool sync_from_peer(const std::string& host, uint16_t port, NodeContext& node, std::string& err,
                           const std::shared_ptr<PeerBookState>& book = nullptr);

static int cmd_serve(uint16_t port_arg, const std::string& storage_path) {
    const ConsensusParams& params = active_params();
    const uint16_t port = port_arg != 0 ? port_arg : params.default_p2p_port;
    if (port == 0) {
        std::cerr << "no P2P port given and network " << params.network_name
                  << " has no default\n";
        return 1;
    }
    // Heap-owned so detached peer threads keep the node alive by shared_ptr
    // capture instead of referencing this stack frame.
    auto node_ptr = std::make_shared<NodeContext>(params);
    NodeContext& node = *node_ptr;
    std::string err;
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    TcpListener listener;
    if (!listener.listen(port, err)) {
        std::cerr << "listen failed: " << err << "\n";
        return 1;
    }
    {
        // Optional P2P transport TLS (server side): set both
        // AURELIA_P2P_TLS_CERT and AURELIA_P2P_TLS_KEY (self-signed fine for
        // regtest; CA chain in production). Clients opt in with
        // AURELIA_P2P_TLS_PIN_SHA256 and/or AURELIA_P2P_TLS_CA. AUTH2 identity
        // authentication runs inside TLS; TLS does not replace it.
        const char* p2p_cert = std::getenv("AURELIA_P2P_TLS_CERT");
        const char* p2p_key = std::getenv("AURELIA_P2P_TLS_KEY");
        const bool have_cert = p2p_cert && *p2p_cert;
        const bool have_key = p2p_key && *p2p_key;
        if (have_cert != have_key) {
            std::cerr << "P2P TLS requires both AURELIA_P2P_TLS_CERT and AURELIA_P2P_TLS_KEY\n";
            return 1;
        }
        const char* tls_mode_env = std::getenv("AURELIA_P2P_TLS_MODE");
        if (!have_cert && tls_mode_env && std::strcmp(tls_mode_env, "required") == 0) {
            std::cerr << "P2P TLS required but no certificate configured\n";
            return 1;
        }
        if (have_cert && std::getenv("AURELIA_P2P_TLS_AUTOPROVISION") &&
            std::getenv("AURELIA_P2P_TLS_AUTOPROVISION")[0] == '1') {
            if (!ensure_self_signed_cert(p2p_cert, p2p_key, "localhost", err)) {
                std::cerr << "P2P TLS autoprovision failed: " << err << "\n";
                return 1;
            }
            std::cout << "P2P TLS: self-signed certificate provisioned (regtest/dev)\n";
        }
        if (have_cert && !listener.enable_tls(p2p_cert, p2p_key, err)) {
            std::cerr << "P2P TLS setup failed: " << err << "\n";
            return 1;
        }
        if (have_cert) std::cout << "P2P transport: TLS enabled\n";
    }
    std::cout << "serving chain_id=" << params.chain_id << " height=" << node.chain_height()
              << " port=" << port << " (multi-peer)\n";
    // Seed-peer bootstrapping with a persistent peer book. Outbound peers
    // come from (a) the peers file next to storage (<storage>.peers, one
    // "host:port" per line) and (b) AURELIA_SEED_PEERS="host:port,...".
    // Each peer gets a thread that header-first syncs now and re-syncs every
    // 15 seconds while the node runs; seeds that sync successfully are
    // appended to the peers file so the next restart dials them again.
    auto book = std::make_shared<PeerBookState>();
    book->node = node_ptr;
    {
        if (!storage_path.empty()) book->file = storage_path + ".peers";
        std::vector<std::pair<std::string, uint16_t>> dial;
        auto consider = [&](const std::string& entry, bool from_file) {
            std::string host;
            uint16_t sport = 0;
            if (!parse_endpoint(entry, host, sport)) return;
            const std::string key = endpoint_key(host, sport);
            std::lock_guard<std::mutex> lock(book->mutex);
            if (book->known.insert(key).second) {
                dial.emplace_back(host, sport);
                if (from_file) book->persisted.insert(key);
            }
        };
        if (!book->file.empty()) {
            std::ifstream in(book->file);
            std::string line;
            while (std::getline(in, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                consider(line, true);
            }
        }
        if (const char* seeds_env = std::getenv("AURELIA_SEED_PEERS")) {
            std::string seeds(seeds_env);
            size_t pos = 0;
            while (pos <= seeds.size()) {
                const size_t comma = seeds.find(',', pos);
                consider(seeds.substr(pos, comma == std::string::npos ? std::string::npos
                                                                      : comma - pos),
                         false);
                if (comma == std::string::npos) break;
                pos = comma + 1;
            }
        }
        for (const auto& [host, sport] : dial) {
            book_spawn_dial(book, host, sport);
        }
        std::thread([book]() { discovery_loop(book); }).detach();
    }
    listener.set_nonblocking(true);
    constexpr int kMaxPeers = 64;
    while (!g_shutdown) {
        auto* conn = new TcpConnection();
        if (!listener.accept(*conn, err)) {
            delete conn;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            continue;
        }
        const std::string peer_ip = conn->peer_address();
        if (ip_banned(peer_ip)) {
            delete conn;
            continue;
        }
        if (!ip_acquire(peer_ip)) {
            delete conn;
            continue;
        }
        int current = g_peer_count.fetch_add(1);
        if (current >= kMaxPeers) {
            g_peer_count.fetch_sub(1);
            ip_release(peer_ip);
            delete conn;
            continue;
        }
        std::thread([conn, &params, node_ptr, book, peer_ip]() {
            // F86 exception firewall: no exception from untrusted peer
            // traffic may escape a peer thread (process stability).
            try {
                handle_peer(*conn, params, *node_ptr, book);
            } catch (const std::exception& e) {
                std::cerr << "peer handler exception (" << peer_ip << "): " << e.what() << "\n";
                ip_note_handshake_failure(peer_ip);
            } catch (...) {
                std::cerr << "peer handler unknown exception (" << peer_ip << ")\n";
                ip_note_handshake_failure(peer_ip);
            }
            conn->close();
            delete conn;
            ip_release(peer_ip);
            g_peer_count.fetch_sub(1);
        }).detach();
    }
    // Graceful drain: peer threads keep the node alive via shared_ptr and
    // exit on their socket timeouts; wait (bounded) so shutdown does not
    // abort in-flight block acceptance mid-write.
    for (int waited_ms = 0; g_peer_count.load() > 0 && waited_ms < 65000; waited_ms += 100) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (g_peer_count.load() > 0) {
        std::cerr << "shutdown: giving up on " << g_peer_count.load()
                  << " peer thread(s) after timeout\n";
    }
    return 0;
}

// F68: pick mempool transactions for the next mined block within a
// conservative weight budget (90% of max_block_weight; coinbase + fees
// headroom). Selection simulates UTXO validity; full validation still
// happens on accept.
static std::vector<Transaction> select_mining_txs(NodeContext& node, const ConsensusParams& params) {
    std::vector<Transaction> selected =
        node.mempool().select_for_block(node.chain().utxo(), 1000);
    std::vector<Transaction> out;
    const size_t budget = params.max_block_weight * 9 / 10;
    size_t total = 0;
    // F72: selection is package-ordered (parents before children); a tx
    // that does not fit — or whose mempool parent was skipped — poisons
    // its outputs so descendants are skipped too rather than producing
    // an invalid template.
    std::set<OutPoint> dead_outputs;
    for (const auto& tx : selected) {
        bool parent_skipped = false;
        for (const auto& in : tx.inputs) {
            if (dead_outputs.count(in.previous)) {
                parent_skipped = true;
                break;
            }
        }
        const size_t sz = tx.weight(); // budget is in weight units
        if (parent_skipped || total + sz > budget) {
            const Hash256 txid = tx.txid();
            for (size_t i = 0; i < tx.outputs.size(); ++i) {
                dead_outputs.insert(OutPoint{txid, static_cast<uint32_t>(i)});
            }
            continue;
        }
        total += sz;
        out.push_back(tx);
    }
    return out;
}

// F73: try IBLT-sketch mempool pull against a v6+ peer. On success
// `want_out` holds the txids we lack (fetch them with the existing
// kGetData flow). Any failure — peer declines (answers kInv for small
// mempools, handled here as a completed pull), sketch undecodable,
// transport error — returns false and the caller uses the plain
// inventory request. The sketch reply is consumed exactly once either
// way, so connection state stays in sync with the peer.
// F79: while reading tx answers during a mempool pull, the peer may
// first send its own kGetData back-request (bidirectional sketch).
// Serve it from our mempool and let the caller keep reading answers.
static bool serve_interleaved_getdata(TcpConnection& conn, NodeContext& node,
                                      const NetMessage& msg, std::string& err) {
    if (msg.type != NetMessageType::kGetData) return true;
    std::vector<Hash256> ids;
    std::string derr;
    if (!decode_inventory(msg.payload, ids, derr)) return true;
    for (const auto& id : ids) {
        std::optional<Transaction> tx;
        {
            std::lock_guard<std::recursive_mutex> lock(node.mutex());
            if (const Transaction* t = node.mempool().get(id)) tx = *t;
        }
        if (tx) {
            if (!send_net_message(conn, NetMessageType::kTx, tx->serialize_full(), err)) {
                return false;
            }
        } else {
            if (!send_net_message(conn, NetMessageType::kTxNotFound, {}, err)) return false;
        }
    }
    return true;
}

static bool try_iblt_pull(TcpConnection& conn, NodeContext& node,
                          const std::function<bool(NetMessage&, std::string&)>& recv_fn,
                          std::vector<Hash256>& want_out, std::string& err) {
    want_out.clear();
    std::vector<Hash256> mine;
    {
        std::lock_guard<std::recursive_mutex> lock(node.mutex());
        mine = node.mempool().txids();
    }
    // F76: up to two sketch attempts — the first at the peer's heuristic
    // sizing, one escalated retry (4x cells, budget-guarded by
    // iblt_next_cells) if peeling stalls. Every reply is consumed
    // exactly once; final failure returns false -> inventory fallback.
    uint64_t hint_cells = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {
        Writer w;
        w.u64(mine.size());
        w.u64(hint_cells);
        if (!send_net_message(conn, NetMessageType::kSketchReq, w.take(), err)) return false;
        NetMessage msg;
        if (!recv_fn(msg, err)) return false;
        if (msg.type == NetMessageType::kInv) {
            std::vector<Hash256> inv;
            if (!decode_inventory(msg.payload, inv, err)) return false;
            for (const auto& id : inv) {
                if (!node.mempool().get(id)) want_out.push_back(id);
            }
            return true;
        }
        if (msg.type != NetMessageType::kSketch) return false;
        IbltSketch sk;
        if (!decode_iblt_sketch(msg.payload, sk, err)) return false;
        const size_t sketch_cells = sk.cells.size();
        iblt_subtract(sk, mine);
        std::vector<Hash256> recovered;
        if (iblt_decode(sk, recovered)) {
            for (const auto& id : recovered) {
                if (!node.mempool().get(id)) want_out.push_back(id);
            }
            // F79 bidirectional: sketch our own set at the same cell
            // count so the peer can recover what we hold that it lacks.
            // Sent BEFORE the caller's kGetData, so the peer's kGetData
            // back-request arrives first on the wire and is served
            // interleaved while reading our tx answers.
            if (mine.size() >= 1024) {
                IbltSketch back = iblt_build(mine, sketch_cells);
                std::string serr;
                (void)send_net_message(conn, NetMessageType::kSketchBack,
                                       encode_iblt_sketch(back), serr);
            }
            return true;
        }
        const size_t next = iblt_next_cells(sk.cells.size(), mine.size());
        if (next == 0) return false;
        hint_cells = next;
    }
    return false;
}

static int cmd_push(const std::string& host, uint16_t port, uint64_t blocks,
                    const std::string& storage_path) {
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    std::string err;
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    auto wallet = create_wallet_key(params.allow_legacy_signatures
                                        ? SignatureAlgorithm::kEd25519Legacy
                                        : SignatureAlgorithm::kMlDsa65,
                                    params.address_prefix);
    if (!wallet) {
        std::cerr << "wallet unavailable\n";
        return 1;
    }
    TcpConnection conn;
    if (!conn.connect_to(host, port, err)) {
        std::cerr << "connect failed: " << err << "\n";
        return 1;
    }
    HelloPayload remote;
    if (!perform_hello(conn, make_hello(node), remote, err) || remote.chain_id != params.chain_id) {
        std::cerr << "handshake failed: " << err << "\n";
        return 1;
    }
    std::cout << "connected peer height=" << remote.height << "\n";
    // F68: pull the peer's mempool inventory (empty kInv = request), fetch
    // what we lack, admit locally-valid transactions, and include selected
    // transactions in mined blocks below. Failures here are non-fatal:
    // mining an empty block remains valid, just less useful.
    {
        std::string ierr;
        std::vector<Hash256> want;
        bool pulled = false;
        if (remote.version >= 6) {
            pulled = try_iblt_pull(
                conn, node,
                [&](NetMessage& m, std::string& e) { return conn.recv_message(m, e); }, want,
                ierr);
        }
        if (!pulled && send_net_message(conn, NetMessageType::kInv, encode_inventory({}), ierr)) {
            NetMessage imsg;
            if (conn.recv_message(imsg, ierr) && imsg.type == NetMessageType::kInv) {
                std::vector<Hash256> inv;
                if (decode_inventory(imsg.payload, inv, ierr)) {
                    for (const auto& id : inv) {
                        if (!node.mempool().get(id)) want.push_back(id);
                    }
                    pulled = true;
                }
            }
        }
        if (pulled) {
            if (want.size() > 2000) want.resize(2000);
            if (!want.empty() &&
                send_net_message(conn, NetMessageType::kGetData, encode_inventory(want), ierr)) {
                size_t admitted = 0;
                size_t answers = 0;
                while (answers < want.size()) {
                    NetMessage tm;
                    if (!conn.recv_message(tm, ierr)) break;
                    if (tm.type == NetMessageType::kGetData) {
                        if (!serve_interleaved_getdata(conn, node, tm, ierr)) break;
                        continue;
                    }
                    ++answers;
                    if (tm.type == NetMessageType::kTxNotFound) continue;
                    if (tm.type != NetMessageType::kTx) break;
                    Transaction tx;
                    if (!tx.deserialize_full(tm.payload)) continue;
                    std::string terr;
                    if (node.accept_transaction(tx, terr)) ++admitted;
                }
                if (admitted > 0) {
                    std::cout << "mempool sync: admitted " << admitted << " transactions\n";
                }
            }
        }
    }
    // F66-A001: per-block tip+interval timestamps (see cmd_demo). The old
    // tip_at_start + interval*height form compounds across invocations
    // and eventually exceeds now+max_future_block_time forever.
    for (uint64_t i = 0; i < blocks; ++i) {
        uint64_t height = node.chain().height() + 1;
        uint64_t timestamp = node.chain().tip().header.timestamp + params.block_interval_seconds;
        Block block;
        if (!mine_block(params, node.chain(), wallet->locking_script,
                        select_mining_txs(node, params), timestamp, 0, 1000000,
                        block, err)) {
            std::cerr << "mining failed: " << err << "\n";
            return 1;
        }
        uint64_t now = 0; // 0 = ChainState uses the current system time
        if (!node.accept_block_persist(block, now, err)) {
            std::cerr << "accept failed: " << err << "\n";
            return 1;
        }
        if (!send_net_message(conn, NetMessageType::kBlock, encode_block_payload(block), err)) {
            std::cerr << "send failed: " << err << "\n";
            return 1;
        }
        std::cout << "sent height=" << height << "\n";
    }
    std::cout << "height=" << node.chain().height() << " tip=" << hex_encode(node.chain().tip_hash())
              << "\n";
    return 0;
}

static int cmd_rpc(uint16_t port_arg, const std::string& storage_path) {
    const ConsensusParams& params = active_params();
    const uint16_t port = port_arg != 0 ? port_arg : params.default_rpc_port;
    if (port == 0) {
        std::cerr << "no RPC port given and network " << params.network_name
                  << " has no default\n";
        return 1;
    }
    auto node_ptr = std::make_shared<NodeContext>(params);
    NodeContext& node = *node_ptr;
    std::string err;
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    RpcServer server(node, node_ptr);
    return server.run(port, err);
}

static std::string read_password_hidden() {
#ifdef _WIN32
    std::string password;
    while (true) {
        int c = _getch();
        if (c == '\r' || c == '\n') break;
        if (c == 8 || c == 127) {
            if (!password.empty()) password.pop_back();
        } else if (c >= 32) {
            password.push_back(static_cast<char>(c));
        }
    }
    std::cout << "\n";
    return password;
#else
    std::string password;
#if defined(__has_include) && __has_include(<termios.h>)
    struct termios old_term {};
    const bool have_term = tcgetattr(STDIN_FILENO, &old_term) == 0;
    if (have_term) {
        struct termios no_echo = old_term;
        no_echo.c_lflag &= static_cast<tcflag_t>(~ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &no_echo);
    }
    std::getline(std::cin, password);
    if (have_term) {
        tcsetattr(STDIN_FILENO, TCSANOW, &old_term);
        std::cout << "\n";
    }
#else
    std::getline(std::cin, password);
#endif
    if (!password.empty() && password.back() == '\r') password.pop_back();
    return password;
#endif
}

static std::string wallet_password_arg(const std::string& arg) {
    if (arg != "-") return arg;
    return read_password_hidden();
}

static SignatureAlgorithm wallet_alg_arg(const std::string& arg) {
    if (arg == "mldsa") return SignatureAlgorithm::kMlDsa65;
    if (arg == "ed25519") return SignatureAlgorithm::kEd25519Legacy;
    // Default follows the active network: networks that disable legacy
    // signatures (mainnet/testnet params) must not hand out wallets whose
    // coins can never be spent under current consensus rules.
    return active_params().allow_legacy_signatures ? SignatureAlgorithm::kEd25519Legacy
                                                   : SignatureAlgorithm::kMlDsa65;
}

static int cmd_wallet_copy(const std::string& src_path, const std::string& dst_path, bool overwrite,
                           std::string& err) {
    std::error_code ec;
    if (!overwrite && std::filesystem::exists(dst_path, ec)) {
        err = "destination already exists: " + dst_path;
        return 1;
    }
    std::filesystem::copy_file(src_path, dst_path, std::filesystem::copy_options::overwrite_existing,
                               ec);
    if (ec) {
        err = "wallet copy failed: " + ec.message();
        return 1;
    }
    return 0;
}

static int cmd_wallet_backup(const std::string& path, const std::string& backup_path) {
    std::string err;
    const int rc = cmd_wallet_copy(path, backup_path, false, err);
    if (rc != 0) {
        std::cerr << "backup failed: " << err << "\n";
        return rc;
    }
    std::cout << "backup=" << backup_path << "\n";
    return 0;
}

static int cmd_wallet_restore(const std::string& backup_path, const std::string& path) {
    std::string err;
    const int rc = cmd_wallet_copy(backup_path, path, true, err);
    if (rc != 0) {
        std::cerr << "restore failed: " << err << "\n";
        return rc;
    }
    std::cout << "restored=" << path << "\n";
    return 0;
}

static int cmd_wallet_new(const std::string& path, const std::string& alg_arg) {
    auto key = create_wallet_key(wallet_alg_arg(alg_arg), active_params().address_prefix);
    if (!key) {
        std::cerr << "key generation failed\n";
        return 1;
    }
    std::string err;
    if (!save_wallet(*key, path, err)) {
        std::cerr << "save failed: " << err << "\n";
        return 1;
    }
    std::cout << "address=" << key->address << "\npath=" << path << "\n";
    return 0;
}

static int cmd_wallet_newenc(const std::string& path, const std::string& password,
                             const std::string& alg_arg) {
    auto key = create_wallet_key(wallet_alg_arg(alg_arg), active_params().address_prefix);
    if (!key) {
        std::cerr << "key generation failed\n";
        return 1;
    }
    std::string err;
    if (!save_wallet_encrypted(*key, path, password, err)) {
        std::cerr << "save failed: " << err << "\n";
        return 1;
    }
    std::cout << "address=" << key->address << "\npath=" << path << "\n";
    return 0;
}

static int cmd_wallet_info(const std::string& path, const std::string& password) {
    WalletKey key;
    std::string err;
    if (!load_wallet_auto(path, password, key, err)) {
        std::cerr << "load failed: " << err << "\n";
        return 1;
    }
    std::cout << "address=" << key.address << "\nalgorithm="
              << signature_algorithm_name(key.algorithm) << "\n";
    return 0;
}

static bool build_signed_payment(NodeContext& node, const WalletKey& wallet, const Bytes& to_locking,
                                 const Bytes* pay_ct_blinding, uint64_t amount,
                                 Transaction& tx_out, std::string& err) {
    const ConsensusParams& params = node.chain().params();
    uint32_t spend_height = node.chain().height() + 1;
    // F84: explicit fee (AURELIA_SEND_FEE, default 0) -- charged via the
    // CT balance equation in confidential mode, via change otherwise.
    uint64_t fee = 0;
    if (const char* fe = std::getenv("AURELIA_SEND_FEE")) {
        try {
            size_t pos = 0;
            fee = std::stoull(fe, &pos);
            if (pos != std::strlen(fe)) throw std::invalid_argument("trailing");
        } catch (...) {
            err = "invalid AURELIA_SEND_FEE value";
            return false;
        }
    }
    const unsigned __int128 need_total = static_cast<unsigned __int128>(amount) + fee;
    // F82/F83: spendable candidates = long-term wallet coins + anonymous
    // coins (v2 public-value and v3 confidential) owned by this wallet.
    struct SelCoin {
        OutPoint op;
        Coin coin;
        KeyPair key;
        bool anon = false;
        bool confidential = false;
        uint64_t effective_value = 0; // ct_value for CT coins, else coin.value
        Bytes blinding;               // CT input blinding (empty for public)
        bool ring = false;            // F84: v4 ring-capable CT coin
        Bytes ring_secret;
        Bytes ring_pubkey;
    };
    std::vector<SelCoin> candidates;
    for (const auto& [op, c] : node.chain().utxo().coins()) {
        if (c.locking_script == wallet.locking_script && c.value != 0 &&
            !(c.coinbase && spend_height - c.height < params.coinbase_maturity_blocks)) {
            SelCoin sc;
            sc.op = op;
            sc.coin = c;
            sc.key = wallet.keypair;
            sc.effective_value = c.value;
            candidates.push_back(std::move(sc));
        }
    }
    for (auto& ac : scan_anon_coins(node.chain().utxo(), wallet)) {
        const uint64_t eff = ac.confidential ? ac.ct_value : ac.coin.value;
        if (eff == 0) continue;
        if (ac.coin.coinbase &&
            spend_height - ac.coin.height < params.coinbase_maturity_blocks) {
            continue;
        }
        KeyPair kp = keypair_from_ed25519_seed(ac.one_time_seed);
        if (kp.algorithm == SignatureAlgorithm::kNone) continue;
        SelCoin sc;
        sc.op = ac.prev;
        sc.coin = ac.coin;
        sc.key = std::move(kp);
        sc.anon = true;
        sc.confidential = ac.confidential;
        sc.effective_value = eff;
        sc.blinding = ac.blinding;
        sc.ring = ac.ring;
        sc.ring_secret = ac.ring_secret;
        sc.ring_pubkey = ac.ring_pubkey;
        candidates.push_back(std::move(sc));
    }
    std::vector<SelCoin> selected;
    unsigned __int128 total = 0;
    for (auto& sc : candidates) {
        const uint64_t eff = sc.effective_value;
        selected.push_back(std::move(sc));
        total += eff;
        if (total > need_total) break;
    }
    if (selected.empty() || total < need_total) {
        err = "insufficient spendable wallet balance";
        return false;
    }
    // F83: confidential mode when the payment or any input is CT. The
    // plaintext value field of CT outputs is 0 on chain.
    ParsedLockingScript pay_parsed;
    const bool pay_ct =
        parse_p2sig_locking_script(to_locking, pay_parsed) && pay_parsed.confidential;
    bool inputs_ct = false;
    for (const auto& sc : selected) inputs_ct = inputs_ct || sc.confidential;
    const bool ct_mode = pay_ct || inputs_ct;
    if (pay_ct && (!pay_ct_blinding || pay_ct_blinding->size() != 32)) {
        err = "internal: missing CT blinding for confidential payment";
        return false;
    }
    Transaction tx;
    tx.version = kTxVersion1;
    tx.chain_id = params.chain_id;
    for (const auto& sc : selected) {
        TxInput in;
        in.previous = sc.op;
        in.sequence = 0;
        tx.inputs.push_back(in);
    }
    TxOutput pay;
    pay.value = pay_ct ? 0 : amount;
    pay.locking_script = to_locking;
    tx.outputs.push_back(pay);
    uint64_t change_value = static_cast<uint64_t>(total - need_total);
    Bytes change_blinding;
    bool change_ct = false;
    if (change_value > 0) {
        TxOutput change;
        // In CT mode, hide the change too: pay it to a fresh one-time
        // CT output sealed to ourselves (recoverable via anon scan).
        if (ct_mode) {
            Bytes self_pub;
            Bytes change_script;
            if (wallet_curve25519_pubkey(wallet, self_pub)) {
                change_script =
                    make_ct_payment_script(self_pub, change_value, &change_blinding);
            }
            if (!change_script.empty()) {
                change_ct = true;
                change.value = 0;
                change.locking_script = std::move(change_script);
            }
        }
        if (!change_ct) {
            change.value = change_value;
            change.locking_script = wallet.locking_script;
        }
        tx.outputs.push_back(std::move(change));
    }
    if (ct_mode) {
        tx.ct_fee = fee;
        std::vector<Bytes> in_b;
        std::vector<Bytes> out_b;
        for (const auto& sc : selected) in_b.push_back(sc.confidential ? sc.blinding : Bytes{});
        out_b.push_back(pay_ct ? *pay_ct_blinding : Bytes{});
        if (change_value > 0) out_b.push_back(change_ct ? change_blinding : Bytes{});
        tx.ct_excess = ct_excess_for(in_b, out_b);
        if (tx.ct_excess.size() != 32) {
            err = "confidential excess computation failed";
            return false;
        }
    }
    // Aggregate signing only for all-normal public inputs (never CT).
    bool all_normal = !ct_mode;
    for (const auto& sc : selected) all_normal = all_normal && !sc.anon;
    bool signed_ok = false;
    if (selected.size() > 1 && all_normal) {
        std::vector<Coin> coins;
        coins.reserve(selected.size());
        for (const auto& sc : selected) coins.push_back(sc.coin);
        signed_ok = sign_transaction_aggregate(params, tx, coins, wallet.keypair,
                                               &node.chain().revealed_keys());
    } else {
        signed_ok = true;
        for (size_t i = 0; i < selected.size(); ++i) {
            if (selected[i].ring) {
                // F84: MLSAG ring signature with decoys sampled from all
                // ring-capable (v4) coins in the UTXO set. The real member
                // sits at a random position; no pubkey is revealed.
                std::set<Bytes> seen{selected[i].ring_pubkey};
                std::vector<Bytes> decoys;
                for (const auto& [op2, c2] : node.chain().utxo().coins()) {
                    if (op2 == selected[i].op) continue;
                    ParsedLockingScript pp;
                    if (!parse_p2sig_locking_script(c2.locking_script, pp) || !pp.ring) continue;
                    CtPayloadParts cp;
                    if (!parse_ct_payload_v4(pp.payload, cp)) continue;
                    if (seen.insert(cp.ring_pubkey).second) decoys.push_back(cp.ring_pubkey);
                }
                for (size_t k = decoys.size(); k > 1; --k) {
                    const size_t j = randombytes_uniform(static_cast<uint32_t>(k));
                    std::swap(decoys[k - 1], decoys[j]);
                }
                if (decoys.size() > 10) decoys.resize(10);
                std::vector<Bytes> members = decoys;
                const size_t pos =
                    members.empty() ? 0 : randombytes_uniform(
                                            static_cast<uint32_t>(members.size() + 1));
                members.insert(members.begin() + static_cast<std::ptrdiff_t>(pos),
                               selected[i].ring_pubkey);
                Bytes blob, image;
                if (!ring_sign(ring_message_for(tx, i), members, pos, selected[i].ring_secret,
                               blob, image)) {
                    signed_ok = false;
                    break;
                }
                tx.inputs[i].signature = std::move(blob);
                tx.inputs[i].public_key.clear();
                tx.inputs[i].sig_hash_type = kSigHashRing;
                tx.inputs[i].sig_algorithm = SignatureAlgorithm::kSecp256k1Ring;
                continue;
            }
            const RevealedKeys* rev =
                selected[i].anon ? nullptr : &node.chain().revealed_keys();
            if (!sign_transaction_input(params, tx, i, selected[i].coin, selected[i].key,
                                        rev)) {
                signed_ok = false;
                break;
            }
        }
    }
    if (!signed_ok) {
        err = "sign failed";
        return false;
    }
    tx_out = std::move(tx);
    return true;
}

static int cmd_wallet_send(const std::string& wallet_path, const std::string& to_address,
                           uint64_t amount, const std::string& storage_path,
                           const std::string& password) {
    WalletKey wallet;
    std::string err;
    if (!load_wallet_auto(wallet_path, password, wallet, err)) {
        std::cerr << "load wallet failed: " << err << "\n";
        return 1;
    }
    // F82: the address type selects the payment mode chosen by the
    // sender -- a normal address pays publicly to the recipient key;
    // an anonymous address (wallet anon-address) pays a fresh one-time
    // key sealed to the recipient, unlinkable to their long-term key.
    SignatureAlgorithm to_alg = SignatureAlgorithm::kNone;
    Bytes to_commitment;
    Bytes to_locking;
    Bytes anon_curve_pub;
    Bytes pay_blinding;
    if (decode_address(to_address, to_alg, to_commitment, active_params().address_prefix)) {
        to_locking = make_p2sig_locking_script_commitment(to_alg, to_commitment);
    } else if (decode_anon_address(to_address, active_params().address_prefix,
                                   anon_curve_pub)) {
        to_locking = make_ct_payment_script(anon_curve_pub, amount, &pay_blinding);
        if (to_locking.empty()) {
            std::cerr << "cannot build anonymous recipient script\n";
            return 1;
        }
    } else {
        std::cerr << "invalid recipient address for network " << active_params().network_name
                  << " (expected prefix " << active_params().address_prefix << ")\n";
        return 1;
    }
    if (to_locking.empty()) {
        std::cerr << "cannot build recipient locking script\n";
        return 1;
    }
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    Transaction tx;
    if (!build_signed_payment(node, wallet, to_locking, &pay_blinding, amount, tx, err)) {
        std::cerr << err << "\n";
        return 1;
    }
    if (!node.accept_transaction(tx, err)) {
        std::cerr << "mempool reject: " << err << "\n";
        return 1;
    }
    std::vector<Transaction> txs = node.mempool().select_for_block(node.chain().utxo(), node.mempool().size());
    uint64_t timestamp = node.chain().tip().header.timestamp + params.block_interval_seconds;
    Block block;
    if (!mine_block(params, node.chain(), wallet.locking_script, txs, timestamp, 0, 1000000, block, err)) {
        std::cerr << "mining failed: " << err << "\n";
        return 1;
    }
    uint64_t now = 0; // 0 = ChainState uses the current system time
    if (!node.accept_block_persist(block, now, err)) {
        std::cerr << "accept failed: " << err << "\n";
        return 1;
    }
    node.mempool().remove(tx.txid());
    std::cout << "txid=" << hex_encode(tx.txid()) << "\nheight=" << node.chain().height()
              << " amount=" << amount << "\n";
    return 0;
}

static int cmd_tx_broadcast(const std::string& host, uint16_t port, const std::string& wallet_path,
                            const std::string& to_address, uint64_t amount,
                            const std::string& storage_path, const std::string& password) {
    WalletKey wallet;
    std::string err;
    if (!load_wallet_auto(wallet_path, password, wallet, err)) {
        std::cerr << "load wallet failed: " << err << "\n";
        return 1;
    }
    // F82: the address type selects the payment mode chosen by the
    // sender -- a normal address pays publicly to the recipient key;
    // an anonymous address (wallet anon-address) pays a fresh one-time
    // key sealed to the recipient, unlinkable to their long-term key.
    SignatureAlgorithm to_alg = SignatureAlgorithm::kNone;
    Bytes to_commitment;
    Bytes to_locking;
    Bytes anon_curve_pub;
    Bytes pay_blinding;
    if (decode_address(to_address, to_alg, to_commitment, active_params().address_prefix)) {
        to_locking = make_p2sig_locking_script_commitment(to_alg, to_commitment);
    } else if (decode_anon_address(to_address, active_params().address_prefix,
                                   anon_curve_pub)) {
        to_locking = make_ct_payment_script(anon_curve_pub, amount, &pay_blinding);
        if (to_locking.empty()) {
            std::cerr << "cannot build anonymous recipient script\n";
            return 1;
        }
    } else {
        std::cerr << "invalid recipient address for network " << active_params().network_name
                  << " (expected prefix " << active_params().address_prefix << ")\n";
        return 1;
    }
    if (to_locking.empty()) {
        std::cerr << "cannot build recipient locking script\n";
        return 1;
    }
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    Transaction tx;
    if (!build_signed_payment(node, wallet, to_locking, &pay_blinding, amount, tx, err)) {
        std::cerr << err << "\n";
        return 1;
    }
    if (!node.accept_transaction(tx, err)) {
        std::cerr << "mempool reject: " << err << "\n";
        return 1;
    }
    TcpConnection conn;
    if (!conn.connect_to(host, port, err)) {
        std::cerr << "connect failed: " << err << "\n";
        return 1;
    }
    HelloPayload remote;
    if (!perform_hello(conn, make_hello(node), remote, err) || remote.chain_id != params.chain_id) {
        std::cerr << "handshake failed: " << err << "\n";
        return 1;
    }
    if (!send_net_message(conn, NetMessageType::kTx, tx.serialize_full(), err)) {
        std::cerr << "broadcast failed: " << err << "\n";
        return 1;
    }
    std::cout << "txid=" << hex_encode(tx.txid()) << " broadcast to " << host << ":" << port << "\n";
    return 0;
}

// F82: print this wallet's anonymous recipient address (curve25519 pub
// derived from its Ed25519 seed). Ed25519Legacy wallets only.
static int cmd_wallet_anon_address(const std::string& wallet_path, const std::string& password) {
    WalletKey wallet;
    std::string err;
    if (!load_wallet_auto(wallet_path, password, wallet, err)) {
        std::cerr << "load wallet failed: " << err << "\n";
        return 1;
    }
    Bytes curve_pub;
    if (!wallet_curve25519_pubkey(wallet, curve_pub)) {
        std::cerr << "anonymous addresses require an Ed25519 wallet\n";
        return 1;
    }
    std::string addr = encode_anon_address(curve_pub, active_params().address_prefix);
    if (addr.empty()) {
        std::cerr << "cannot encode anonymous address\n";
        return 1;
    }
    std::cout << "anon_address=" << addr << "\n";
    return 0;
}

static int cmd_wallet_balance(const std::string& wallet_path, const std::string& storage_path,
                              const std::string& password) {
    WalletKey wallet;
    std::string err;
    if (!load_wallet_auto(wallet_path, password, wallet, err)) {
        std::cerr << "load wallet failed: " << err << "\n";
        return 1;
    }
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    uint64_t total = 0;
    size_t count = 0;
    uint32_t spend_height = node.chain().height() + 1;
    for (const auto& [op, coin] : node.chain().utxo().coins()) {
        if (coin.locking_script != wallet.locking_script) continue;
        if (coin.coinbase && spend_height - coin.height < params.coinbase_maturity_blocks) continue;
        total += coin.value;
        ++count;
    }
    // F82: anonymous one-time coins owned by this wallet are spendable too.
    uint64_t anon_total = 0;
    size_t anon_count = 0;
    for (const auto& ac : scan_anon_coins(node.chain().utxo(), wallet)) {
        if (ac.coin.coinbase &&
            spend_height - ac.coin.height < params.coinbase_maturity_blocks) {
            continue;
        }
        anon_total += ac.confidential ? ac.ct_value : ac.coin.value;
        ++anon_count;
    }
    std::cout << "address=" << wallet.address << "\nspendable=" << (total + anon_total)
              << " utxos=" << (count + anon_count) << "\nanon_spendable=" << anon_total
              << " anon_utxos=" << anon_count << "\n";
    return 0;
}


// F68 snapshot transfer (operator-level, verified): export copies a
// STOPPED node's storage + sidecars with a SHA3-512 file manifest;
// import verifies the manifest, installs into an empty target, and proves
// startup (incl. the F67 manifest gate) before reporting success.
static bool copy_tree_skip_lock(const std::filesystem::path& src,
                                const std::filesystem::path& dst, std::string& err) {
    std::error_code ec;
    std::filesystem::create_directories(dst, ec);
    if (ec) { err = "cannot create " + dst.string() + ": " + ec.message(); return false; }
    for (auto it = std::filesystem::recursive_directory_iterator(src, ec);
         !ec && it != std::filesystem::recursive_directory_iterator();
         it.increment(ec)) {
        const auto rel = std::filesystem::relative(it->path(), src, ec);
        if (ec) break;
        if (rel.filename() == "LOCK") continue;
        const auto target = dst / rel;
        if (it->is_directory()) {
            std::filesystem::create_directories(target, ec);
        } else if (it->is_regular_file()) {
            std::filesystem::copy_file(it->path(), target,
                                       std::filesystem::copy_options::overwrite_existing, ec);
            if (ec) { err = "copy failed for " + it->path().string() + ": " + ec.message(); return false; }
        }
    }
    if (ec) { err = "copy traversal failed: " + ec.message(); return false; }
    return true;
}

static bool hash_file_sha3_512(const std::filesystem::path& file, std::string& hex_out,
                               std::string& err) {
    std::ifstream in(file, std::ios::binary);
    if (!in) { err = "cannot read " + file.string(); return false; }
    Sha3512 h;
    char buf[65536];
    while (in) {
        in.read(buf, sizeof(buf));
        const std::streamsize n = in.gcount();
        if (n > 0) h.update(reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(n));
    }
    Hash512 digest{};
    h.final(digest);
    hex_out = hex_encode(digest);
    return true;
}

static bool write_bundle_manifest(const std::filesystem::path& root, std::string& err) {
    std::vector<std::filesystem::path> files;
    std::error_code ec;
    for (auto it = std::filesystem::recursive_directory_iterator(root, ec);
         !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
        if (it->is_regular_file() && it->path().filename() != "MANIFEST.sha3-512.txt") {
            files.push_back(it->path());
        }
    }
    if (ec) { err = "traversal failed: " + ec.message(); return false; }
    std::sort(files.begin(), files.end());
    std::ofstream out(root / "MANIFEST.sha3-512.txt", std::ios::binary | std::ios::trunc);
    if (!out) { err = "cannot write manifest"; return false; }
    for (const auto& f : files) {
        std::string hex;
        if (!hash_file_sha3_512(f, hex, err)) return false;
        const std::string rel = std::filesystem::relative(f, root, ec).generic_string();
        out << hex << "  " << rel << "\n";
        if (!out) { err = "manifest write failed"; return false; }
    }
    return true;
}

static int cmd_snapshot_export(const std::string& storage_path, const std::string& outdir_path) {
    namespace fs = std::filesystem;
    const fs::path storage(storage_path);
    const fs::path outdir(outdir_path);
    std::error_code ec;
    if (fs::exists(outdir, ec) && !fs::is_empty(outdir, ec)) {
        std::cerr << "snapshot export: output dir exists and is not empty: " << outdir << "\n";
        return 1;
    }
    // Require the node stopped: a read-only open must succeed (LevelDB
    // lock is exclusive), proving no live writer holds the storage.
    // NOTE: BlockStorage::open(append=false) DESTROYS the DB — the probe
    // must use open_read() (caught by live test, F68).
    uint64_t stored = 0;
    {
        BlockStorage probe;
        if (!probe.open_read(storage_path)) {
            std::cerr << "snapshot export: cannot open storage read-only (node running?): "
                      << storage_path << "\n";
            return 1;
        }
        stored = 0;
        {
            std::map<Hash512, BlockHeader> hdrs;
            if (probe.load_all_headers(hdrs)) stored = hdrs.size();
        }
        probe.close();
    }
    {
        std::string cerr;
        if (!copy_tree_skip_lock(storage, outdir / "storage", cerr)) {
            std::cerr << "snapshot export: " << cerr << "\n";
            return 1;
        }
    }
    for (const char* suffix : {".peers", ".mmr", ".smt", ".snapshot"}) {
        const fs::path sib = fs::path(storage_path + suffix);
        if (fs::exists(sib, ec)) {
            fs::copy_file(sib, outdir / ("storage" + std::string(suffix)),
                          fs::copy_options::overwrite_existing, ec);
            if (ec) {
                std::cerr << "snapshot export: sibling copy failed: " << ec.message() << "\n";
                return 1;
            }
        }
    }
    std::string err;
    if (!write_bundle_manifest(outdir, err)) {
        std::cerr << "snapshot export: " << err << "\n";
        return 1;
    }
    std::cout << "snapshot exported: blocks=" << stored << " to " << outdir << "\n";
    return 0;
}

static int cmd_snapshot_import(const std::string& indir_path, const std::string& storage_path) {
    namespace fs = std::filesystem;
    const fs::path indir(indir_path);
    const fs::path storage(storage_path);
    std::error_code ec;
    if (fs::exists(storage, ec) && !fs::is_empty(storage, ec)) {
        std::cerr << "snapshot import: target exists and is not empty: " << storage << "\n";
        return 1;
    }
    // Verify the bundle manifest (existence + per-file SHA3-512).
    const fs::path manifest = indir / "MANIFEST.sha3-512.txt";
    std::ifstream min(manifest, std::ios::binary);
    if (!min) {
        std::cerr << "snapshot import: manifest not found: " << manifest << "\n";
        return 1;
    }
    std::string line;
    size_t checked = 0;
    while (std::getline(min, line)) {
        if (line.size() < 130 || line[128] != ' ' || line[129] != ' ') {
            std::cerr << "snapshot import: malformed manifest line\n";
            return 1;
        }
        const std::string expect = line.substr(0, 128);
        const std::string rel = line.substr(130);
        std::string hex;
        std::string herr;
        if (!hash_file_sha3_512(indir / rel, hex, herr)) {
            std::cerr << "snapshot import: " << herr << "\n";
            return 1;
        }
        if (hex != expect) {
            std::cerr << "snapshot import: checksum mismatch for " << rel << "\n";
            return 1;
        }
        ++checked;
    }
    std::cout << "snapshot import: verified " << checked << " files\n";
    std::string err;
    if (!copy_tree_skip_lock(indir / "storage", storage, err)) {
        std::cerr << "snapshot import: " << err << "\n";
        return 1;
    }
    for (const char* suffix : {".peers", ".mmr", ".smt", ".snapshot"}) {
        const fs::path sib = indir / ("storage" + std::string(suffix));
        if (fs::exists(sib, ec)) {
            fs::copy_file(sib, fs::path(storage_path + suffix),
                          fs::copy_options::overwrite_existing, ec);
            if (ec) {
                std::cerr << "snapshot import: sibling copy failed: " << ec.message() << "\n";
                return 1;
            }
        }
    }
    // Prove startup (includes the F67 manifest gate + replay validation).
    {
        NodeContext node(active_params());
        if (!node.initialize_with_storage(storage_path, err)) {
            const fs::path failed = fs::path(storage_path + ".import-failed");
            std::error_code rec;
            fs::rename(storage, failed, rec);
            std::cerr << "snapshot import: startup verification failed: " << err
                      << " (preserved at " << failed << ")\n";
            return 1;
        }
        std::cout << "snapshot import: verified height=" << node.chain().height()
                  << " tip=" << hex_encode(node.chain().tip_hash()) << "\n";
    }
    return 0;
}

static int cmd_mine(uint64_t blocks, const std::string& wallet_path,
                    const std::string& storage_path, const std::string& password) {
    WalletKey wallet;
    std::string err;
    if (!load_wallet_auto(wallet_path, password, wallet, err)) {
        std::cerr << "load wallet failed: " << err << "\n";
        return 1;
    }
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    for (uint64_t i = 0; i < blocks; ++i) {
        uint64_t height = node.chain().height() + 1;
        uint64_t timestamp = node.chain().tip().header.timestamp + params.block_interval_seconds;
        Block block;
        if (!mine_block(params, node.chain(), wallet.locking_script,
                        select_mining_txs(node, params), timestamp, 0, 1000000,
                        block, err)) {
            std::cerr << "mining failed at height " << height << ": " << err << "\n";
            return 1;
        }
        uint64_t now = 0; // 0 = ChainState uses the current system time
        if (!node.accept_block_persist(block, now, err)) {
            std::cerr << "accept failed at height " << height << ": " << err << "\n";
            return 1;
        }
    }
    std::cout << "height=" << node.chain().height() << " tip=" << hex_encode(node.chain().tip_hash())
              << "\n";
    return 0;
}

static int cmd_fetch(const std::string& host, uint16_t port, uint64_t from, uint64_t to,
                     const std::string& storage_path) {
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    std::string err;
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    TcpConnection conn;
    if (!conn.connect_to(host, port, err)) {
        std::cerr << "connect failed: " << err << "\n";
        return 1;
    }
    HelloPayload remote;
    if (!perform_hello(conn, make_hello(node), remote, err) || remote.chain_id != params.chain_id) {
        std::cerr << "handshake failed: " << err << "\n";
        return 1;
    }
    for (uint64_t h = from; h <= to; ++h) {
        Writer w;
        w.u64(h);
        if (!send_net_message(conn, NetMessageType::kGetBlock, w.take(), err)) {
            std::cerr << "send failed: " << err << "\n";
            return 1;
        }
        NetMessage msg;
        if (!conn.recv_message(msg, err)) {
            std::cerr << "recv failed: " << err << "\n";
            return 1;
        }
        if (msg.type == NetMessageType::kBlockNotFound) {
            std::cout << "missing height=" << h << "\n";
            break;
        }
        if (msg.type != NetMessageType::kBlock) {
            std::cerr << "unexpected message type\n";
            return 1;
        }
        Block block;
        if (!decode_block_payload(msg.payload, block)) {
            std::cerr << "bad block payload\n";
            return 1;
        }
        uint64_t now = 0; // 0 = ChainState uses the current system time
        if (!node.accept_block_persist(block, now, err)) {
            std::cerr << "reject block height=" << h << ": " << err << "\n";
            return 1;
        }
        std::cout << "got height=" << node.chain().height() << "\n";
    }
    std::cout << "height=" << node.chain().height() << " tip=" << hex_encode(node.chain().tip_hash())
              << "\n";
    return 0;
}

static int cmd_gettx(const std::string& host, uint16_t port, const std::string& txid_hex) {
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    std::string err;
    if (!node.initialize(err)) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    Bytes txid_bytes = hex_decode(txid_hex);
    if (txid_bytes.size() != 32) {
        std::cerr << "bad txid\n";
        return 1;
    }
    TcpConnection conn;
    if (!conn.connect_to(host, port, err)) {
        std::cerr << "connect failed: " << err << "\n";
        return 1;
    }
    HelloPayload remote;
    if (!perform_hello(conn, make_hello(node), remote, err) || remote.chain_id != params.chain_id) {
        std::cerr << "handshake failed: " << err << "\n";
        return 1;
    }
    if (!send_net_message(conn, NetMessageType::kGetTx, txid_bytes, err)) {
        std::cerr << "send failed: " << err << "\n";
        return 1;
    }
    NetMessage msg;
    if (!conn.recv_message(msg, err)) {
        std::cerr << "recv failed: " << err << "\n";
        return 1;
    }
    if (msg.type == NetMessageType::kTxNotFound) {
        std::cout << "tx not found\n";
        return 0;
    }
    if (msg.type != NetMessageType::kTx) {
        std::cerr << "unexpected message type\n";
        return 1;
    }
    Transaction tx;
    if (!tx.deserialize_full(msg.payload)) {
        std::cerr << "bad tx payload\n";
        return 1;
    }
    std::cout << "txid=" << hex_encode(tx.txid()) << " inputs=" << tx.inputs.size()
              << " outputs=" << tx.outputs.size() << "\n";
    return 0;
}

// F77: fetch blocks for heights [h0, h1] on one already-handshaked
// connection, verifying each against the validated header batch
// (headers[height - batch_start]). Pipelined initial fetches (F74) and
// pipelined compact subrounds (F76) run on this connection; chain
// acceptance is the caller's job, in height order. Returns false on
// transport/protocol error (sync aborts and retries later).
static bool fetch_block_range(TcpConnection& conn, NodeContext& node,
                              const HelloPayload& remote,
                              const std::shared_ptr<PeerBookState>& book,
                              const std::vector<BlockHeader>& headers, uint64_t batch_start,
                              uint64_t h0, uint64_t h1, size_t pipeline_in,
                              std::vector<Block>& out_blocks, std::string& err) {
    out_blocks.clear();
    // Caller computes the effective window (env override > measured-RTT
    // adaptive > default 8); 0 keeps the legacy default here.
    size_t pipeline = pipeline_in ? pipeline_in : 8;
    if (remote.version < 6) pipeline = 1;
        for (uint64_t base = h0; base <= h1;) {
            const size_t window =
                static_cast<size_t>(std::min<uint64_t>(pipeline, h1 + 1 - base));
            std::vector<NetMessage> slots(window);
            for (size_t j = 0; j < window; ++j) {
                Writer rw;
                rw.u64(base + j);
                if (!send_net_message(conn,
                                      remote.version >= 6 ? NetMessageType::kGetCompactBlock
                                                          : NetMessageType::kGetBlock,
                                      rw.take(), err)) {
                    return false;
                }
            }
            for (size_t j = 0; j < window; ++j) {
                if (!recv_skip_gossip(conn, slots[j], err, book)) return false;
            }
            // Don't buffer many huge full-block replies in flight.
            for (const auto& s : slots) {
                if (s.payload.size() > 8u * 1024u * 1024u) pipeline = 1;
            }
            // Phase 3a: decode/reconstruct per slot (no wire I/O).
            // Compact missing-tx sets are collected here and fetched
            // pipelined in 3b (F76): previously each such block cost a
            // serial getblocktxns round trip even inside a pipeline
            // window, dominating cold-mempool bulk sync.
            struct SlotWork {
                bool have_block = false;
                bool needs_subround = false;
                Block block;
                CompactBlock cb;
                std::vector<std::optional<Transaction>> filled;
                std::vector<uint32_t> missing;
            };
            std::vector<SlotWork> work(window);
            std::vector<Transaction> available;
            {
                std::lock_guard<std::recursive_mutex> lock(node.mutex());
                available = node.mempool().transactions();
            }
            for (size_t j = 0; j < window; ++j) {
                const uint64_t h = base + j;
                const Hash512 expected_hash = headers[h - batch_start].hash();
                const NetMessage& slot = slots[j];
                SlotWork& wk = work[j];
                (void)h;
                if (slot.type == NetMessageType::kBlockNotFound) {
                    err = "missing block at height " + std::to_string(h);
                    return false;
                }
                if (remote.version >= 6) node.count_compact_attempt();
                if (slot.type == NetMessageType::kBlock) {
                    wk.have_block = decode_block_payload(slot.payload, wk.block) &&
                                    wk.block.header.hash() == expected_hash;
                    if (remote.version >= 6) {
                        if (wk.have_block) {
                            node.count_compact_success();
                        } else {
                            node.count_compact_fallback();
                            err.clear();
                        }
                    }
                } else if (remote.version >= 6 && slot.type == NetMessageType::kCompactBlock) {
                    std::string cerr;
                    if (decode_compact_block_payload(slot.payload, wk.cb, cerr) &&
                        wk.cb.header.hash() == expected_hash) {
                        reconstruct_compact_block(wk.cb, available, wk.filled, wk.missing);
                        node.count_compact_missing(wk.missing.size());
                        if (wk.missing.empty()) {
                            std::vector<Transaction> all;
                            all.reserve(wk.filled.size());
                            bool complete = true;
                            for (auto& f : wk.filled) {
                                if (!f) { complete = false; break; }
                                all.push_back(*f);
                            }
                            if (complete && assemble_compact_block(wk.cb, all, wk.block) &&
                                wk.block.header.hash() == expected_hash) {
                                wk.have_block = true;
                                node.count_compact_success();
                            }
                        } else {
                            wk.needs_subround = true;
                        }
                    }
                    if (!wk.have_block && !wk.needs_subround) {
                        node.count_compact_fallback();
                        err.clear();
                    }
                } else if (remote.version >= 6) {
                    // Unexpected reply type for this slot: full-fetch fallback.
                    node.count_compact_fallback();
                    err.clear();
                }
            }
            // Phase 3b: pipelined getblocktxns subrounds for every slot
            // that needs them � one RTT per window instead of per block.
            {
                std::vector<size_t> sub_slots;
                for (size_t j = 0; j < window; ++j) {
                    if (work[j].needs_subround) sub_slots.push_back(j);
                }
                for (size_t j : sub_slots) {
                    if (!send_net_message(conn, NetMessageType::kGetBlockTx,
                                          encode_blocktx_request(base + j, work[j].missing),
                                          err)) {
                        return false;
                    }
                }
                for (size_t j : sub_slots) {
                    NetMessage rm;
                    if (!recv_skip_gossip(conn, rm, err, book)) return false;
                    SlotWork& wk = work[j];
                    wk.needs_subround = false;
                    bool assembled_ok = false;
                    if (rm.type == NetMessageType::kBlockTx) {
                        std::vector<Transaction> got;
                        std::string cerr;
                        if (decode_blocktx_response(rm.payload, got, cerr) &&
                            got.size() == wk.missing.size()) {
                            for (size_t k = 0; k < wk.missing.size(); ++k) {
                                wk.filled[wk.missing[k]] = got[k];
                            }
                            std::vector<Transaction> all;
                            all.reserve(wk.filled.size());
                            bool complete = true;
                            for (auto& f : wk.filled) {
                                if (!f) { complete = false; break; }
                                all.push_back(*f);
                            }
                            if (complete && assemble_compact_block(wk.cb, all, wk.block) &&
                                wk.block.header.hash() == headers[base + j - batch_start].hash()) {
                                wk.have_block = true;
                                assembled_ok = true;
                            }
                        }
                    }
                    if (assembled_ok) {
                        node.count_compact_success();
                    } else {
                        node.count_compact_fallback();
                        err.clear();
                    }
                }
            }
            // Phase 3c: full-fetch fallback for any slot still missing a
            // block, then persist-accept strictly in height order.
            for (size_t j = 0; j < window; ++j) {
                const uint64_t h = base + j;
                SlotWork& wk = work[j];
                if (!wk.have_block) {
                    Writer bw;
                    bw.u64(h);
                    if (!send_net_message(conn, NetMessageType::kGetBlock, bw.take(), err)) return false;
                    NetMessage bmsg;
                    if (!recv_skip_gossip(conn, bmsg, err, book)) return false;
                    if (bmsg.type == NetMessageType::kBlockNotFound) {
                        err = "missing block at height " + std::to_string(h);
                        return false;
                    }
                    if (bmsg.type != NetMessageType::kBlock) {
                        err = "unexpected message type";
                        return false;
                    }
                    if (!decode_block_payload(bmsg.payload, wk.block)) {
                        err = "bad block payload";
                        return false;
                    }
                    // F78: pin fallback replies to the validated header too
                    // (workers may fetch from other peers; accept alone would
                    // happily reorg to a hash-valid fork block).
                    if (wk.block.header.hash() != headers[h - batch_start].hash()) {
                        err = "block hash mismatch vs header";
                        return false;
                    }
                }
                out_blocks.push_back(std::move(wk.block));
            }
            base += window;
        }
    return true;
}

static bool validate_header_chain(const std::vector<BlockHeader>& headers,
                                  const ConsensusParams& params, const NodeContext& node,
                                  uint64_t start, std::string& err) {
    Hash512 prev;
    uint64_t prev_timestamp = 0;
    bool first = true;
    for (const auto& h : headers) {
        if (target_is_zero(h.target) ||
            std::memcmp(h.target.data(), params.pow_limit.data(), h.target.size()) > 0) {
            err = "header target invalid";
            return false;
        }
        if (first) {
            if (start == static_cast<uint64_t>(node.chain_height()) + 1 &&
                h.previous_hash != node.tip_hash()) {
                err = "first header does not extend local tip";
                return false;
            }
        } else {
            if (h.previous_hash != prev) {
                err = "header chain linkage broken";
                return false;
            }
            if (h.timestamp <= prev_timestamp) {
                err = "header timestamp not increasing";
                return false;
            }
        }
        if (!hash_meets_target(h.hash(), h.target)) {
            err = "header PoW invalid";
            return false;
        }
        prev = h.hash();
        prev_timestamp = h.timestamp;
        first = false;
    }
    return true;
}

// Header-first sync: headers are fetched and fully validated in batches of
// at most 2000 before any block body is requested, so a peer advertising a
// bogus fork is rejected cheaply. Block bodies in a validated batch are then
// downloaded and accepted (full validation by ChainState) in height order.
static bool sync_from_peer(const std::string& host, uint16_t port, NodeContext& node,
                           std::string& err, const std::shared_ptr<PeerBookState>& book) {
    const ConsensusParams& params = node.chain().params();
    TcpConnection conn;
    if (!conn.connect_to(host, port, err)) return false;
    HelloPayload remote;
    HelloPayload hello = make_hello(node);
    if (book) hello.version = 7; // genesis + compact + gossip-capable sync client
    if (!perform_hello(conn, hello, remote, err)) return false;
    if (remote.chain_id != params.chain_id) {
        err = "peer chain_id mismatch";
        return false;
    }
    std::cout << "peer height=" << remote.height << " local=" << node.chain_height() << "\n";
    double measured_rtt_ms = -1; // F79: first headers round trip, drives adaptive sizing
    bool sync_tuning_logged = false;
    while (static_cast<uint64_t>(node.chain_height()) < remote.height) {
        uint64_t start = static_cast<uint64_t>(node.chain_height()) + 1;
        if (node.chain_height() > 0) {
            // Fork-aware sync start. If the peer's block at our tip height
            // is not our tip, the chains diverged at some earlier height
            // (e.g. both accepted different branches pushed directly to
            // each node). Blindly requesting headers from local_height+1
            // then fails the tip-extension check forever, so seed sync
            // could never heal divergent tips. Instead, binary-search the
            // highest common ancestor (peer block hash by height vs local
            // ancestors) and sync from just above it; accepting the first
            // post-fork block performs the reorg. When the fork point lies
            // below the local snapshot horizon the ancestors are not in
            // memory and the sync fails with a clear resync message.
            auto fetch_peer_hash = [&](uint64_t h, Hash512& out) -> int {
                Writer bw;
                bw.u64(h);
                if (!send_net_message(conn, NetMessageType::kGetBlock, bw.take(), err)) return -1;
                NetMessage m;
                if (!recv_skip_gossip(conn, m, err, book)) return -1;
                if (m.type == NetMessageType::kBlockNotFound) return 0;
                if (m.type != NetMessageType::kBlock) {
                    err = "unexpected message type";
                    return -1;
                }
                Block b;
                if (!decode_block_payload(m.payload, b)) {
                    err = "bad block payload";
                    return -1;
                }
                out = b.header.hash();
                return 1;
            };
            const uint64_t local_h = node.chain_height();
            Hash512 peer_tip;
            const int tip_probe = fetch_peer_hash(local_h, peer_tip);
            if (tip_probe < 0) return false;
            if (tip_probe == 0 || peer_tip != node.tip_hash()) {
                uint64_t lo = 1, hi = local_h - 1, common = 0;
                bool below_horizon = false;
                while (lo <= hi) {
                    const uint64_t mid = lo + (hi - lo) / 2;
                    const Block* local_blk =
                        node.chain().ancestor_at_height(static_cast<uint32_t>(mid));
                    if (!local_blk) {
                        below_horizon = true;
                        hi = mid - 1;
                        continue;
                    }
                    Hash512 ph;
                    const int pr = fetch_peer_hash(mid, ph);
                    if (pr < 0) return false;
                    if (pr == 1 && ph == local_blk->header.hash()) {
                        common = mid;
                        lo = mid + 1;
                    } else {
                        hi = mid - 1;
                    }
                }
                if (common == 0 && below_horizon) {
                    err = "sync fork point below local snapshot horizon; resync required";
                    return false;
                }
                start = common + 1;
                std::cout << "fork detected: common ancestor height=" << common
                          << ", syncing from " << start << "\n";
            }
        }
        Writer w;
        w.u64(start);
        const auto hdr_t0 = std::chrono::steady_clock::now();
        if (!send_net_message(conn, NetMessageType::kGetHeaders, w.take(), err)) return false;
        NetMessage msg;
        if (!recv_skip_gossip(conn, msg, err, book)) return false;
        if (measured_rtt_ms < 0) {
            measured_rtt_ms = std::chrono::duration<double, std::milli>(
                                  std::chrono::steady_clock::now() - hdr_t0)
                                  .count();
        }
        if (msg.type != NetMessageType::kHeaders) {
            err = "unexpected message type";
            return false;
        }
        std::vector<BlockHeader> headers;
        if (!decode_headers_payload(msg.payload, headers)) {
            err = "bad headers payload";
            return false;
        }
        if (headers.empty()) {
            err = "peer returned no headers";
            return false;
        }
        if (!validate_header_chain(headers, params, node, start, err)) return false;
        const uint64_t batch_end = start + headers.size() - 1;
        // F77/F78 parallel range fetch: extra connections (same peer by
        // default, book/env peers when available) fetch height chunks
        // concurrently; this thread accepts strictly
        // in height order. Blocks are hash-checked against the headers
        // validated above inside fetch_block_range, so a worker cannot
        // inject a fork. Buffering is bounded (<=3 completed chunks);
        // extra-connection failures degrade to fewer workers (min 1).
        // AURELIA_SYNC_PARALLEL=0 restores the single-connection path.
        // F79: effective pipeline window + worker count — env override
        // wins, else measured-RTT adaptive sizing, else defaults.
        size_t pipeline = 8;
        if (const char* pe = std::getenv("AURELIA_SYNC_PIPELINE")) {
            const long v = std::strtol(pe, nullptr, 10);
            pipeline = v < 1 ? 1 : (v > 64 ? 64 : static_cast<size_t>(v));
        } else if (measured_rtt_ms > 0) {
            pipeline = adaptive_pipeline_window(measured_rtt_ms);
        }
        size_t parallel_workers = 1;
        if (remote.version >= 6 && batch_end + 1 - start > 64) {
            parallel_workers = adaptive_worker_count(measured_rtt_ms, batch_end + 1 - start);
            if (const char* pe = std::getenv("AURELIA_SYNC_PARALLEL")) {
                const long v = std::strtol(pe, nullptr, 10);
                parallel_workers = v < 1 ? 1 : (v > 8 ? 8 : static_cast<size_t>(v));
            }
            if (parallel_workers == 0) parallel_workers = 1;
        }
        if (measured_rtt_ms > 0 && !sync_tuning_logged) {
            std::cout << "sync: rtt~" << static_cast<long>(measured_rtt_ms)
                      << "ms pipeline=" << pipeline << " workers=" << parallel_workers << "\n";
            sync_tuning_logged = true;
        }
        auto accept_one = [&](const Block& b, uint64_t h) -> int {
            // 0 = ChainState uses the current system time for the future check.
            if (!node.accept_block_persist(b, 0, err)) {
                if (err.find("duplicate") != std::string::npos) return 0;
                err = "reject block at height " + std::to_string(h) + ": " + err;
                return -1;
            }
            return 0;
        };
        if (parallel_workers == 1) {
            std::vector<Block> blocks;
            if (!fetch_block_range(conn, node, remote, book, headers, start, start, batch_end,
                                   pipeline, blocks, err)) {
                // F81: one reconnect-retry on a fresh connection -- a failed
                // range fetch may have desynced the old connection's stream,
                // so retrying on the same connection would not be aligned.
                std::string rerr;
                bool retried = false;
                conn.close();
                if (conn.connect_to(host, port, rerr)) {
                    HelloPayload remote2;
                    HelloPayload hello2 = make_hello(node);
                    if (book) hello2.version = 7;
                    if (perform_hello(conn, hello2, remote2, rerr) &&
                        remote2.chain_id == params.chain_id) {
                        remote = remote2;
                        retried = fetch_block_range(conn, node, remote, book, headers, start,
                                                    start, batch_end, pipeline, blocks, err);
                    }
                }
                if (!retried) {
                    if (err.empty()) err = rerr;
                    return false;
                }
            }
            for (size_t i = 0; i < blocks.size(); ++i) {
                if (accept_one(blocks[i], start + i) != 0) return false;
            }
        } else {
            struct ChunkResult {
                bool ok = false;
                std::vector<Block> blocks;
                std::string err;
            };
            std::mutex mtx;
            std::condition_variable cv;
            std::map<uint64_t, ChunkResult> buffered;
            // F81: chunk failures retry on another connection (bounded
            // attempts) instead of aborting the round (F79 S6). A failed
            // connection is assumed desynced and retires; the chunk is
            // requeued for a live worker.
            SyncChunkScheduler sched;
            if (const char* ae = std::getenv("AURELIA_SYNC_CHUNK_ATTEMPTS")) {
                const long v = std::strtol(ae, nullptr, 10);
                if (v >= 1 && v <= 10) sched.max_attempts = static_cast<int>(v);
            }
            std::string first_err; // guarded by mtx
            auto fetch_worker = [&](TcpConnection& wconn, const HelloPayload& wremote,
                                    const std::string& book_key) {
                for (;;) {
                    uint64_t h0 = 0;
                    {
                        std::unique_lock<std::mutex> lk(mtx);
                        cv.wait(lk, [&] {
                            return sched.aborted || sched.done() ||
                                   sched.claimable(buffered.size() < 3);
                        });
                        if (sched.aborted || sched.done()) return;
                        if (!sched.claim(h0, buffered.size() < 3)) continue;
                        if (h0 > wremote.height) {
                            // F78 height cap: this (foreign) worker is shorter
                            // than the chunk start. Hand the chunk back for a
                            // taller worker and retire. (Pre-F81 code returned
                            // after claiming, losing the chunk entirely.)
                            sched.chunk_handed_back(h0);
                            sched.worker_retired();
                            cv.notify_all();
                            return;
                        }
                    }
                    const uint64_t h1 = std::min(batch_end, h0 + 15);
                    std::vector<Block> blocks;
                    std::string werr;
                    const bool ok = fetch_block_range(wconn, node, wremote, nullptr, headers,
                                                      start, h0, h1, pipeline, blocks, werr);
                    // F79: score this endpoint in the book (success/failure).
                    if (book && !book_key.empty()) {
                        std::lock_guard<std::mutex> lk(book->mutex);
                        double& q = book->quality[book_key];
                        if (q == 0.0) q = 0.5;
                        q = ok ? std::min(1.0, q + 0.05) : std::max(0.0, q - 0.25);
                    }
                    if (ok && blocks.empty()) werr = "empty chunk response";
                    std::lock_guard<std::mutex> lk(mtx);
                    if (ok && !blocks.empty()) {
                        sched.chunk_succeeded(h0);
                        ChunkResult res;
                        res.ok = true;
                        res.blocks = std::move(blocks);
                        buffered[h0] = std::move(res);
                        cv.notify_all();
                    } else {
                        if (first_err.empty()) first_err = werr;
                        sched.chunk_failed(h0);
                        sched.worker_retired();
                        cv.notify_all();
                        return; // connection assumed desynced; do not reuse
                    }
                }
            };
            struct WorkerConn {
                TcpConnection conn;
                HelloPayload remote;
                std::string book_key; // endpoint_key for quality scoring (F79)
            };
            std::vector<std::unique_ptr<WorkerConn>> extra_conns;
            // F78: candidate extra endpoints -- AURELIA_SYNC_EXTRA_PEERS
            // (comma-separated host:port) first, then the address book,
            // then the primary endpoint (same-peer parallel fetch).
            std::vector<std::pair<std::string, uint16_t>> extra_endpoints;
            {
                std::set<std::string> seen_keys{endpoint_key(host, port)};
                auto add_ep = [&](const std::string& eh, uint16_t pt) {
                    if (seen_keys.insert(endpoint_key(eh, pt)).second) {
                        extra_endpoints.emplace_back(eh, pt);
                    }
                };
                if (const char* xe = std::getenv("AURELIA_SYNC_EXTRA_PEERS")) {
                    const std::string list(xe);
                    size_t pos = 0;
                    while (pos <= list.size()) {
                        const size_t comma = list.find(',', pos);
                        const std::string tok = list.substr(
                            pos, comma == std::string::npos ? std::string::npos : comma - pos);
                        std::string ehost;
                        uint16_t eport = 0;
                        if (parse_endpoint(tok, ehost, eport)) add_ep(ehost, eport);
                        if (comma == std::string::npos) break;
                        pos = comma + 1;
                    }
                }
                if (book) {
                    // F79: best-quality book peers first (existing quality
                    // scores, default 0.5); ties break by endpoint string.
                    std::vector<std::pair<double, std::string>> scored;
                    {
                        std::lock_guard<std::mutex> lk(book->mutex);
                        for (const auto& entry : book->known) {
                            auto it = book->quality.find(entry);
                            scored.emplace_back(it != book->quality.end() ? it->second : 0.5,
                                                entry);
                        }
                    }
                    std::sort(scored.begin(), scored.end(), [](const auto& a, const auto& b) {
                        return a.first != b.first ? a.first > b.first : a.second < b.second;
                    });
                    for (const auto& [q, entry] : scored) {
                        (void)q;
                        if (extra_endpoints.size() >= 8) break;
                        std::string ehost;
                        uint16_t eport = 0;
                        if (parse_endpoint(entry, ehost, eport)) add_ep(ehost, eport);
                    }
                }
            }
            for (size_t i = 1; i < parallel_workers; ++i) {
                auto wc = std::make_unique<WorkerConn>();
                std::string ehost = host;
                uint16_t eport = port;
                if (!extra_endpoints.empty()) {
                    const auto& ep = extra_endpoints[(i - 1) % extra_endpoints.size()];
                    ehost = ep.first;
                    eport = ep.second;
                }
                std::string herr;
                if (!wc->conn.connect_to(ehost, eport, herr)) {
                    if (!extra_endpoints.empty()) continue; // try the next endpoint
                    break;
                }
                HelloPayload hello = make_hello(node);
                if (book) hello.version = 7;
                if (!perform_hello(wc->conn, hello, wc->remote, herr)) break;
                if (wc->remote.chain_id != params.chain_id) break;
                wc->book_key = endpoint_key(ehost, eport);
                extra_conns.push_back(std::move(wc));
            }
            sched.init(start, batch_end, 1 + static_cast<int>(extra_conns.size()));
            std::vector<std::thread> workers;
            workers.emplace_back([&] { fetch_worker(conn, remote, ""); });
            for (auto& wc : extra_conns) {
                workers.emplace_back(
                    [&, wc = wc.get()] { fetch_worker(wc->conn, wc->remote, wc->book_key); });
            }
            bool sync_failed = false;
            uint64_t accept_h = start;
            while (accept_h <= batch_end && !sync_failed) {
                ChunkResult res;
                {
                    std::unique_lock<std::mutex> lk(mtx);
                    cv.wait(lk, [&] {
                        return sched.aborted || buffered.count(accept_h) > 0;
                    });
                    auto it = buffered.find(accept_h);
                    if (it == buffered.end()) {
                        sync_failed = true;
                        break;
                    }
                    res = std::move(it->second);
                    buffered.erase(it);
                }
                cv.notify_all();
                for (auto& b : res.blocks) {
                    if (accept_one(b, accept_h) != 0) {
                        sync_failed = true;
                        break;
                    }
                    ++accept_h;
                }
            }
            {
                std::lock_guard<std::mutex> lk(mtx);
                sched.aborted = true;
                if (sync_failed && err.empty()) {
                    err = first_err.empty() ? std::string("parallel fetch failed") : first_err;
                }
            }
            cv.notify_all();
            for (auto& t : workers) t.join();
            if (sync_failed) return false;
        }
        if (headers.size() < 2000) break;
    }
    // Inventory pull (F54): warm the local mempool from this peer so compact
    // block reconstruction hits more often. Bounded (<=256 fetches, 20s
    // deadline, batches of 64); any failure is non-fatal to the sync.
    // Transactions that fail validation against the *current* tip (e.g.
    // spending outputs we have not synced yet) are skipped, not treated as
    // peer malice: they may become valid after the block sync below and
    // will be re-announced on a later round.
    bool pull_desync = false;
    if (remote.version >= 6) { // compact-capable peers also serve inventory (F54)
        const auto pull_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        // F73: sketch-first pull (falls back to inventory below).
        std::vector<Hash256> unknowns;
        bool have_unknowns = try_iblt_pull(
            conn, node,
            [&](NetMessage& m, std::string& e) { return recv_skip_gossip(conn, m, e, book); },
            unknowns, err);
        if (!have_unknowns) {
            Writer iw;
            iw.compact_size(0);
            if (send_net_message(conn, NetMessageType::kInv, iw.take(), err)) {
                NetMessage imsg;
                if (recv_skip_gossip(conn, imsg, err, book) &&
                    imsg.type == NetMessageType::kInv) {
                    std::vector<Hash256> inv;
                    std::string ierr;
                    if (decode_inventory(imsg.payload, inv, ierr)) {
                        std::lock_guard<std::recursive_mutex> lock(node.mutex());
                        for (const auto& id : inv) {
                            if (!node.mempool().get(id)) unknowns.push_back(id);
                        }
                        have_unknowns = true;
                    }
                }
            }
        }
        if (have_unknowns) {
                    uint64_t pulled = 0;
                    for (size_t base = 0; base < unknowns.size() && pulled < 256; ++base) {
                        if (std::chrono::steady_clock::now() > pull_deadline) break;
                        const size_t batch_end =
                            std::min(unknowns.size(), base + 64);
                        if (batch_end - base + pulled > 256) {
                            // keep the per-sync fetch budget hard-capped
                            if (pulled >= 256) break;
                        }
                        std::vector<Hash256> batch(unknowns.begin() + static_cast<std::ptrdiff_t>(base),
                                                    unknowns.begin() + static_cast<std::ptrdiff_t>(batch_end));
                        if (!send_net_message(conn, NetMessageType::kGetData, encode_inventory(batch), err)) break;
                        bool batch_ok = true;
                        bool& desync = pull_desync;
                        size_t batch_answers = 0;
                        while (batch_answers < batch.size()) {
                            NetMessage tm;
                            if (!recv_skip_gossip(conn, tm, err, book)) { batch_ok = false; desync = true; break; }
                            if (tm.type == NetMessageType::kGetData) {
                                if (!serve_interleaved_getdata(conn, node, tm, err)) {
                                    batch_ok = false;
                                    desync = true;
                                    break;
                                }
                                continue;
                            }
                            ++batch_answers;
                            if (tm.type == NetMessageType::kTxNotFound) continue;
                            if (tm.type != NetMessageType::kTx) { batch_ok = false; desync = true; break; }
                            Transaction tx;
                            if (!tx.deserialize_full(tm.payload)) continue;
                            std::string aerr;
                            if (node.accept_transaction(tx, aerr)) ++pulled;
                        }
                        if (!batch_ok) break;
                        base = batch_end - 1;
                    }
                    if (pulled > 0) {
                        node.count_inv_pulled(pulled);
                        std::cout << "mempool pull: " << pulled << " new transactions\n";
                    }
        }
        err.clear();
        if (pull_desync) {
            err = "inventory pull desynchronized connection; aborting sync";
            return false;
        }
    }

    if (book) {
        // Best-effort address gossip: ask the peer for its known endpoints
        // and learn any new ones (persisted + dialed by book_learn).
        // Failures here never fail the sync itself.
        std::string gerr;
        Writer gw;
        gw.u64(0);
        NetMessage gmsg;
        if (send_net_message(conn, NetMessageType::kGetAddr, gw.take(), gerr) &&
            conn.recv_message(gmsg, gerr) && gmsg.type == NetMessageType::kAddr) {
            std::vector<std::pair<std::string, uint16_t>> addrs;
            if (decode_addr_payload(gmsg.payload, addrs)) {
                for (const auto& [h, p] : addrs) book_learn(book, h, p, false);
            }
        }
    }
    return true;
}


// ---------------------------------------------------------------------------
// F79 mining-pool relay (job distribution + full-solution submit); F81
// adds share accounting: miners also submit low-difficulty shares
// (share target = block target << 16 bits, kPoolShare) and the pool
// counts them per connection. poolserve holds a node + wallet, builds templates
// from its mempool, and broadcasts them to connected poolmine workers
// under a dedicated framing magic. Workers search (GPU when available,
// CPU PowSearcher otherwise) and submit winning nonces; the pool
// re-verifies PoW and accepts through the normal persist path, so a
// worker can waste work but never inject an invalid block. The pool
// channel is unauthenticated in v1 — run it on a trusted network; the
// PoW check is the security boundary for block validity. A share counts
// only if its reconstructed header meets the share target; a share meeting
// the block target is treated exactly like a block submit.
// ---------------------------------------------------------------------------
constexpr uint32_t kPoolMagic = 0x4C4F4F50u; // "POOL" framing domain

struct PoolMinerConn {
    std::unique_ptr<TcpConnection> conn;
    std::mutex send_mtx;
    // F81 share accounting; touched only by this miner's thread.
    uint64_t shares_accepted = 0;
    uint64_t shares_rejected = 0;
    uint64_t blocks_accepted = 0;
};

struct PoolServeState {
    explicit PoolServeState(const ConsensusParams& p) : params(p), node(p) {}
    const ConsensusParams& params;
    NodeContext node;
    WalletKey wallet;
    std::mutex miners_mtx;
    std::vector<std::shared_ptr<PoolMinerConn>> miners;
    std::mutex job_mtx;
    Block last_job;
    Bytes last_job_payload; // u64 height || encode_block_payload(last_job)
    uint64_t last_job_height = 0;
};

static bool pool_make_job(PoolServeState& st) {
    Block job;
    uint64_t height = 0;
    {
        std::lock_guard<std::recursive_mutex> lk(st.node.mutex());
        std::vector<Transaction> txs = select_mining_txs(st.node, st.params);
        const uint64_t ts =
            st.node.chain().tip().header.timestamp + st.params.block_interval_seconds;
        job = create_block(st.params, st.node.chain(), st.wallet.locking_script, txs, ts);
        height = st.node.chain_height() + 1;
    }
    Bytes payload;
    {
        Writer w;
        w.u64(height);
        w.bytes(encode_block_payload(job));
        payload = w.take();
    }
    {
        std::lock_guard<std::mutex> lk(st.job_mtx);
        st.last_job = job;
        st.last_job_payload = payload;
        st.last_job_height = height;
    }
    std::vector<std::shared_ptr<PoolMinerConn>> snapshot;
    {
        std::lock_guard<std::mutex> lk(st.miners_mtx);
        snapshot = st.miners;
    }
    for (auto& m : snapshot) {
        std::lock_guard<std::mutex> slk(m->send_mtx);
        std::string serr;
        (void)send_net_message(*m->conn, NetMessageType::kPoolJob, payload, serr);
    }
    return true;
}

static int cmd_poolserve(uint16_t port, const std::string& storage_path,
                         const std::string& wallet_path, const std::string& password) {
    const ConsensusParams& params = active_params();
    auto st = std::make_shared<PoolServeState>(params);
    std::string err;
    if (!load_wallet_auto(wallet_path, password, st->wallet, err)) {
        std::cerr << "poolserve: wallet load failed: " << err << "\n";
        return 1;
    }
    const bool ok = storage_path.empty() ? st->node.initialize(err)
                                         : st->node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "poolserve: init failed: " << err << "\n";
        return 1;
    }
    TcpListener listener;
    if (!listener.listen(port, err)) {
        std::cerr << "poolserve: listen failed: " << err << "\n";
        return 1;
    }
    pool_make_job(*st);
    std::cout << "poolserve: listening port=" << port << " height=" << st->node.chain_height()
              << " (pool relay v2 shares, unauthenticated — trusted network only)\n";
    while (!g_shutdown) {
        auto miner = std::make_shared<PoolMinerConn>();
        miner->conn = std::make_unique<TcpConnection>();
        if (!listener.accept(*miner->conn, err)) {
            if (!listener.is_open()) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        std::thread([st, miner]() {
          try {
            miner->conn->set_network_magic(kPoolMagic);
            {
                std::lock_guard<std::mutex> lk(st->miners_mtx);
                st->miners.push_back(miner);
            }
            {
                Bytes payload;
                {
                    std::lock_guard<std::mutex> lk(st->job_mtx);
                    payload = st->last_job_payload;
                }
                if (!payload.empty()) {
                    std::lock_guard<std::mutex> slk(miner->send_mtx);
                    std::string serr;
                    (void)send_net_message(*miner->conn, NetMessageType::kPoolJob, payload, serr);
                }
            }
            while (!g_shutdown) {
                NetMessage msg;
                std::string rerr;
                if (!miner->conn->recv_message(msg, rerr)) break;
                const bool is_share = msg.type == NetMessageType::kPoolShare;
                if (!is_share && msg.type != NetMessageType::kPoolSubmit) continue;
                uint64_t height = 0;
                uint64_t nonce = 0;
                bool okp = msg.payload.size() == 16;
                if (okp) {
                    try {
                        Reader r(msg.payload);
                        height = r.u64();
                        nonce = r.u64();
                    } catch (const SerializeError&) {
                        okp = false;
                    }
                }
                // F81: ack codes 1 = block accepted, 2 = share accepted,
                // 0 = rejected. A share meeting the block target takes the
                // exact block-submit path.
                uint8_t ack_code = 0;
                if (okp) {
                    Block job;
                    uint64_t job_h = 0;
                    {
                        std::lock_guard<std::mutex> lk(st->job_mtx);
                        job = st->last_job;
                        job_h = st->last_job_height;
                    }
                    if (height == job_h) {
                        job.header.nonce = nonce;
                        const Hash512 h = job.header.hash();
                        if (hash_meets_target(h, job.header.target)) {
                            std::string aerr;
                            if (st->node.accept_block_persist(job, 0, aerr)) {
                                ack_code = 1;
                                ++miner->blocks_accepted;
                                std::cout << "poolserve: accepted block height=" << height
                                          << " nonce=" << nonce << "\n";
                            }
                        } else if (is_share && meets_share_target(h, job.header.target)) {
                            ack_code = 2;
                            ++miner->shares_accepted;
                            if (miner->shares_accepted % 100 == 0) {
                                std::cout << "poolserve: miner shares=" << miner->shares_accepted
                                          << " blocks=" << miner->blocks_accepted << "\n";
                            }
                        }
                    }
                }
                if (ack_code == 0 && is_share) ++miner->shares_rejected;
                {
                    std::lock_guard<std::mutex> slk(miner->send_mtx);
                    std::string serr;
                    Bytes ack{ack_code};
                    (void)send_net_message(*miner->conn, NetMessageType::kPoolAck, ack, serr);
                }
                if (ack_code == 1) pool_make_job(*st);
            }
            std::cout << "poolserve: miner disconnect shares=" << miner->shares_accepted
                      << " blocks=" << miner->blocks_accepted
                      << " rejected=" << miner->shares_rejected << "\n";
            {
                std::lock_guard<std::mutex> lk(st->miners_mtx);
                auto& v = st->miners;
                v.erase(std::remove(v.begin(), v.end(), miner), v.end());
            }
          } catch (const std::exception& e) {
            std::cerr << "poolserve miner thread exception: " << e.what() << "\n";
          } catch (...) {
            std::cerr << "poolserve miner thread unknown exception\n";
          }
        }).detach();
    }
    return 0;
}

static int cmd_poolmine(const std::string& host, uint16_t port) {
    TcpConnection conn;
    std::string err;
    if (!conn.connect_to(host, port, err)) {
        std::cerr << "poolmine: connect failed: " << err << "\n";
        return 1;
    }
    conn.set_network_magic(kPoolMagic);
    // F81: share counter + rate-limit window are session-scoped (not per
    // job), so the 1-per-2s limit holds across job switches.
    uint64_t accepted_shares = 0;
    auto last_share = std::chrono::steady_clock::now() - std::chrono::seconds(2);
    std::cout << "poolmine: connected " << host << ":" << port
              << (gpu_miner_available() ? " (GPU search)" : " (CPU search)") << "\n";
    while (!g_shutdown) {
        NetMessage msg;
        if (!conn.recv_message(msg, err)) {
            std::cerr << "poolmine: connection lost: " << err << "\n";
            return 1;
        }
        if (msg.type != NetMessageType::kPoolJob) continue;
        uint64_t height = 0;
        Block job;
        bool okp = false;
        try {
            Reader r(msg.payload);
            height = r.u64();
            Bytes rest = r.bytes(r.remaining());
            okp = decode_block_payload(rest, job);
        } catch (const SerializeError&) {
            okp = false;
        }
        if (!okp || job.transactions.empty()) continue;
        // F81 share submission: at most one share per 2s window, checked
        // at chunk boundaries (GPU) or per nonce (CPU). The ack read is
        // blocking (one message): 2 = share counted, 1 = it was a block,
        // 0 = rejected. Shares never delay block submission: block
        // candidates are always checked first.
        const Target share_target = share_target_for(job.header.target);
        auto share_rate_ok = [&] {
            return std::chrono::steady_clock::now() - last_share >= std::chrono::seconds(2);
        };
        auto submit_share = [&](uint64_t n) -> int {
            Writer w;
            w.u64(height);
            w.u64(n);
            if (!send_net_message(conn, NetMessageType::kPoolShare, w.take(), err)) return -1;
            last_share = std::chrono::steady_clock::now();
            NetMessage ack;
            if (!conn.recv_message(ack, err)) return -1;
            if (ack.type != NetMessageType::kPoolAck || ack.payload.empty()) return 0;
            return ack.payload[0];
        };
        uint64_t nonce = 0;
        bool found = false;
        bool block_via_share = false;
        if (gpu_miner_available()) {
            for (uint64_t off = 0;; off += (1ull << 24)) {
                // Share scan first when the rate window allows: GPU chunks
                // are huge (16M nonces), so a block-first scan of the whole
                // chunk would almost always find the block before any share
                // candidate is ever considered.
                if (share_rate_ok()) {
                    uint64_t snonce = 0;
                    if (gpu_search_range_for_target(job.header, share_target, off,
                                                    1ull << 24, nullptr, &snonce)) {
                        const int ack = submit_share(snonce);
                        if (ack < 0) return 1;
                        if (ack == 2) {
                            ++accepted_shares;
                            if (accepted_shares % 100 == 0) {
                                std::cout << "poolmine: shares=" << accepted_shares << "\n";
                            }
                        } else if (ack == 1) {
                            nonce = snonce;
                            found = true;
                            block_via_share = true;
                            break;
                        }
                    }
                }
                if (gpu_search_range(job.header, off, 1ull << 24, nullptr, &nonce)) {
                    found = true;
                    break;
                }
            }
        } else {
            PowSearcher ps(job.header);
            for (uint64_t n = 0;; ++n) {
                if (ps.try_nonce(n)) {
                    nonce = n;
                    found = true;
                    break;
                }
                if (share_rate_ok() && ps.try_nonce_with_target(n, share_target)) {
                    const int ack = submit_share(n);
                    if (ack < 0) return 1;
                    if (ack == 2) {
                        ++accepted_shares;
                        if (accepted_shares % 100 == 0) {
                            std::cout << "poolmine: shares=" << accepted_shares << "\n";
                        }
                        continue;
                    }
                    if (ack == 1) { // share turned out to be a block
                        nonce = n;
                        found = true;
                        block_via_share = true;
                        break;
                    }
                    // ack 0: rejected share; keep searching
                }
            }
        }
        if (!found) continue;
        if (block_via_share) {
            std::cout << "poolmine: submitted height=" << height << " nonce=" << nonce
                      << " result=accepted (via share)\n";
            continue;
        }
        Writer w;
        w.u64(height);
        w.u64(nonce);
        if (!send_net_message(conn, NetMessageType::kPoolSubmit, w.take(), err)) return 1;
        NetMessage ack;
        if (!conn.recv_message(ack, err)) return 1;
        const bool accepted = ack.type == NetMessageType::kPoolAck && !ack.payload.empty() &&
                              ack.payload[0] == 1;
        std::cout << "poolmine: submitted height=" << height << " nonce=" << nonce
                  << " result=" << (accepted ? "accepted" : "rejected") << "\n";
    }
    return 0;
}

static int cmd_witness(const std::string& host, uint16_t port, const std::string& txid_hex,
                         uint32_t index) {
    const ConsensusParams& params = active_params();
    const Bytes txid_raw = hex_decode(txid_hex);
    if (txid_raw.size() != 32) {
        std::cerr << "txid must be 64 hex characters\n";
        return 1;
    }
    OutPoint op;
    std::copy(txid_raw.begin(), txid_raw.end(), op.txid.begin());
    op.index = index;
    NodeContext node(params);
    std::string err;
    if (!node.initialize(err)) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    TcpConnection conn;
    if (!conn.connect_to(host, port, err)) {
        std::cerr << "connect failed: " << err << "\n";
        return 1;
    }
    HelloPayload remote;
    if (!perform_hello(conn, make_hello(node), remote, err)) {
        std::cerr << "handshake failed: " << err << "\n";
        return 1;
    }
    if (remote.chain_id != params.chain_id || remote.genesis_hash != genesis_hash_for(params)) {
        std::cerr << "network mismatch: peer chain_id/genesis does not match network "
                  << params.network_name << "\n";
        return 1;
    }
    const Hash256 key = SparseMerkleTree::outpoint_key(op);
    Writer w;
    w.bytes(key);
    if (!send_net_message(conn, NetMessageType::kWitnessReq, w.take(), err)) {
        std::cerr << "witness request failed: " << err << "\n";
        return 1;
    }
    NetMessage resp;
    if (!recv_net_message(conn, NetMessageType::kWitness, resp, err)) {
        std::cerr << "witness response failed: " << err << "\n";
        return 1;
    }
    Reader r(resp.payload);
    try {
        Hash512 root{};
        if (!r.bytes_into(root)) {
            std::cerr << "short witness response\n";
            return 1;
        }
        const uint64_t witness_height = r.u64();
        const Bytes proof_wire = r.bytes(r.remaining());
        SparseMerkleTree::Proof proof;
        std::string perr;
        SparseMerkleTree tree;
        if (!tree.deserialize_proof(proof_wire, proof, perr)) {
            std::cerr << "bad witness proof: " << perr << "\n";
            return 1;
        }
        if (proof.key != key) {
            std::cerr << "witness proof key mismatch\n";
            return 1;
        }
        const bool verified = SparseMerkleTree::verify(root, proof);
        std::cout << "network=" << params.network_name << " chain_id=" << params.chain_id << "\n"
                  << "root=" << hex_encode(root) << "\n"
                  << "height=" << witness_height << "\n"
                  << "present=" << (proof.present ? "true" : "false") << "\n"
                  << "proof_bytes=" << proof_wire.size() << "\n"
                  << "verified=" << (verified ? "true" : "false") << "\n";
        return verified ? 0 : 1;
    } catch (const SerializeError&) {
        std::cerr << "malformed witness response\n";
        return 1;
    }
}

static int cmd_sync(const std::string& host, uint16_t port, const std::string& storage_path) {
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    std::string err;
    bool ok = storage_path.empty() ? node.initialize(err)
                                   : node.initialize_with_storage(storage_path, err);
    if (!ok) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    if (!sync_from_peer(host, port, node, err)) {
        std::cerr << "sync failed: " << err << "\n";
        return 1;
    }
    std::cout << "height=" << node.chain_height() << " tip=" << hex_encode(node.tip_hash()) << "\n";
    return 0;
}

static int cmd_headers(const std::string& host, uint16_t port, const std::string& storage_path) {
    const ConsensusParams& params = active_params();
    NodeContext node(params);
    std::string err;
    if (!node.initialize(err)) {
        std::cerr << "init failed: " << err << "\n";
        return 1;
    }
    TcpConnection conn;
    if (!conn.connect_to(host, port, err)) {
        std::cerr << "connect failed: " << err << "\n";
        return 1;
    }
    HelloPayload remote;
    if (!perform_hello(conn, make_hello(node), remote, err) || remote.chain_id != params.chain_id) {
        std::cerr << "handshake failed: " << err << "\n";
        return 1;
    }
    uint64_t start = static_cast<uint64_t>(node.chain_height()) + 1;
    Writer w;
    w.u64(start);
    if (!send_net_message(conn, NetMessageType::kGetHeaders, w.take(), err)) {
        std::cerr << "send failed: " << err << "\n";
        return 1;
    }
    NetMessage msg;
    if (!conn.recv_message(msg, err)) {
        std::cerr << "recv failed: " << err << "\n";
        return 1;
    }
    if (msg.type != NetMessageType::kHeaders) {
        std::cerr << "unexpected message type\n";
        return 1;
    }
    std::vector<BlockHeader> headers;
    if (!decode_headers_payload(msg.payload, headers)) {
        std::cerr << "bad headers payload\n";
        return 1;
    }
    Hash512 prev;
    uint64_t prev_timestamp = 0;
    bool first = true;
    for (const auto& h : headers) {
        if (target_is_zero(h.target) ||
            std::memcmp(h.target.data(), params.pow_limit.data(), h.target.size()) > 0) {
            std::cerr << "header target invalid\n";
            return 1;
        }
        if (first) {
            // Headers were requested from local height+1: the first header
            // must extend the local tip.
            if (start == static_cast<uint64_t>(node.chain_height()) + 1 &&
                h.previous_hash != node.tip_hash()) {
                std::cerr << "first header does not extend local tip\n";
                return 1;
            }
        } else {
            if (h.previous_hash != prev) {
                std::cerr << "header chain linkage broken\n";
                return 1;
            }
            if (h.timestamp <= prev_timestamp) {
                std::cerr << "header timestamp not increasing\n";
                return 1;
            }
        }
        if (!hash_meets_target(h.hash(), h.target)) {
            std::cerr << "header PoW invalid\n";
            return 1;
        }
        prev = h.hash();
        prev_timestamp = h.timestamp;
        first = false;
    }
    std::cout << "headers=" << headers.size();
    if (!headers.empty()) std::cout << " tip=" << hex_encode(headers.back().hash());
    std::cout << "\n";
    return 0;
}

int main(int argc, char** argv) {
    if (!app_init()) {
        std::cerr << "crypto init failed\n";
        return 1;
    }
    std::signal(SIGINT, on_shutdown_signal);
    std::signal(SIGTERM, on_shutdown_signal);
#ifndef _WIN32
    // A peer closing mid-send must not kill the node via SIGPIPE (the
    // plain-socket path also passes MSG_NOSIGNAL; this covers SSL_write
    // and any other socket write inside OpenSSL's BIO layer).
    std::signal(SIGPIPE, SIG_IGN);
#endif
    // Network selection (F50): --network <name>|--network=<name> before the
    // command, or AURELIA_NETWORK. Unknown names are refused outright; the
    // default with neither specified stays regtest (existing behavior).
    {
        std::string network_name;
        int consumed = 0;
        if (argc >= 2 && std::string(argv[1]) == "--network") {
            if (argc < 3) {
                std::cerr << "--network requires a value (mainnet|testnet|regtest)\n";
                return 1;
            }
            network_name = argv[2];
            consumed = 2;
        } else if (argc >= 2 && std::string(argv[1]).rfind("--network=", 0) == 0) {
            network_name = std::string(argv[1]).substr(10);
            consumed = 1;
        }
        if (consumed == 0) {
            if (const char* env = std::getenv("AURELIA_NETWORK")) network_name = env;
        } else {
            for (int i = 1; i + consumed < argc; ++i) argv[i] = argv[i + consumed];
            argc -= consumed;
            argv[argc] = nullptr;
        }
        if (!network_name.empty()) {
            const ConsensusParams* selected = params_by_network_name(network_name);
            if (!selected) {
                std::cerr << "unknown network '" << network_name
                          << "' (valid: mainnet, testnet, regtest)\n";
                return 1;
            }
            g_active_params = selected;
        }
    }
    // std::stoul/std::stoull on argv below throw on malformed numbers; convert
    // that into a clean usage error instead of an uncaught-exception abort.
    try {
    if (argc < 2) {
        print_usage(argv[0]);
        return 0;
    }
    std::string cmd = argv[1];
    if (cmd == "version") {
        std::cout << "aurelia " << app_version() << "\n";
        return 0;
    }
    if (cmd == "doctor") {
        if (argc < 3) {
            print_usage(argv[0]);
            return 2;
        }
        const bool repair = argc >= 4 && std::string(argv[3]) == "--repair";
        return cmd_doctor(argv[2], repair);
    }
    if (cmd == "stats") {
        std::string storage = argc >= 3 ? argv[2] : "";
        return cmd_stats(storage);
    }
    if (cmd == "utxodigest") {
        std::string storage = argc >= 3 ? argv[2] : "";
        return cmd_utxodigest(storage);
    }
    if (cmd == "info") {
        uint32_t chain_id = argc >= 3 ? static_cast<uint32_t>(std::stoul(argv[2])) : active_params().chain_id;
        return cmd_info(chain_id);
    }
    if (cmd == "demo") {
        if (argc < 3) {
            print_usage(argv[0]);
            return 1;
        }
        uint64_t blocks = std::stoull(argv[2]);
        uint32_t chain_id = argc >= 4 ? static_cast<uint32_t>(std::stoul(argv[3])) : active_params().chain_id;
        return cmd_demo(blocks, chain_id);
    }
    if (cmd == "serve") {
        if (argc < 3) {
            print_usage(argv[0]);
            return 1;
        }
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[2]));
        std::string storage = argc >= 4 ? argv[3] : "";
        return cmd_serve(port, storage);
    }
    if (cmd == "push") {
        if (argc < 5) {
            print_usage(argv[0]);
            return 1;
        }
        std::string host = argv[2];
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[3]));
        uint64_t blocks = std::stoull(argv[4]);
        std::string storage = argc >= 6 ? argv[5] : "";
        return cmd_push(host, port, blocks, storage);
    }
    if (cmd == "fetch") {
        if (argc < 6) {
            print_usage(argv[0]);
            return 1;
        }
        std::string host = argv[2];
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[3]));
        uint64_t from = std::stoull(argv[4]);
        uint64_t to = std::stoull(argv[5]);
        std::string storage = argc >= 7 ? argv[6] : "";
        return cmd_fetch(host, port, from, to, storage);
    }
    if (cmd == "gettx") {
        if (argc < 5) {
            print_usage(argv[0]);
            return 1;
        }
        std::string host = argv[2];
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[3]));
        return cmd_gettx(host, port, argv[4]);
    }
    if (cmd == "witness") {
        if (argc < 6) {
            print_usage(argv[0]);
            return 1;
        }
        std::string host = argv[2];
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[3]));
        uint32_t index = static_cast<uint32_t>(std::stoul(argv[5]));
        return cmd_witness(host, port, argv[4], index);
    }
    if (cmd == "sync") {
        if (argc < 4) {
            print_usage(argv[0]);
            return 1;
        }
        std::string host = argv[2];
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[3]));
        std::string storage = argc >= 5 ? argv[4] : "";
        return cmd_sync(host, port, storage);
    }
    if (cmd == "headers") {
        if (argc < 4) {
            print_usage(argv[0]);
            return 1;
        }
        std::string host = argv[2];
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[3]));
        std::string storage = argc >= 5 ? argv[4] : "";
        return cmd_headers(host, port, storage);
    }
    if (cmd == "rpc") {
        if (argc < 3) {
            print_usage(argv[0]);
            return 1;
        }
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[2]));
        std::string storage = argc >= 4 ? argv[3] : "";
        return cmd_rpc(port, storage);
    }
    if (cmd == "snapshot") {
        if (argc < 5) {
            print_usage(argv[0]);
            return 1;
        }
        const std::string sub = argv[2];
        if (sub == "export") return cmd_snapshot_export(argv[3], argv[4]);
        if (sub == "import") return cmd_snapshot_import(argv[3], argv[4]);
        print_usage(argv[0]);
        return 1;
    }
    if (cmd == "poolserve") {
        if (argc < 5) {
            print_usage(argv[0]);
            return 1;
        }
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[2]));
        std::string password = wallet_password_arg(argc >= 6 ? argv[5] : "");
        return cmd_poolserve(port, argv[3], argv[4], password);
    }
    if (cmd == "poolmine") {
        if (argc < 4) {
            print_usage(argv[0]);
            return 1;
        }
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[3]));
        return cmd_poolmine(argv[2], port);
    }
    if (cmd == "mine") {
        if (argc < 4) {
            print_usage(argv[0]);
            return 1;
        }
        uint64_t blocks = std::stoull(argv[2]);
        std::string storage = argc >= 5 ? argv[4] : "";
        std::string password = wallet_password_arg(argc >= 6 ? argv[5] : "");
        return cmd_mine(blocks, argv[3], storage, password);
    }
    if (cmd == "txbroadcast") {
        if (argc < 7) {
            print_usage(argv[0]);
            return 1;
        }
        uint16_t port = static_cast<uint16_t>(std::stoul(argv[3]));
        uint64_t amount = std::stoull(argv[6]);
        std::string storage = argc >= 8 ? argv[7] : "";
        std::string password = wallet_password_arg(argc >= 9 ? argv[8] : "");
        return cmd_tx_broadcast(argv[2], port, argv[4], argv[5], amount, storage, password);
    }
    if (cmd == "wallet") {
        if (argc < 3) {
            print_usage(argv[0]);
            return 1;
        }
        std::string sub = argv[2];
        if (sub == "backup" && argc >= 5) {
            return cmd_wallet_backup(argv[3], argv[4]);
        }
        if (sub == "restore" && argc >= 5) {
            return cmd_wallet_restore(argv[3], argv[4]);
        }
        if (sub == "new" && argc >= 4) {
            return cmd_wallet_new(argv[3], argc >= 5 ? argv[4] : "");
        }
        if (sub == "newenc" && argc >= 5) {
            return cmd_wallet_newenc(argv[3], wallet_password_arg(argv[4]), argc >= 6 ? argv[5] : "");
        }
        if (sub == "info" && argc >= 4) {
            std::string password = wallet_password_arg(argc >= 5 ? argv[4] : "");
            return cmd_wallet_info(argv[3], password);
        }
        if (sub == "anon-address" && argc >= 4) {
            std::string password = wallet_password_arg(argc >= 5 ? argv[4] : "");
            return cmd_wallet_anon_address(argv[3], password);
        }
        if (sub == "balance" && argc >= 4) {
            std::string storage = argc >= 5 ? argv[4] : "";
            std::string password = wallet_password_arg(argc >= 6 ? argv[5] : "");
            return cmd_wallet_balance(argv[3], storage, password);
        }
        if (sub == "send" && argc >= 6) {
            uint64_t amount = std::stoull(argv[5]);
            std::string storage = argc >= 7 ? argv[6] : "";
            std::string password = wallet_password_arg(argc >= 8 ? argv[7] : "");
            return cmd_wallet_send(argv[3], argv[4], amount, storage, password);
        }
        print_usage(argv[0]);
        return 1;
    }
    print_usage(argv[0]);
    return 1;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        print_usage(argv[0]);
        return 1;
    }
}
