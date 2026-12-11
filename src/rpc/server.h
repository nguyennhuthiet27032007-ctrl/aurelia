#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

namespace aurelia {

class TcpConnection;
class NodeContext;

// Parsed HTTP request head (F66: extracted from handle_client so the fuzz
// harness can exercise the parser). Target has any query string stripped.
struct RpcRequestHead {
    std::string method;
    std::string target;
    std::string query;
    std::string authorization;
};
bool parse_rpc_request_head(const std::string& headers, RpcRequestHead& out);

// Minimal observer-only HTTP RPC server for the MVP node. It exposes chain
// state and never accepts consensus-affecting commands. Each connection runs
// on its own thread; chain-state reads are serialized with the node mutex so
// a slow client cannot block other clients or race block acceptance.
class RpcServer {
public:
    explicit RpcServer(NodeContext& node, std::shared_ptr<NodeContext> keep_alive = nullptr)
        : node_(node), keep_alive_(std::move(keep_alive)) {}
    int run(uint16_t port, std::string& err);

private:
    void handle_client(TcpConnection& conn);
    // Generalized per-key token bucket (key = peer|endpoint-class).
    bool rate_limited_allowed(const std::string& key, double burst, double refill_per_sec);
    // Temporary IP bans: repeated rate-limit violations ban the peer.
    void note_violation(const std::string& key);
    bool is_banned(const std::string& key);

    struct TokenBucket {
        double tokens = 0.0;
        std::chrono::steady_clock::time_point last{};
    };
    struct BanState {
        int violations = 0;
        std::chrono::steady_clock::time_point first_violation{};
        std::chrono::steady_clock::time_point banned_until{};
    };

    NodeContext& node_;
    std::shared_ptr<NodeContext> keep_alive_;
    std::atomic<int> active_handlers_{0};
    std::mutex rate_mutex_;
    std::unordered_map<std::string, TokenBucket> rate_buckets_;
    std::unordered_map<std::string, BanState> ban_states_;
};

} // namespace aurelia
