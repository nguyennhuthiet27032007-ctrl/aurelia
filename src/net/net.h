#pragma once

#include <cstdint>
#include <string>
#include <utility>

#include "net/protocol.h"
#include "util/bytes.h"

struct ssl_st;
struct ssl_ctx_st;

namespace aurelia {

class TcpConnection {
public:
    TcpConnection() = default;
    ~TcpConnection();
    TcpConnection(const TcpConnection&) = delete;
    TcpConnection& operator=(const TcpConnection&) = delete;

    bool connect_to(const std::string& host, uint16_t port, std::string& err);
    // Per-network framing magic (ConsensusParams::network_magic). Set from
    // the local chain_id by perform_hello before any bytes are exchanged;
    // a peer on another network fails framing decode immediately.
    void set_network_magic(uint32_t magic) { net_magic_ = magic; }
    uint32_t network_magic() const { return net_magic_; }
    bool send_all(const uint8_t* data, size_t len, std::string& err);
    bool send_all(const Bytes& data, std::string& err) { return send_all(data.data(), data.size(), err); }
    bool recv_exact(uint8_t* data, size_t len, std::string& err);
    bool recv_message(NetMessage& out, std::string& err);
    void close();
    bool is_open() const;
    int native_handle() const { return sock_; }
    void adopt_socket(int sock);
    // Takes ownership of an established TLS session (server side). When set,
    // send_all/recv_exact operate over TLS instead of the raw socket.
    void set_tls(struct ssl_st* ssl) { ssl_ = ssl; }
    // Client-side TLS upgrade over an already-connected socket. Verifies the
    // server certificate against `ca_file` (when non-empty) and/or against a
    // pinned SHA-256 fingerprint of the peer certificate DER (when
    // non-empty; takes precedence as an additional check when both are set).
    bool enable_tls_client(const std::string& ca_file, const std::string& pin_sha256_hex,
                           const std::string& server_name, std::string& err,
                           std::string* observed_fingerprint = nullptr);
    // Numeric peer address ("a.b.c.d" or IPv6 text) for accepted sockets;
    // empty for outbound connections. Used for per-peer rate limiting.
    const std::string& peer_address() const { return peer_; }
    uint64_t rx_bytes() const { return rx_bytes_; }
    void set_peer_address(std::string addr) { peer_ = std::move(addr); }

private:
    int sock_ = -1;
    uint32_t net_magic_ = kNetMagic;
    std::string peer_;
    uint64_t rx_bytes_ = 0;
    struct ssl_st* ssl_ = nullptr;
    struct ssl_ctx_st* tls_ctx_ = nullptr; // owned; only for client-mode connections
};

class TcpListener {
public:
    TcpListener() = default;
    ~TcpListener();
    TcpListener(const TcpListener&) = delete;
    TcpListener& operator=(const TcpListener&) = delete;

    bool listen(uint16_t port, std::string& err);
    // Enables TLS for subsequently accepted connections (server side).
    // cert_file is a PEM chain (self-signed acceptable for regtest/dev;
    // point at a CA-issued chain in production).
    bool enable_tls(const std::string& cert_file, const std::string& key_file, std::string& err);
    bool set_nonblocking(bool nb);
    bool accept(TcpConnection& out, std::string& err);
    void close();
    bool is_open() const;

private:
    int sock_ = -1;
    struct ssl_ctx_st* tls_ctx_ = nullptr;
};

bool send_net_message(TcpConnection& conn, NetMessageType type, const Bytes& payload, std::string& err);
bool recv_net_message(TcpConnection& conn, NetMessageType expected, NetMessage& out, std::string& err);
bool perform_hello(TcpConnection& conn, const HelloPayload& local, HelloPayload& remote,
                   std::string& err, Bytes* remote_pubkey_out = nullptr);
// AUTH2 phase message parsers (extracted from perform_hello in F66 so the
// fuzz harness can exercise them). Exact-size + no-trailing-bytes rules
// identical to the inline versions they replaced.
bool decode_auth2_pubkey_message(const Bytes& payload, Bytes& public_key_out, std::string& err);
bool decode_auth2_sig_message(const Bytes& payload, Bytes& signature_out, std::string& err);

// Peer authentication mode from env AURELIA_PEER_AUTH_MODE:
//   1 = tofu (ML-DSA-65 signed handshake; unknown identity keys are pinned
//       into the trust file on first use) — the default
//   2 = strict (ML-DSA-65 signed handshake; only pre-pinned identity keys)
// The legacy PSK handshake (AURELIA_AUTH_KEY / mode "off") was removed after
// the AUTH2 migration was verified; every handshake is now authenticated.
// Nodes advertise HELLO version 2 and require protocol>=2 peers with a
// valid ML-DSA-65 signature over the handshake challenge (both nonces, both
// tips, both identity keys), which prevents relay/replay MITM without the
// peer's private key. Migration: upgrade all nodes, give each its own
// AURELIA_NODE_IDENTITY_FILE, and switch to strict once pins are exchanged.
int peer_auth_mode();

// Loads the ML-DSA-65 node identity keypair from `path`, generating and
// persisting a new one on first use. File format (dev/regtest grade —
// protect it like a wallet file):
//   AURELIA-NODE-ID1 / alg=2 / pub=<hex> / sec=<hex>
bool node_identity_load_or_create(const std::string& path, Bytes& public_key_out,
                                  Bytes& secret_key_out, std::string& err);

// Checks `public_key` against the trust file (one hex pubkey per line,
// '#' comments allowed). Tofu mode (1) appends unknown keys; strict mode
// (2) rejects unknown keys.
bool peer_trust_check(const std::string& trust_file, const Bytes& public_key, int mode,
                      std::string& err);

// Appends an identity public key to the deny list (trust file + ".deny")
// after authenticated misbehavior (e.g. peer-score exhaustion). Denied
// keys are rejected by peer_trust_check in every mode, from any IP.
bool peer_identity_ban_append(const Bytes& public_key, std::string& err);

// Creates a self-signed certificate+key pair at the given paths if either is
// missing (regtest/dev bootstrap only; production uses CA-issued certs).
bool ensure_self_signed_cert(const std::string& cert_path, const std::string& key_path,
                             const std::string& common_name, std::string& err);

} // namespace aurelia
