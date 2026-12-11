#include "net/net.h"

#include <chrono>
#include <cstdlib>
#include <sodium.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <ctime>
#include <filesystem>

#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <mutex>
#include <thread>

#include <cstring>
#include <fstream>
#include <set>

#include "crypto/hash.h"
#include "crypto/ml_dsa.h"
#include "crypto/signature.h"
#include "util/serialize.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace aurelia {

#ifdef _WIN32
static bool winsock_ready() {
    static bool ready = [] {
        WSADATA wsa;
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    return ready;
}
static void close_socket(int s) { if (s >= 0) closesocket(static_cast<SOCKET>(s)); }
#else
static bool winsock_ready() { return true; }
static void close_socket(int s) { if (s >= 0) ::close(s); }
#endif

static void set_socket_nonblocking_fd(int sock, bool nb) {
#ifdef _WIN32
    u_long mode = nb ? 1 : 0;
    ioctlsocket(static_cast<SOCKET>(sock), FIONBIO, &mode);
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(sock, F_SETFL, nb ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
    }
#endif
}

static void set_socket_timeouts(int sock, int timeout_ms) {
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(timeout_ms);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

TcpConnection::~TcpConnection() { close(); }

static std::string lookup_tls_pin(const std::string& pin_file, const std::string& host) {
    std::ifstream in(pin_file);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t sp = line.find(' ');
        if (sp != std::string::npos && line.substr(0, sp) == host) return line.substr(sp + 1);
    }
    return "";
}

static void append_tls_pin(const std::string& pin_file, const std::string& host,
                           const std::string& fingerprint) {
    std::ofstream out(pin_file, std::ios::app);
    if (out) out << host << " " << fingerprint << "\n";
}

bool ensure_self_signed_cert(const std::string& cert_path, const std::string& key_path,
                             const std::string& common_name, std::string& err) {
    std::error_code ec;
    if (std::filesystem::exists(cert_path, ec) && std::filesystem::exists(key_path, ec)) {
        return true; // already provisioned
    }
    EVP_PKEY* pkey = nullptr;
    {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> kctx(
            EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
        // Default RSA key size from the provider (2048 bits in OpenSSL 3.5).
        if (!kctx || EVP_PKEY_keygen_init(kctx.get()) <= 0 ||
            EVP_PKEY_generate(kctx.get(), &pkey) <= 0 || !pkey) {
            err = "tls: key generation failed";
            return false;
        }
    }
    X509* x509 = X509_new();
    if (!x509) {
        EVP_PKEY_free(pkey);
        err = "tls: cannot create certificate";
        return false;
    }
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509), 60L * 60 * 24 * 825);
    X509_set_pubkey(x509, pkey);
    X509_NAME* name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(common_name.data()),
                               static_cast<int>(common_name.size()), -1, 0);
    X509_set_issuer_name(x509, name);
    if (X509_sign(x509, pkey, EVP_sha256()) == 0) {
        X509_free(x509);
        EVP_PKEY_free(pkey);
        err = "tls: certificate signing failed";
        return false;
    }
    FILE* cf = std::fopen(cert_path.c_str(), "wb");
    FILE* kf = std::fopen(key_path.c_str(), "wb");
    const bool ok = cf && kf && PEM_write_X509(cf, x509) == 1 &&
                    PEM_write_PrivateKey(kf, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1;
    if (cf) std::fclose(cf);
    if (kf) std::fclose(kf);
    X509_free(x509);
    EVP_PKEY_free(pkey);
    if (!ok) {
        err = "tls: cannot write certificate/key files";
        return false;
    }
    return true;
}

bool TcpConnection::connect_to(const std::string& host, uint16_t port, std::string& err) {
    close();
    if (!winsock_ready()) {
        err = "winsock init failed";
        return false;
    }
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    int rc = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || !res) {
        err = "getaddrinfo failed";
        return false;
    }
    int s = -1;
    for (addrinfo* p = res; p; p = p->ai_next) {
        s = static_cast<int>(socket(p->ai_family, p->ai_socktype, p->ai_protocol));
        if (s < 0) continue;
        if (::connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) break;
        close_socket(s);
        s = -1;
    }
    freeaddrinfo(res);
    if (s < 0) {
        err = "connect failed";
        return false;
    }
    sock_ = s;
    set_socket_timeouts(sock_, 5000);
    // Optional P2P transport TLS (client side): upgrade this outbound
    // connection to TLS before any protocol bytes flow when a pin, a CA
    // file, or a pin-TOFU file is configured. AUTH2 signatures still run
    // inside TLS (node identity authentication is independent of transport
    // security, and neither replaces the other). With only a pin file set,
    // the first connection to a host learns its certificate fingerprint
    // (TOFU) and persists it; later connections verify against the pin.
    {
        const char* pin_env = std::getenv("AURELIA_P2P_TLS_PIN_SHA256");
        const char* ca_env = std::getenv("AURELIA_P2P_TLS_CA");
        const char* pin_file_env = std::getenv("AURELIA_P2P_TLS_PIN_FILE");
        std::string effective_pin = pin_env ? pin_env : "";
        if (effective_pin.empty() && pin_file_env && *pin_file_env) {
            effective_pin = lookup_tls_pin(pin_file_env, host);
        }
        const bool want_tls = !effective_pin.empty() || (ca_env && *ca_env) ||
                              (pin_file_env && *pin_file_env);
        const char* tls_mode_env = std::getenv("AURELIA_P2P_TLS_MODE");
        if (tls_mode_env && std::strcmp(tls_mode_env, "required") == 0 && !want_tls) {
            err = "P2P TLS required but no pin/CA/pin-file configured";
            close();
            return false;
        }
        if (want_tls) {
            std::string observed;
            const bool learn_pin = effective_pin.empty() && pin_file_env && *pin_file_env;
            if (!enable_tls_client(ca_env ? ca_env : "", effective_pin, host, err,
                                   learn_pin ? &observed : nullptr)) {
                close();
                return false;
            }
            if (learn_pin && !observed.empty()) {
                append_tls_pin(pin_file_env, host, observed);
            }
        }
    }
    return true;
}

static std::time_t tm_to_time(const struct tm& t) {
#ifdef _WIN32
    return _mkgmtime(const_cast<struct tm*>(&t));
#else
    return timegm(const_cast<struct tm*>(&t));
#endif
}

static bool cert_time_valid(X509* cert) {
    const ASN1_TIME* nb = X509_getm_notBefore(cert);
    const ASN1_TIME* na = X509_getm_notAfter(cert);
    struct tm tm_nb {};
    struct tm tm_na {};
    if (!nb || !na || !ASN1_TIME_to_tm(nb, &tm_nb) || !ASN1_TIME_to_tm(na, &tm_na)) return false;
    const std::time_t now = std::time(nullptr);
    return tm_to_time(tm_nb) <= now && now <= tm_to_time(tm_na);
}

bool TcpConnection::enable_tls_client(const std::string& ca_file, const std::string& pin_sha256_hex,
                                      const std::string& server_name, std::string& err,
                                      std::string* observed_fingerprint) {
    if (sock_ < 0) {
        err = "socket not open";
        return false;
    }
    if (ssl_) {
        err = "tls already enabled on connection";
        return false;
    }
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        err = "tls: cannot create client context";
        return false;
    }
    auto fail = [&](const std::string& msg) {
        err = msg;
        SSL_CTX_free(ctx);
        return false;
    };
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    const bool use_pin = !pin_sha256_hex.empty();
    const bool use_ca = !ca_file.empty();
    if (use_ca && SSL_CTX_load_verify_locations(ctx, ca_file.c_str(), nullptr) != 1) {
        return fail("tls: cannot load CA file");
    }
    if (use_ca) SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    SSL* ssl = SSL_new(ctx);
    if (!ssl) return fail("tls: cannot create SSL object");
    SSL_set_fd(ssl, sock_);
    if (!server_name.empty()) SSL_set_tlsext_host_name(ssl, server_name.c_str());
    set_socket_nonblocking_fd(sock_, true);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    bool ok = false;
    while (std::chrono::steady_clock::now() < deadline) {
        const int rc = SSL_connect(ssl);
        if (rc == 1) {
            ok = true;
            break;
        }
        const int e = SSL_get_error(ssl, rc);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    set_socket_nonblocking_fd(sock_, false);
    set_socket_timeouts(sock_, 5000);
    if (!ok) {
        SSL_free(ssl);
        return fail("tls: handshake failed");
    }
    {
        X509* peer_cert = SSL_get1_peer_certificate(ssl);
        const bool time_ok = peer_cert && cert_time_valid(peer_cert);
        if (peer_cert) X509_free(peer_cert);
        if (!time_ok) {
            SSL_free(ssl);
            return fail("tls: peer certificate expired or not yet valid");
        }
    }
    if (use_ca && SSL_get_verify_result(ssl) != X509_V_OK) {
        SSL_free(ssl);
        return fail("tls: server certificate verification failed");
    }
    if (use_pin || observed_fingerprint) {
        X509* cert = SSL_get1_peer_certificate(ssl);
        if (!cert) {
            SSL_free(ssl);
            return fail("tls: peer presented no certificate");
        }
        unsigned char* der = nullptr;
        const int der_len = i2d_X509(cert, &der);
        X509_free(cert);
        if (der_len <= 0 || !der) {
            SSL_free(ssl);
            return fail("tls: cannot encode peer certificate");
        }
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int dlen = 0;
        EVP_MD_CTX* mctx = EVP_MD_CTX_new();
        EVP_DigestInit_ex(mctx, EVP_sha256(), nullptr);
        EVP_DigestUpdate(mctx, der, static_cast<size_t>(der_len));
        EVP_DigestFinal_ex(mctx, digest, &dlen);
        EVP_MD_CTX_free(mctx);
        OPENSSL_free(der);
        static const char* hexd = "0123456789abcdef";
        std::string actual;
        for (unsigned int i = 0; i < dlen; ++i) {
            actual.push_back(hexd[digest[i] >> 4]);
            actual.push_back(hexd[digest[i] & 0x0f]);
        }
        if (observed_fingerprint) *observed_fingerprint = actual;
        std::string expected;
        for (char c : pin_sha256_hex) {
            if (c == ':' || c == ' ' || c == '\t') continue;
            expected.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        if (use_pin && actual != expected) {
            SSL_free(ssl);
            return fail("tls: server certificate pin mismatch");
        }
    }
    ssl_ = ssl;
    tls_ctx_ = ctx;
    return true;
}

bool TcpConnection::send_all(const uint8_t* data, size_t len, std::string& err) {
    if (sock_ < 0) {
        err = "socket not open";
        return false;
    }
    size_t sent = 0;
    while (sent < len) {
        int n = 0;
        if (ssl_) {
            n = SSL_write(ssl_, data + sent, static_cast<int>(len - sent));
            if (n <= 0) {
                const int e = SSL_get_error(ssl_, n);
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) continue;
                err = "tls send failed";
                return false;
            }
        } else {
#ifdef _WIN32
            const int send_flags = 0;
#else
            // POSIX: never raise SIGPIPE on a peer that closed mid-send;
            // the caller must see an ordinary send error instead.
            const int send_flags = MSG_NOSIGNAL;
#endif
            n = ::send(sock_, reinterpret_cast<const char*>(data + sent),
                       static_cast<int>(len - sent), send_flags);
            if (n <= 0) {
                err = "send failed";
                return false;
            }
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool TcpConnection::recv_exact(uint8_t* data, size_t len, std::string& err) {
    if (sock_ < 0) {
        err = "socket not open";
        return false;
    }
    // Overall deadline in addition to the per-recv socket timeout: a peer
    // dripping one byte every few seconds would otherwise hold this
    // connection (and its peer slot) indefinitely.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    size_t got = 0;
    while (got < len) {
        int n = 0;
        if (ssl_) {
            n = SSL_read(ssl_, data + got, static_cast<int>(len - got));
            if (n <= 0) {
                const int e = SSL_get_error(ssl_, n);
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                    if (std::chrono::steady_clock::now() > deadline) {
                        err = "recv timed out: peer too slow";
                        return false;
                    }
                    continue;
                }
                err = (e == SSL_ERROR_ZERO_RETURN) ? "peer closed connection" : "tls recv failed";
                return false;
            }
        } else {
            n = ::recv(sock_, reinterpret_cast<char*>(data + got),
                       static_cast<int>(len - got), 0);
            if (n == 0) {
                err = "peer closed connection";
                return false;
            }
            if (n < 0) {
                err = "recv failed";
                return false;
            }
        }
        got += static_cast<size_t>(n);
        rx_bytes_ += static_cast<size_t>(n);
        if (std::chrono::steady_clock::now() > deadline) {
            err = "recv timed out: peer too slow";
            return false;
        }
    }
    return true;
}

static uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

bool TcpConnection::recv_message(NetMessage& out, std::string& err) {
    uint8_t header[kNetHeaderSize];
    if (!recv_exact(header, sizeof(header), err)) return false;
    uint32_t payload_len = read_le32(header + 10);
    if (payload_len > kMaxNetPayload) {
        err = "payload too large";
        return false;
    }
    Bytes framed(header, header + sizeof(header));
    if (payload_len) {
        Bytes payload(payload_len);
        if (!recv_exact(payload.data(), payload_len, err)) return false;
        framed.insert(framed.end(), payload.begin(), payload.end());
    }
    return decode_message(framed, out, err, net_magic_);
}

void TcpConnection::close() {
    if (ssl_) {
        SSL_shutdown(ssl_);
        SSL_free(ssl_);
        ssl_ = nullptr;
    }
    if (tls_ctx_) {
        SSL_CTX_free(tls_ctx_);
        tls_ctx_ = nullptr;
    }
    if (sock_ >= 0) {
        close_socket(sock_);
        sock_ = -1;
    }
}

bool TcpConnection::is_open() const { return sock_ >= 0; }

void TcpConnection::adopt_socket(int sock) {
    close();
    sock_ = sock;
#ifdef _WIN32
    u_long mode = 0;
    ioctlsocket(static_cast<SOCKET>(sock_), FIONBIO, &mode);
#endif
    set_socket_timeouts(sock_, 5000);
}

TcpListener::~TcpListener() { close(); }

bool TcpListener::listen(uint16_t port, std::string& err) {
    close();
    if (!winsock_ready()) {
        err = "winsock init failed";
        return false;
    }
    // Dual-stack listener (F50): prefer an IPv6 socket with V6ONLY off so
    // the same port serves IPv4 and IPv6 peers; fall back to plain IPv4 on
    // stacks without IPv6. Behavior for IPv4-only environments is unchanged.
    int s = -1;
    {
        int v6 = static_cast<int>(socket(AF_INET6, SOCK_STREAM, 0));
        if (v6 >= 0) {
            int reuse = 1;
            setsockopt(v6, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
            int v6only = 0;
            setsockopt(v6, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
            sockaddr_in6 addr6{};
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr = in6addr_any;
            addr6.sin6_port = htons(port);
            if (::bind(v6, reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6)) == 0) {
                s = v6;
            } else {
                close_socket(v6);
            }
        }
    }
    if (s < 0) {
        s = static_cast<int>(socket(AF_INET, SOCK_STREAM, 0));
        if (s < 0) {
            err = "socket failed";
            return false;
        }
        int reuse = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port = htons(port);
        if (::bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            err = "bind failed";
            close_socket(s);
            return false;
        }
    }
    if (::listen(s, 128) != 0) {
        err = "listen failed";
        close_socket(s);
        return false;
    }
    sock_ = s;
    return true;
}

bool TcpListener::set_nonblocking(bool nb) {
    if (sock_ < 0) return false;
#ifdef _WIN32
    u_long mode = nb ? 1 : 0;
    return ioctlsocket(static_cast<SOCKET>(sock_), FIONBIO, &mode) == 0;
#else
    int flags = fcntl(sock_, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(sock_, F_SETFL, nb ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)) == 0;
#endif
}

bool TcpListener::accept(TcpConnection& out, std::string& err) {
    if (sock_ < 0) {
        err = "listener not open";
        return false;
    }
    sockaddr_storage peer{};
#ifdef _WIN32
    int peer_len = sizeof(peer);
#else
    socklen_t peer_len = sizeof(peer);
#endif
    int s = static_cast<int>(::accept(sock_, reinterpret_cast<sockaddr*>(&peer), &peer_len));
    if (s < 0) {
        err = "accept failed";
        return false;
    }
    out.adopt_socket(s);
    char addr_buf[128] = {};
    if (peer.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&peer);
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, addr_buf, sizeof(addr_buf))) {
            out.set_peer_address(addr_buf);
        }
    } else if (peer.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&peer);
        if (inet_ntop(AF_INET, &sin->sin_addr, addr_buf, sizeof(addr_buf))) {
            out.set_peer_address(addr_buf);
        }
    }
    if (tls_ctx_) {
        SSL* ssl = SSL_new(tls_ctx_);
        if (!ssl) {
            close_socket(s);
            err = "tls: cannot create SSL object";
            return false;
        }
        SSL_set_fd(ssl, s);
        // Bounded nonblocking handshake: a dripping peer must not stall the
        // accept loop (and with it every other client) indefinitely.
        set_socket_nonblocking_fd(s, true);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        bool handshake_ok = false;
        while (std::chrono::steady_clock::now() < deadline) {
            const int rc = SSL_accept(ssl);
            if (rc == 1) {
                handshake_ok = true;
                break;
            }
            const int e = SSL_get_error(ssl, rc);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        set_socket_nonblocking_fd(s, false);
        set_socket_timeouts(s, 5000);
        if (!handshake_ok) {
            SSL_free(ssl);
            close_socket(s);
            err = "tls: handshake failed";
            return false;
        }
        out.set_tls(ssl);
    }
    return true;
}

bool TcpListener::enable_tls(const std::string& cert_file, const std::string& key_file,
                             std::string& err) {
    if (tls_ctx_) {
        err = "tls already enabled";
        return false;
    }
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        err = "tls: cannot create server context";
        return false;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_file.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        err = "tls: cannot load certificate/key";
        SSL_CTX_free(ctx);
        return false;
    }
    tls_ctx_ = ctx;
    return true;
}

void TcpListener::close() {
    if (tls_ctx_) {
        SSL_CTX_free(tls_ctx_);
        tls_ctx_ = nullptr;
    }
    if (sock_ >= 0) {
        close_socket(sock_);
        sock_ = -1;
    }
}

bool TcpListener::is_open() const { return sock_ >= 0; }

bool send_net_message(TcpConnection& conn, NetMessageType type, const Bytes& payload, std::string& err) {
    Bytes encoded = encode_message(type, payload, conn.network_magic());
    if (encoded.empty()) {
        err = "encode failed";
        return false;
    }
    return conn.send_all(encoded, err);
}

bool recv_net_message(TcpConnection& conn, NetMessageType expected, NetMessage& out, std::string& err) {
    if (!conn.recv_message(out, err)) return false;
    if (out.type != expected) {
        err = "unexpected message type";
        return false;
    }
    return true;
}

namespace {

// (Legacy PSK auth_mac_for was removed with the AUTH2 migration.)

} // namespace

int peer_auth_mode() {
    // PSK legacy authentication was removed after the AUTH2 migration was
    // verified (see doc/NETWORK_SPEC.md). Every handshake is now an ML-DSA-65
    // signed handshake: tofu (1) by default, strict (2) when configured.
    // AURELIA_AUTH_KEY and mode value "off" are ignored/deprecated.
    const char* m = std::getenv("AURELIA_PEER_AUTH_MODE");
    if (m && std::strcmp(m, "strict") == 0) return 2;
    return 1;
}

static std::string resolve_identity_path() {
    const char* e = std::getenv("AURELIA_NODE_IDENTITY_FILE");
    return (e && *e) ? e : ".aurelia-node-identity";
}

static std::string resolve_trust_path(const std::string& identity_path) {
    const char* e = std::getenv("AURELIA_PEER_TRUST_FILE");
    return (e && *e) ? e : identity_path + ".trust";
}

bool node_identity_load_or_create(const std::string& path, Bytes& public_key_out,
                                  Bytes& secret_key_out, std::string& err) {
    // Serialize first-time creation: two handshake threads racing to create
    // the identity file would otherwise generate different keys, with each
    // thread signing under a different identity than the one persisted.
    static std::mutex identity_mutex;
    std::lock_guard<std::mutex> identity_lock(identity_mutex);
    std::ifstream in(path);
    if (in) {
        std::string line, pub_hex, sec_hex;
        bool magic = false;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line == "AURELIA-NODE-ID1") {
                magic = true;
            } else if (line.rfind("pub=", 0) == 0) {
                pub_hex = line.substr(4);
            } else if (line.rfind("sec=", 0) == 0) {
                sec_hex = line.substr(4);
            }
        }
        if (!magic) {
            err = "node identity file has bad magic: " + path;
            return false;
        }
        Bytes pub = hex_decode(pub_hex);
        Bytes sec = hex_decode(sec_hex);
        if (pub.size() != signature_public_key_size(SignatureAlgorithm::kMlDsa65) ||
            sec.size() != ml_dsa_65::kSecretKeyBytes) {
            err = "node identity file corrupt: " + path;
            return false;
        }
        public_key_out = std::move(pub);
        secret_key_out = std::move(sec);
        return true;
    }
    auto kp = signature_generate_keypair(SignatureAlgorithm::kMlDsa65);
    if (!kp) {
        err = "node identity key generation failed";
        return false;
    }
    std::ofstream out(path, std::ios::trunc);
    if (!out) {
        err = "cannot write node identity file: " + path;
        return false;
    }
    // NOTE: secret key material at rest in plaintext (dev/regtest grade,
    // same posture as the regtest wallet store). In production this file
    // needs OS key protection / encrypted storage.
    out << "AURELIA-NODE-ID1\n";
    out << "alg=2\n";
    out << "pub=" << hex_encode(kp->public_key) << "\n";
    out << "sec=" << hex_encode(kp->secret_key) << "\n";
    out.close();
    if (!out) {
        err = "failed to write node identity file: " + path;
        return false;
    }
#ifndef _WIN32
    // F64-03: owner-only permissions for the plaintext identity secret.
    {
        std::error_code pec;
        std::filesystem::permissions(
            path,
            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
            std::filesystem::perm_options::replace, pec);
    }
#endif
    public_key_out = kp->public_key;
    secret_key_out = kp->secret_key;
    return true;
}

bool peer_trust_check(const std::string& trust_file, const Bytes& public_key, int mode,
                      std::string& err) {
    // Serialize trust-file read/append across handshake threads: concurrent
    // appends could interleave lines and silently corrupt pins.
    static std::mutex trust_mutex;
    std::lock_guard<std::mutex> trust_lock(trust_mutex);
    if (public_key.empty()) {
        err = "peer trust check: empty public key";
        return false;
    }
    const std::string pin = hex_encode(public_key);
    {
        // Identity deny list (trust_file + ".deny"): keys banned for
        // authenticated misbehavior stay banned in tofu mode as well and
        // regardless of source IP. One hex pubkey per line, '#' comments.
        std::ifstream deny(trust_file + ".deny");
        std::string dline;
        while (std::getline(deny, dline)) {
            if (!dline.empty() && dline.back() == '\r') dline.pop_back();
            if (dline == pin) {
                err = "peer identity banned (deny list)";
                return false;
            }
        }
    }
    std::set<std::string> pins;
    {
        std::ifstream in(trust_file);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty() && line[0] != '#') pins.insert(line);
        }
    }
    if (pins.count(pin)) return true;
    if (mode == 1) {
        // Retry briefly: on Windows the just-created trust file can be
        // transiently locked by AV/indexing when opened again immediately.
        std::ofstream out;
        for (int attempt = 0; attempt < 10; ++attempt) {
            out.open(trust_file, std::ios::app);
            if (out) break;
            out.clear();
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        if (!out) {
            err = "cannot append peer trust file: " + trust_file;
            return false;
        }
        out << pin << "\n";
        out.close();
        if (!out) {
            err = "failed to write peer trust file: " + trust_file;
            return false;
        }
        return true;
    }
    err = "peer identity not trusted (strict mode; pin missing from trust file)";
    return false;
}

bool peer_identity_ban_append(const Bytes& public_key, std::string& err) {
    if (public_key.empty()) {
        err = "peer identity ban: empty public key";
        return false;
    }
    const std::string deny_path =
        resolve_trust_path(resolve_identity_path()) + ".deny";
    const std::string pin = hex_encode(public_key);
    std::ofstream out;
    for (int attempt = 0; attempt < 10; ++attempt) {
        out.open(deny_path, std::ios::app);
        if (out) break;
        out.clear();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!out) {
        err = "cannot append peer deny list: " + deny_path;
        return false;
    }
    out << pin << "\n";
    out.close();
    if (!out) {
        err = "failed to write peer deny list: " + deny_path;
        return false;
    }
    return true;
}

bool decode_auth2_pubkey_message(const Bytes& payload, Bytes& public_key_out, std::string& err) {
    try {
        Reader r(payload);
        const uint16_t alg = r.u16();
        const size_t plen = r.compact_size();
        if (alg != static_cast<uint16_t>(SignatureAlgorithm::kMlDsa65)) {
            err = "auth2: unsupported identity algorithm";
            return false;
        }
        if (plen != signature_public_key_size(SignatureAlgorithm::kMlDsa65)) {
            err = "auth2: bad pubkey size";
            return false;
        }
        public_key_out = r.bytes(plen);
        if (!r.empty()) {
            err = "auth2: trailing bytes in pubkey message";
            return false;
        }
    } catch (const SerializeError&) {
        err = "auth2: malformed pubkey message";
        return false;
    }
    return true;
}

bool decode_auth2_sig_message(const Bytes& payload, Bytes& signature_out, std::string& err) {
    try {
        Reader r(payload);
        const size_t slen = r.compact_size();
        if (slen != signature_size(SignatureAlgorithm::kMlDsa65)) {
            err = "auth2: bad signature size";
            return false;
        }
        signature_out = r.bytes(slen);
        if (!r.empty()) {
            err = "auth2: trailing bytes in signature message";
            return false;
        }
    } catch (const SerializeError&) {
        err = "auth2: malformed signature message";
        return false;
    }
    return true;
}

bool perform_hello(TcpConnection& conn, const HelloPayload& local, HelloPayload& remote,
                   std::string& err, Bytes* remote_pubkey_out) {
    // Bind the connection to the local network's framing magic BEFORE any
    // bytes flow: a peer on another network cannot even frame a message.
    {
        const ConsensusParams* local_params = select_params(local.chain_id);
        if (!local_params) {
            err = "unknown local chain_id";
            return false;
        }
        conn.set_network_magic(local_params->network_magic);
    }
    if (!send_net_message(conn, NetMessageType::kHello, encode_hello(local), err)) return false;
    NetMessage msg;
    if (!conn.recv_message(msg, err)) return false;
    if (msg.type != NetMessageType::kHello && msg.type != NetMessageType::kHelloAck) {
        err = "expected hello response";
        return false;
    }
    if (!decode_hello(msg.payload, remote)) return false;
    // Network isolation: chain_id and genesis hash must match the local
    // network exactly. A zero genesis means a pre-F50 peer whose network
    // cannot be verified — reject explicitly rather than guess.
    if (remote.chain_id != local.chain_id) {
        err = "network mismatch: peer chain_id " + std::to_string(remote.chain_id) +
              " != local chain_id " + std::to_string(local.chain_id);
        return false;
    }
    if (remote.genesis_hash != local.genesis_hash) {
        err = "network mismatch: peer genesis hash " +
              (remote.genesis_hash == Hash512{} ? std::string("<missing, pre-F50 peer>")
                                                : hex_encode(remote.genesis_hash)) +
              " != local genesis hash " + hex_encode(local.genesis_hash);
        return false;
    }
    const int mode = peer_auth_mode();
    {
        // Authenticated handshake (AUTH2): ML-DSA-65 identity keys (post-
        // quantum signature primitive, same backend as transaction signing).
        // Phase 1 exchanges public keys, phase 2 signatures over a challenge
        // binding chain id, both nonces, both tips and both identity keys.
        // A relay MITM cannot forge the peer signature, and a captured
        // signature cannot be replayed under different nonces/tips/keys.
        const std::string identity_path = resolve_identity_path();
        const std::string trust_file = resolve_trust_path(identity_path);
        Bytes my_pub, my_sec;
        if (!node_identity_load_or_create(identity_path, my_pub, my_sec, err)) return false;
        if (remote.version < 2) {
            err = "peer does not support authenticated handshake (protocol v2 required)";
            return false;
        }
        {
            Writer w;
            w.u16(static_cast<uint16_t>(SignatureAlgorithm::kMlDsa65));
            w.compact_size(my_pub.size());
            w.bytes(my_pub);
            if (!send_net_message(conn, NetMessageType::kAuth2Pub, w.take(), err)) return false;
        }
        Bytes remote_pub;
        {
            NetMessage m;
            if (!conn.recv_message(m, err)) return false;
            if (m.type != NetMessageType::kAuth2Pub) {
                err = "expected auth2 pubkey";
                return false;
            }
            if (!decode_auth2_pubkey_message(m.payload, remote_pub, err)) return false;
        }
        if (!peer_trust_check(trust_file, remote_pub, mode, err)) return false;
        if (remote_pubkey_out) *remote_pubkey_out = remote_pub;
        const bool local_is_lo = local.nonce <= remote.nonce;
        Writer cw;
        cw.bytes("AUR-AUTH2-v1", 12);
        cw.u32(local.chain_id);
        // Negotiated protocol versions are inside the signed challenge:
        // tampering with either HELLO version (downgrade) breaks verification.
        cw.u32(local_is_lo ? local.version : remote.version);
        cw.u32(local_is_lo ? remote.version : local.version);
        cw.u64(local_is_lo ? local.nonce : remote.nonce);
        cw.u64(local_is_lo ? remote.nonce : local.nonce);
        cw.bytes(local_is_lo ? local.tip_hash : remote.tip_hash);
        cw.bytes(local_is_lo ? remote.tip_hash : local.tip_hash);
        // Genesis hashes are inside the signed challenge: a MITM cannot
        // rewrite either side's claimed network identity undetected.
        cw.bytes(local_is_lo ? local.genesis_hash : remote.genesis_hash);
        cw.bytes(local_is_lo ? remote.genesis_hash : local.genesis_hash);
        cw.bytes(local_is_lo ? my_pub : remote_pub);
        cw.bytes(local_is_lo ? remote_pub : my_pub);
        const Hash256 challenge_hash = sha3_256(cw.take());
        const Bytes challenge(challenge_hash.begin(), challenge_hash.end());
        Bytes my_sig;
        if (!signature_sign(SignatureAlgorithm::kMlDsa65, my_sec, challenge, my_sig)) {
            err = "auth2: signing failed";
            return false;
        }
        {
            Writer w;
            w.compact_size(my_sig.size());
            w.bytes(my_sig);
            if (!send_net_message(conn, NetMessageType::kAuth2Sig, w.take(), err)) return false;
        }
        Bytes remote_sig;
        {
            NetMessage m;
            if (!conn.recv_message(m, err)) return false;
            if (m.type != NetMessageType::kAuth2Sig) {
                err = "expected auth2 signature";
                return false;
            }
            if (!decode_auth2_sig_message(m.payload, remote_sig, err)) return false;
        }
        if (!signature_verify(SignatureAlgorithm::kMlDsa65, remote_pub, challenge, remote_sig)) {
            err = "auth2: signature verification failed";
            return false;
        }
        return true;
    }
    return true;
}

} // namespace aurelia
