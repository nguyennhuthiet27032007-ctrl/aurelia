#include "wallet/store.h"

#include <fstream>
#include <iostream>
#include <sstream>
#include <sodium.h>

#include "crypto/signature.h"
#include "util/bytes.h"

namespace aurelia {

static std::string wallet_to_text(const WalletKey& key) {
    std::ostringstream out;
    out << "AURWALLET1\n";
    out << "alg=" << static_cast<uint16_t>(key.algorithm) << "\n";
    out << "pub=" << hex_encode(key.keypair.public_key) << "\n";
    out << "sec=" << hex_encode(key.keypair.secret_key) << "\n";
    out << "locking=" << hex_encode(key.locking_script) << "\n";
    out << "address=" << key.address << "\n";
    return out.str();
}

bool save_wallet(const WalletKey& key, const std::string& path, std::string& err) {
    if (key.algorithm == SignatureAlgorithm::kNone || key.keypair.public_key.empty() ||
        key.keypair.secret_key.empty()) {
        err = "invalid wallet key";
        return false;
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        err = "cannot open wallet file for writing: " + path;
        return false;
    }
    out << wallet_to_text(key);
    out.close();
    if (!out) {
        err = "failed to write wallet file";
        return false;
    }
    return true;
}

static bool read_field(const std::string& line, const char* prefix, std::string& value) {
    size_t n = std::char_traits<char>::length(prefix);
    if (line.compare(0, n, prefix) != 0) return false;
    value = line.substr(n);
    return true;
}

static bool parse_wallet_stream(std::istream& in, WalletKey& key, std::string& err) {
    std::string line;
    if (!std::getline(in, line) || line != "AURWALLET1") {
        err = "bad wallet file magic";
        return false;
    }
    std::string alg_s, pub_s, sec_s, locking_s, address_s;
    while (std::getline(in, line)) {
        std::string value;
        if (read_field(line, "alg=", value)) alg_s = value;
        else if (read_field(line, "pub=", value)) pub_s = value;
        else if (read_field(line, "sec=", value)) sec_s = value;
        else if (read_field(line, "locking=", value)) locking_s = value;
        else if (read_field(line, "address=", value)) address_s = value;
    }
    if (alg_s.empty() || pub_s.empty() || sec_s.empty() || locking_s.empty() || address_s.empty()) {
        err = "wallet file missing fields";
        return false;
    }
    WalletKey loaded;
    try {
        loaded.algorithm = static_cast<SignatureAlgorithm>(
            static_cast<uint16_t>(std::stoul(alg_s)));
    } catch (...) {
        err = "wallet file has invalid algorithm";
        return false;
    }
    loaded.keypair.algorithm = loaded.algorithm;
    loaded.keypair.public_key = hex_decode(pub_s);
    loaded.keypair.secret_key = hex_decode(sec_s);
    loaded.locking_script = hex_decode(locking_s);
    loaded.address = address_s;
    if (loaded.keypair.public_key.empty() || loaded.keypair.secret_key.empty() ||
        loaded.locking_script.empty()) {
        err = "wallet file has invalid hex fields";
        return false;
    }
    if (!signature_algorithm_known(loaded.algorithm)) {
        err = "wallet algorithm unknown";
        return false;
    }
    // Exact public-key size for the algorithm (F61 audit): prevents loading
    // wallets whose truncated/extended keys would fail later at signing
    // time or, worse, derive a locking script nobody can spend from.
    if (loaded.algorithm == SignatureAlgorithm::kNone ||
        loaded.keypair.public_key.size() != signature_public_key_size(loaded.algorithm)) {
        err = "wallet public key size mismatch for algorithm";
        return false;
    }
    Bytes expected_locking = locking_script_for_key(loaded);
    if (expected_locking != loaded.locking_script) {
        err = "wallet locking script mismatch";
        return false;
    }
    // Recompute with the prefix carried by the stored address itself so a
    // wallet created for any network round-trips (the prefix is part of the
    // address string); malformed lengths fall back to the default prefix
    // and simply mismatch below.
    const std::string stored_prefix =
        loaded.address.size() >= 4 ? loaded.address.substr(0, 4) : "aur1";
    std::string expected_address =
        encode_address(loaded.algorithm, loaded.keypair.public_key, stored_prefix);
    if (expected_address != loaded.address) {
        err = "wallet address mismatch";
        return false;
    }
    key = loaded;
    return true;
}

bool load_wallet(const std::string& path, WalletKey& key, std::string& err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        err = "cannot open wallet file: " + path;
        return false;
    }
    return parse_wallet_stream(in, key, err);
}

static bool derive_wallet_key(const std::string& password, const Bytes& salt, Bytes& out) {
    if (sodium_init() < 0) return false;
    out.assign(crypto_secretbox_KEYBYTES, 0);
    return crypto_pwhash(out.data(), out.size(), password.data(), password.size(), salt.data(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE,
                          crypto_pwhash_ALG_DEFAULT) == 0;
}

bool save_wallet_encrypted(const WalletKey& key, const std::string& path,
                           const std::string& password, std::string& err) {
    if (password.empty()) {
        err = "empty password";
        return false;
    }
    if (sodium_init() < 0) {
        err = "crypto init failed";
        return false;
    }
    Bytes salt(crypto_pwhash_SALTBYTES);
    Bytes nonce(crypto_secretbox_NONCEBYTES);
    randombytes_buf(salt.data(), salt.size());
    randombytes_buf(nonce.data(), nonce.size());
    Bytes key_bytes;
    if (!derive_wallet_key(password, salt, key_bytes)) {
        err = "kdf failed";
        return false;
    }
    std::string plain = wallet_to_text(key);
    Bytes ct(plain.size() + crypto_secretbox_MACBYTES);
    if (crypto_secretbox_easy(ct.data(), reinterpret_cast<const unsigned char*>(plain.data()),
                              plain.size(), nonce.data(), key_bytes.data()) != 0) {
        err = "encrypt failed";
        return false;
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        err = "cannot open wallet file for writing: " + path;
        return false;
    }
    out << "AURENC1\n";
    out << "salt=" << hex_encode(salt) << "\n";
    out << "nonce=" << hex_encode(nonce) << "\n";
    out << "ct=" << hex_encode(ct) << "\n";
    out.close();
    if (!out) {
        err = "failed to write wallet file";
        return false;
    }
    return true;
}

bool load_wallet_encrypted(const std::string& path, const std::string& password,
                           WalletKey& key, std::string& err) {
    if (password.empty()) {
        err = "empty password";
        return false;
    }
    if (sodium_init() < 0) {
        err = "crypto init failed";
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        err = "cannot open wallet file: " + path;
        return false;
    }
    std::string line, salt_s, nonce_s, ct_s;
    if (!std::getline(in, line) || line != "AURENC1") {
        err = "bad encrypted wallet magic";
        return false;
    }
    while (std::getline(in, line)) {
        std::string value;
        if (read_field(line, "salt=", value)) salt_s = value;
        else if (read_field(line, "nonce=", value)) nonce_s = value;
        else if (read_field(line, "ct=", value)) ct_s = value;
    }
    Bytes salt = hex_decode(salt_s);
    Bytes nonce = hex_decode(nonce_s);
    Bytes ct = hex_decode(ct_s);
    if (salt.size() != crypto_pwhash_SALTBYTES || nonce.size() != crypto_secretbox_NONCEBYTES ||
        ct.size() <= crypto_secretbox_MACBYTES) {
        err = "encrypted wallet file invalid";
        return false;
    }
    Bytes key_bytes;
    if (!derive_wallet_key(password, salt, key_bytes)) {
        err = "kdf failed";
        return false;
    }
    Bytes plain(ct.size() - crypto_secretbox_MACBYTES);
    if (crypto_secretbox_open_easy(plain.data(), ct.data(), ct.size(), nonce.data(),
                                   key_bytes.data()) != 0) {
        err = "decrypt failed (wrong password or corrupt file)";
        return false;
    }
    std::string text(plain.begin(), plain.end());
    std::istringstream stream(text);
    return parse_wallet_stream(stream, key, err);
}

bool is_encrypted_wallet_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string line;
    return std::getline(in, line) && line == "AURENC1";
}

bool load_wallet_auto(const std::string& path, const std::string& password,
                      WalletKey& key, std::string& err) {
    if (is_encrypted_wallet_file(path)) return load_wallet_encrypted(path, password, key, err);
    return load_wallet(path, key, err);
}

} // namespace aurelia
