#pragma once

#include <string>

#include "wallet/wallet.h"

namespace aurelia {

// MVP wallet persistence.
// - save_wallet/load_wallet: plaintext hex, regtest development only.
// - save_wallet_encrypted/load_wallet_encrypted: Argon2id + XChaCha20-Poly1305.
bool save_wallet(const WalletKey& key, const std::string& path, std::string& err);
bool load_wallet(const std::string& path, WalletKey& key, std::string& err);
bool save_wallet_encrypted(const WalletKey& key, const std::string& path,
                           const std::string& password, std::string& err);
bool load_wallet_encrypted(const std::string& path, const std::string& password,
                           WalletKey& key, std::string& err);
bool is_encrypted_wallet_file(const std::string& path);
bool load_wallet_auto(const std::string& path, const std::string& password,
                      WalletKey& key, std::string& err);
// In-memory variant of the plaintext parser (same validation path), added
// for fuzzing (F66): parse_wallet_stream over an in-memory buffer.
bool parse_wallet_bytes(const Bytes& data, WalletKey& key, std::string& err);

} // namespace aurelia
