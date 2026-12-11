#pragma once

#include <optional>
#include <string>
#include <vector>

#include "coins/coins.h"
#include "consensus/params.h"
#include "consensus/validation.h" // RevealedKeys (F70 omission)
#include "crypto/signature.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "util/bytes.h"

namespace aurelia {

struct WalletKey {
    SignatureAlgorithm algorithm = SignatureAlgorithm::kNone;
    KeyPair keypair;
    Bytes locking_script;
    std::string address;
};

// Draft address format: <prefix> || alg_hex(4) || commitment_hex(64) || checksum_hex(8),
// where <prefix> is the 4-char network address prefix from ConsensusParams
// ("aur1" mainnet/regtest, "aut1" proposed testnet). Decoding with an
// explicit expected prefix rejects addresses belonging to other networks.
// This is intentionally simple and marked Draft until the final address spec is approved.
std::string encode_address(SignatureAlgorithm alg, const Bytes& public_key,
                           const std::string& prefix);
std::string encode_address(SignatureAlgorithm alg, const Bytes& public_key);
bool decode_address(const std::string& address, SignatureAlgorithm& alg, Bytes& public_key_hash,
                    const std::string& expected_prefix);
bool decode_address(const std::string& address, SignatureAlgorithm& alg, Bytes& public_key_hash);

std::optional<WalletKey> create_wallet_key(SignatureAlgorithm alg,
                                           const std::string& address_prefix);
std::optional<WalletKey> create_wallet_key(SignatureAlgorithm alg);
Bytes locking_script_for_key(const WalletKey& key);

// Fills signature/public_key/algorithm for one input. The caller must provide the
// exact Coin being spent so the sighash preimage matches consensus validation.
// F70: when `revealed` contains this key's commitment mapped to this key's
// own public key, the pubkey is omitted from witness (already on-chain).
bool sign_transaction_input(const ConsensusParams& params, Transaction& tx, size_t input_index,
                            const Coin& spent_coin, const KeyPair& key,
                            const RevealedKeys* revealed = nullptr);

// F69: signs a multi-input spend with ONE aggregate signature (input 0
// carries signature+public key; inputs 1.. carry empty witness). All
// spent coins must share the identical locking script (same key), and
// `spent_coins` must be aligned with tx.inputs. Produces a transaction
// ~N*5.3 KB smaller than per-input signing for N same-key inputs.
bool sign_transaction_aggregate(const ConsensusParams& params, Transaction& tx,
                                const std::vector<Coin>& spent_coins, const KeyPair& key,
                                const RevealedKeys* revealed = nullptr);

} // namespace aurelia
