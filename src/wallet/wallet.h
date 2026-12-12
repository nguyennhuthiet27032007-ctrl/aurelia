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

// ---------------------------------------------------------------------------
// F82 sender-chosen anonymous payments (one-time outputs).
//
// Public payments (default) pay the recipient's long-term locking script,
// identifying the recipient's key commitment on every payment. Anonymous
// payments instead pay a v2 script committing to a fresh one-time
// Ed25519 key; the one-time seed is sealed (libsodium sealed box) to the
// recipient's curve25519 public key, derived by conversion from the
// recipient's Ed25519 seed — so no wallet format change is needed and
// only Ed25519Legacy wallets can receive/scan anonymous outputs.
// Spending an anonymous coin reveals only its one-time public key:
// the payment is unlinkable to the recipient's long-term address.
// Stated limits: amounts stay PUBLIC (no confidential transactions),
// and the SENDER's spent inputs are as linkable as in a public payment
// (sender anonymity would need ring signatures — not attempted here).
// The choice is per payment, made by the sender.
// ---------------------------------------------------------------------------

// "aur1" -> "anr1", "aut1" -> "ant1" (anon address prefix per network).
std::string anon_address_prefix_for(const std::string& network_prefix);

// Anonymous recipient address: <anon_prefix> || "ffff"(4) || curve25519_pub
// hex(64) || checksum hex(8), checksum = SHA3-256("AUR-ANON-v1" || pub)[0..4).
std::string encode_anon_address(const Bytes& curve25519_pub, const std::string& network_prefix);
bool decode_anon_address(const std::string& address, const std::string& network_prefix,
                         Bytes& out_curve25519_pub);

// Curve25519 keys converted from an Ed25519Legacy wallet key. False for
// other algorithms or malformed key material.
bool wallet_curve25519_pubkey(const WalletKey& wallet, Bytes& out_pub32);
bool wallet_curve25519_secretkey(const WalletKey& wallet, Bytes& out_sk32);

// Builds a v2 anonymous locking script paying a fresh one-time key to
// the holder of curve25519_pub32 (the recipient's anon address key).
// Empty on failure. The one-time seed exists only inside the sealed
// payload — the sender cannot spend this output afterwards.
Bytes make_anon_payment_script(const Bytes& recipient_curve25519_pub32);

// F83: builds a v3 confidential locking script: fresh one-time key +
// Pedersen value commitment + range proof, with (seed || value ||
// blinding) sealed to the recipient. The output's plaintext value is
// 0 on chain. If blinding_out is non-null it receives the output
// blinding (the sender needs it for the tx excess computation).
Bytes make_ct_payment_script(const Bytes& recipient_curve25519_pub32, uint64_t value,
                             Bytes* blinding_out = nullptr);

// An anonymous coin owned by `wallet`, with its one-time seed recovered.
struct AnonCoin {
    OutPoint prev;
    Coin coin;
    Bytes one_time_seed;       // 32 bytes
    Bytes one_time_public_key; // 32 bytes
    // F83 confidential fields (confidential==false for v2 coins, whose
    // value is the public coin.value and blinding is empty/zero).
    bool confidential = false;
    uint64_t ct_value = 0;
    Bytes blinding; // 32 bytes when confidential
    // F84 ring fields (v4 coins only): secp256k1 ring secret derived
    // from the one-time seed, and the coin's ring public key.
    bool ring = false;
    Bytes ring_secret;
    Bytes ring_pubkey;
};

// Scans a UTXO view for v2 anonymous outputs this wallet owns (sealed
// box opens with the wallet's converted curve25519 secret and the
// derived one-time pubkey matches the script commitment). Empty for
// non-Ed25519 wallets. Cost is one sealed-box open per v2 output.
std::vector<AnonCoin> scan_anon_coins(const CoinsView& utxo, const WalletKey& wallet);

// Ed25519 keypair from a 32-byte seed (one-time spend signing).
KeyPair keypair_from_ed25519_seed(const Bytes& seed32);

} // namespace aurelia
