#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <string>

#include "util/bytes.h"

namespace aurelia {

using Target = std::array<uint8_t, 64>; // big-endian 512-bit PoW target

inline Target max_target() {
    Target t{};
    t.fill(0xff);
    return t;
}

inline bool target_is_zero(const Target& t) { return t == Target{}; }

// memcmp order equals numeric order for fixed-width big-endian targets.
inline int compare_target_hash(const Hash512& hash, const Target& target) {
    return std::memcmp(hash.data(), target.data(), target.size());
}
inline bool hash_meets_target(const Hash512& hash, const Target& target) {
    return compare_target_hash(hash, target) <= 0;
}

// Wire/address identity constants per network. The mainnet values are the
// long-standing launched identity and must never change. Testnet values are
// PROPOSED (owner approval pending, see docs/PUBLIC_TESTNET_PARAMETERS.md)
// and exist so the separation machinery can be built and tested; they are
// not a launched network. Regtest values are internal-only.
constexpr uint32_t kMainnetMagic = 0x31525541u;  // "AUR1" little-endian on wire
constexpr uint32_t kTestnetMagicProposed = 0x54525541u; // "AURT" (PROPOSED)
constexpr uint32_t kRegtestMagic = 0x32474552u;  // "REG2" little-endian on wire

struct ConsensusParams {
    uint32_t chain_id = 1;
    // --- Network identity (F50 separation). Defaults preserve the original
    // mainnet identity; each factory below sets every field explicitly. ---
    std::string network_name = "mainnet"; // "mainnet" | "testnet" | "regtest"
    uint32_t network_magic = kMainnetMagic;
    std::string address_prefix = "aur1"; // 4 chars, embedded in wallet addresses
    uint64_t genesis_timestamp = 1735689600ULL; // 2025-01-01T00:00:00Z
    uint16_t default_p2p_port = 0; // 0 = no built-in default (explicit port required)
    uint16_t default_rpc_port = 0;
    std::string default_data_dir; // per-network default storage dir name (proposed)
    bool is_test_network = false; // testnet/regtest: true; mainnet: false
    uint64_t total_supply_units = 5000000000000000ULL; // 50,000,000 AUR * 1e8
    // F68 decision (owner-authorized autonomous iteration): emission over
    // 6,575,000 blocks at 480 s spacing ≈ 100 years. The previous
    // 52,596,000 at 600 s was ~1000 years (52,596,000 is the minute count
    // of a century — a likely unit slip). Total supply unchanged.
    uint64_t emission_blocks = 6575000ULL;
    // F68 decision: 480 s block interval (not Bitcoin's 600 s) — see
    // docs/F68_BEYOND_BITCOIN_REPORT.md §4 for the tradeoff analysis.
    uint64_t block_interval_seconds = 480;
    uint32_t difficulty_interval_blocks = 2016;
    uint32_t mtp_blocks = 11;
    uint64_t max_future_block_time_seconds = 2 * 60 * 60;
    uint32_t coinbase_maturity_blocks = 100;
    Target pow_limit{};
    Target initial_target{};
    Target min_target{}; // zero means "no extra floor beyond pow_limit"
    bool allow_legacy_signatures = false;
    // F69: witness-discounted weight units (4*stripped + witness), the
    // SegWit formula with a 16 MiWU ceiling. Pre-F69 this field counted
    // raw serialized bytes against 4 MiB, which priced a 3.3 KB ML-DSA
    // signature at full block space and capped blocks at ~780 typical
    // spends. At 16 MiWU a block carries ~2,900 typical spends; the
    // serialized-size invariant (serialized <= weight) bounds any block
    // on the wire to the same 16 MiB class. Changed pre-genesis only.
    size_t max_block_weight = 16 * 1024 * 1024;
    size_t max_tx_size = 1 << 20;
};

const ConsensusParams& mainnet_params();
const ConsensusParams& testnet_params();
const ConsensusParams& regtest_params();
// Returns the parameter set for a known chain_id, or nullptr for an unknown
// one. Unknown chain IDs must be rejected by callers — never silently mapped
// to another network's parameters (in particular not to mainnet).
const ConsensusParams* select_params(uint32_t chain_id);
// Resolves a network NAME ("mainnet"|"testnet"|"regtest") to its parameter
// set, or nullptr for an unknown name. Never falls back to another network.
const ConsensusParams* params_by_network_name(const std::string& name);

Target target_from_hex(const std::string& hex);
std::string target_to_hex(const Target& target);

} // namespace aurelia
