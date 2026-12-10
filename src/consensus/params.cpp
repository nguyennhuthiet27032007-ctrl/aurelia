#include "consensus/params.h"

#include "consensus/biguint.h"
#include "consensus/chainwork.h"

namespace aurelia {

static Target target_with_prefix_zero_bytes(size_t zero_bytes, uint8_t fill = 0xff) {
    Target t{};
    t.fill(fill);
    for (size_t i = 0; i < zero_bytes && i < t.size(); ++i) t[i] = 0;
    return t;
}

static ConsensusParams make_mainnet() {
    ConsensusParams p;
    p.chain_id = 1;
    p.network_name = "mainnet";
    p.network_magic = kMainnetMagic;
    p.address_prefix = "aur1";
    p.genesis_timestamp = 1735689600ULL;
    p.default_p2p_port = 29331; // PROPOSED default (not yet an activated listener default)
    p.default_rpc_port = 29332; // PROPOSED
    p.default_data_dir = "mainnet";
    p.is_test_network = false;
    // ~2^480 target => roughly 2^32 average PoW attempts for mainnet genesis.
    p.pow_limit = target_with_prefix_zero_bytes(4, 0xff);
    p.initial_target = p.pow_limit;
    // Bound maximum difficulty to ~2^64 expected work per block so repeated fast
    // retargets cannot clamp the target to an impossible value.
    p.min_target = biguint_to_target(target_to_biguint(p.pow_limit) / BigUInt(1ULL << 32));
    p.allow_legacy_signatures = false;
    return p;
}

static ConsensusParams make_testnet() {
    // PROPOSED public-testnet parameters (owner approval pending; see
    // docs/PUBLIC_TESTNET_PARAMETERS.md). The machinery (magic/prefix/
    // genesis/storage separation) is real and tested in isolation, but no
    // official testnet genesis has been created or frozen from these values.
    ConsensusParams p;
    p.chain_id = 3;
    p.network_name = "testnet";
    p.network_magic = kTestnetMagicProposed;
    p.address_prefix = "aut1"; // PROPOSED
    p.genesis_timestamp = 1767225600ULL; // 2026-01-01T00:00:00Z (PROPOSED)
    p.default_p2p_port = 19331; // PROPOSED
    p.default_rpc_port = 19332; // PROPOSED
    p.default_data_dir = "testnet";
    p.is_test_network = true;
    // ~2^496 target => roughly 2^16 average PoW attempts (CPU-mineable testnet).
    p.pow_limit = target_with_prefix_zero_bytes(2, 0xff);
    p.initial_target = p.pow_limit;
    p.min_target = biguint_to_target(target_to_biguint(p.pow_limit) / BigUInt(1ULL << 32));
    p.allow_legacy_signatures = false;
    return p;
}

static ConsensusParams make_regtest() {
    ConsensusParams p;
    p.chain_id = 2;
    p.network_name = "regtest";
    p.network_magic = kRegtestMagic;
    p.address_prefix = "aur1";
    p.genesis_timestamp = 1735689600ULL;
    p.default_p2p_port = 19444;
    p.default_rpc_port = 19443;
    p.default_data_dir = "regtest";
    p.is_test_network = true;
    // Regtest keeps PoW structurally valid but uses the maximum target so unit
    // tests do not depend on wall-clock mining.
    p.pow_limit = max_target();
    p.initial_target = max_target();
    p.min_target = Target{};
    p.allow_legacy_signatures = true;
    return p;
}

static const ConsensusParams kMainnet = make_mainnet();
static const ConsensusParams kTestnet = make_testnet();
static const ConsensusParams kRegtest = make_regtest();

const ConsensusParams& mainnet_params() { return kMainnet; }
const ConsensusParams& testnet_params() { return kTestnet; }
const ConsensusParams& regtest_params() { return kRegtest; }

const ConsensusParams* select_params(uint32_t chain_id) {
    if (chain_id == mainnet_params().chain_id) return &mainnet_params();
    if (chain_id == testnet_params().chain_id) return &testnet_params();
    if (chain_id == regtest_params().chain_id) return &regtest_params();
    return nullptr;
}

const ConsensusParams* params_by_network_name(const std::string& name) {
    if (name == mainnet_params().network_name) return &mainnet_params();
    if (name == testnet_params().network_name) return &testnet_params();
    if (name == regtest_params().network_name) return &regtest_params();
    return nullptr;
}

Target target_from_hex(const std::string& hex) {
    Target t{};
    Bytes decoded = hex_decode(hex);
    if (decoded.size() != t.size()) return t;
    std::copy(decoded.begin(), decoded.end(), t.begin());
    return t;
}

std::string target_to_hex(const Target& target) { return hex_encode(target.data(), target.size()); }

} // namespace aurelia
