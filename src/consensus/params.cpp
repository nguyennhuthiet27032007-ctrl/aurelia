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
    // ~2^480 target => roughly 2^32 average PoW attempts for mainnet genesis.
    p.pow_limit = target_with_prefix_zero_bytes(4, 0xff);
    p.initial_target = p.pow_limit;
    // Bound maximum difficulty to ~2^64 expected work per block so repeated fast
    // retargets cannot clamp the target to an impossible value.
    p.min_target = biguint_to_target(target_to_biguint(p.pow_limit) / BigUInt(1ULL << 32));
    p.allow_legacy_signatures = false;
    return p;
}

static ConsensusParams make_regtest() {
    ConsensusParams p;
    p.chain_id = 2;
    // Regtest keeps PoW structurally valid but uses the maximum target so unit
    // tests do not depend on wall-clock mining.
    p.pow_limit = max_target();
    p.initial_target = max_target();
    p.min_target = Target{};
    p.allow_legacy_signatures = true;
    return p;
}

static const ConsensusParams kMainnet = make_mainnet();
static const ConsensusParams kRegtest = make_regtest();

const ConsensusParams& mainnet_params() { return kMainnet; }
const ConsensusParams& regtest_params() { return kRegtest; }

const ConsensusParams* select_params(uint32_t chain_id) {
    if (chain_id == mainnet_params().chain_id) return &mainnet_params();
    if (chain_id == regtest_params().chain_id) return &regtest_params();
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
