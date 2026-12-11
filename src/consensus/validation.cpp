#include "consensus/validation.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <limits>
#include <optional>
#include <set>
#include <thread>
#include <vector>

#include "consensus/biguint.h"
#include "consensus/chainwork.h"
#include "consensus/subsidy.h"
#include "crypto/hash.h"
#include "crypto/signature.h"
#include "script/script.h"

namespace aurelia {

static bool check_tx_basic(const Transaction& tx, std::string& err) {
    // v1 transactions only. lock_time is reserved in v1 and must be zero until
    // a later consensus version defines its semantics; accepting arbitrary
    // values here would let implementations diverge on validity.
    if (tx.version != kTxVersion1) {
        err = "unsupported transaction version";
        return false;
    }
    if (tx.lock_time != 0) {
        err = "nonzero lock_time is reserved in transaction version 1";
        return false;
    }
    if (tx.inputs.empty() || tx.outputs.empty()) {
        err = "transaction must have at least one input and one output";
        return false;
    }
    if (tx.inputs.size() > kMaxTxInputs || tx.outputs.size() > kMaxTxOutputs) {
        err = "transaction input/output count exceeds policy limit";
        return false;
    }
    for (const auto& in : tx.inputs) {
        if (in.previous.is_null()) {
            err = "non-coinbase input cannot be null";
            return false;
        }
    }
    return true;
}

Bytes sighash_preimage(const ConsensusParams& params, const Transaction& tx, size_t input_index,
                       const Coin& spent_coin, uint8_t sig_hash_type) {
    (void)params;
    Writer w;
    w.bytes("AUR-SIGHASH-ALL-v1", 18);
    Bytes no_witness = tx.serialize_no_witness();
    w.bytes(no_witness);
    w.u32(static_cast<uint32_t>(input_index));
    w.u64(spent_coin.value);
    w.compact_size(spent_coin.locking_script.size());
    w.bytes(spent_coin.locking_script);
    w.u8(sig_hash_type);
    return w.take();
}

Hash512 sighash_digest(const ConsensusParams& params, const Transaction& tx, size_t input_index,
                       const Coin& spent_coin, uint8_t sig_hash_type) {
    Bytes preimage = sighash_preimage(params, tx, input_index, spent_coin, sig_hash_type);
    return sha3_512(preimage);
}

// F69 aggregate sighash (see transaction.h). The preimage binds: the full
// no-witness transaction (version, chain_id, every outpoint+sequence,
// every output, lock_time), the input count, and per input the spent
// coin's value and locking script. One signature by the common key thus
// authorizes exactly this coin set paying exactly these outputs — it
// cannot be replayed onto a subset/superset or different outputs.
Bytes aggregate_sighash_preimage(const Transaction& tx, const std::vector<const Coin*>& coins) {
    Writer w;
    w.bytes("AUR-SIGHASH-AGG-v1", 18);
    w.bytes(tx.serialize_no_witness());
    w.u32(static_cast<uint32_t>(tx.inputs.size()));
    for (const Coin* coin : coins) {
        w.u64(coin->value);
        w.compact_size(coin->locking_script.size());
        w.bytes(coin->locking_script);
    }
    return w.take();
}

Hash512 aggregate_sighash_digest(const Transaction& tx, const std::vector<const Coin*>& coins) {
    return sha3_512(aggregate_sighash_preimage(tx, coins));
}

bool is_aggregate_spend(const Transaction& tx) {
    return !tx.inputs.empty() && tx.inputs[0].sig_hash_type == kSigHashAggregate;
}

// F70: `resolved_pubkey` is the public key to verify against — either the
// one carried in witness, or the branch-revealed key when witness omits
// it. `allow_omission` only selects the error for a missing key.
static bool verify_input_signature(const ConsensusParams& params, const Transaction& tx,
                                   size_t input_index, const Coin& spent_coin,
                                   const Bytes& resolved_pubkey, bool allow_omission,
                                   std::string& err) {
    const TxInput& in = tx.inputs[input_index];
    ParsedLockingScript script;
    if (!parse_p2sig_locking_script(spent_coin.locking_script, script)) {
        err = "unsupported locking script";
        return false;
    }
    if (in.sig_algorithm != script.algorithm) {
        err = "signature algorithm does not match locking script";
        return false;
    }
    if (in.sig_algorithm == SignatureAlgorithm::kEd25519Legacy && !params.allow_legacy_signatures) {
        err = "legacy signature algorithm is disabled by consensus params";
        return false;
    }
    if (in.sig_hash_type == kSigHashAggregate) {
        err = "aggregate sighash is only valid as an aggregate spend";
        return false;
    }
    if (in.sig_hash_type != kSigHashAll) {
        err = "unsupported sighash type";
        return false;
    }
    if (!signature_algorithm_supported(in.sig_algorithm)) {
        err = std::string("signature algorithm not supported: ") + signature_algorithm_name(in.sig_algorithm);
        return false;
    }
    if (resolved_pubkey.empty()) {
        err = allow_omission ? "public key not revealed on chain"
                             : "missing public key or signature";
        return false;
    }
    if (in.signature.empty()) {
        err = "missing public key or signature";
        return false;
    }
    if (!locking_script_matches_key(spent_coin.locking_script, in.sig_algorithm, resolved_pubkey)) {
        err = "public key does not match locking script commitment";
        return false;
    }
    Hash512 digest = sighash_digest(params, tx, input_index, spent_coin, in.sig_hash_type);
    Bytes digest_bytes(digest.begin(), digest.end());
    if (!signature_verify(in.sig_algorithm, resolved_pubkey, digest_bytes, in.signature)) {
        err = "signature verification failed";
        return false;
    }
    return true;
}

// F70 pubkey resolution against the working revealed-key set: witness
// pubkey wins; otherwise the branch-revealed key for this coin's
// commitment. Empty result means "nowhere to get a key from".
static Bytes resolve_input_pubkey(const TxInput& in, const Coin& coin, const RevealedKeys& work) {
    if (!in.public_key.empty()) return in.public_key;
    ParsedLockingScript parsed;
    if (!parse_p2sig_locking_script(coin.locking_script, parsed)) return {};
    auto it = work.find(parsed.commitment);
    return it == work.end() ? Bytes{} : it->second;
}

static void record_reveal(RevealedKeys& work, const Coin& coin, const Bytes& pubkey) {
    if (pubkey.empty()) return;
    ParsedLockingScript parsed;
    if (!parse_p2sig_locking_script(coin.locking_script, parsed)) return;
    work.emplace(parsed.commitment, pubkey); // first reveal wins
}

namespace {

// Per-transaction signature pre-verification results (F52 parallel path).
// ok[j]/errs[j] correspond to input j, computed by verify_input_signature
// against the exact coin the sequential phase will resolve for that input.
struct PreverifiedSigs {
    std::vector<char> ok;
    std::vector<std::string> errs;
};

// Read-through UTXO overlay (F54): reads resolve overlay writes first, then
// the immutable parent view; spends/adds stay in a small changes map. This
// avoids copying the entire UTXO set per validated block (the dominant cost
// at large sets). Map nodes are stable, so Coin* from get() stays valid
// while the overlay lives.
struct OverlayView {
    const CoinsView* base;
    std::map<OutPoint, std::optional<Coin>> changes;
    const Coin* get(const OutPoint& op) const {
        const auto it = changes.find(op);
        if (it != changes.end()) return it->second ? &it->second.value() : nullptr;
        return base->get(op);
    }
    void spend(const OutPoint& op) { changes[op] = std::nullopt; }
    void add(const OutPoint& op, const Coin& coin) { changes[op] = coin; }
};

void apply_tx_overlay(OverlayView& view, const Transaction& tx, uint32_t height, bool coinbase) {
    const Hash256 txid = tx.txid();
    if (!coinbase) {
        for (const auto& in : tx.inputs) view.spend(in.previous);
    }
    for (size_t i = 0; i < tx.outputs.size(); ++i) {
        Coin coin;
        coin.value = tx.outputs[i].value;
        coin.locking_script = tx.outputs[i].locking_script;
        coin.height = height;
        coin.coinbase = coinbase;
        view.add(OutPoint{txid, static_cast<uint32_t>(i)}, coin);
    }
}

template <typename View>
bool validate_transaction_impl(const ConsensusParams& params, const Transaction& tx,
                               const View& view, uint32_t spend_height, std::string& err,
                               const PreverifiedSigs* pre, RevealedKeys* work,
                               bool allow_omission);

// F69 aggregate-spend validation: basic/chain/dup-input checks have
// already passed in validate_transaction_impl. Resolves every input's
// coin, requires all spent coins to carry the byte-identical locking
// script, and verifies input 0's single signature against the aggregate
// digest covering the whole transaction and every spent coin.
template <typename View>
bool validate_aggregate_impl(const ConsensusParams& params, const Transaction& tx,
                             const View& view, uint32_t spend_height, std::string& err,
                             RevealedKeys* work, bool allow_omission) {
    if (tx.inputs.size() < 2) {
        err = "aggregate sighash requires at least two inputs";
        return false;
    }
    const TxInput& in0 = tx.inputs[0];
    if (!signature_algorithm_supported(in0.sig_algorithm)) {
        err = std::string("signature algorithm not supported: ") +
              signature_algorithm_name(in0.sig_algorithm);
        return false;
    }
    if (in0.sig_algorithm == SignatureAlgorithm::kEd25519Legacy &&
        !params.allow_legacy_signatures) {
        err = "legacy signature algorithm is disabled by consensus params";
        return false;
    }
    if (in0.signature.empty()) {
        err = "missing public key or signature";
        return false;
    }
    // in0.public_key may be empty under F70 omission; resolved below
    // once the spent coins (and their shared script) are known.
    for (size_t i = 1; i < tx.inputs.size(); ++i) {
        const TxInput& in = tx.inputs[i];
        if (in.sig_hash_type != kSigHashAggregate) {
            err = "aggregate spend has non-aggregate input";
            return false;
        }
        if (!in.signature.empty() || !in.public_key.empty()) {
            err = "aggregate witness must be empty beyond the first input";
            return false;
        }
        if (in.sig_algorithm != in0.sig_algorithm) {
            err = "aggregate input algorithm mismatch";
            return false;
        }
    }
    std::vector<const Coin*> coins;
    coins.reserve(tx.inputs.size());
    unsigned __int128 in_sum = 0;
    for (const auto& in : tx.inputs) {
        const Coin* coin = view.get(in.previous);
        if (!coin) {
            err = "input references missing UTXO";
            return false;
        }
        coins.push_back(coin);
        in_sum += coin->value;
    }
    for (size_t i = 1; i < coins.size(); ++i) {
        if (coins[i]->locking_script != coins[0]->locking_script) {
            err = "aggregate inputs spend different locking scripts";
            return false;
        }
    }
    const Bytes resolved0 = resolve_input_pubkey(in0, *coins[0], *work);
    if (resolved0.empty()) {
        err = allow_omission ? "public key not revealed on chain"
                             : "missing public key or signature";
        return false;
    }
    if (!locking_script_matches_key(coins[0]->locking_script, in0.sig_algorithm, resolved0)) {
        err = "public key does not match locking script commitment";
        return false;
    }
    Hash512 digest = aggregate_sighash_digest(tx, coins);
    Bytes digest_bytes(digest.begin(), digest.end());
    if (!signature_verify(in0.sig_algorithm, resolved0, digest_bytes, in0.signature)) {
        err = "signature verification failed";
        return false;
    }
    record_reveal(*work, *coins[0], resolved0);
    unsigned __int128 out_sum = 0;
    for (const auto& out : tx.outputs) {
        out_sum += out.value;
        if (out.locking_script.empty()) {
            err = "output has empty locking script";
            return false;
        }
        ParsedLockingScript parsed;
        if (!parse_p2sig_locking_script(out.locking_script, parsed)) {
            err = "output has unsupported locking script";
            return false;
        }
    }
    if (in_sum < out_sum) {
        err = "transaction outputs exceed inputs";
        return false;
    }
    if (in_sum - out_sum > std::numeric_limits<uint64_t>::max()) {
        err = "transaction fee overflow";
        return false;
    }
    for (const Coin* coin : coins) {
        if (coin->coinbase && (spend_height < coin->height ||
                               spend_height - coin->height < params.coinbase_maturity_blocks)) {
            err = "coinbase output is not mature";
            return false;
        }
    }
    return true;
}

// Worker count for parallel signature pre-verification. Env
// AURELIA_VALIDATE_THREADS=0 disables parallelism (sequential path);
// otherwise hardware_concurrency clamped to [1, 8].
unsigned validation_threads() {
    static const unsigned n = [] {
        if (const char* e = std::getenv("AURELIA_VALIDATE_THREADS")) {
            try {
                const long v = std::stol(e);
                if (v >= 0) return static_cast<unsigned>(std::min<long>(v, 64));
            } catch (...) {
            }
        }
        const unsigned hc = std::thread::hardware_concurrency();
        return hc == 0 ? 1u : std::min(hc, 8u);
    }();
    return n;
}

} // namespace

bool validate_transaction(const ConsensusParams& params, const Transaction& tx, const CoinsView& view,
                          uint32_t spend_height, std::string& err,
                          const RevealedKeys* revealed) {
    // Standalone validation works on a private copy of the branch index:
    // reveals from this (unconfirmed) tx never leak into the caller's set.
    RevealedKeys work = revealed ? *revealed : RevealedKeys{};
    return validate_transaction_impl(params, tx, view, spend_height, err, nullptr, &work,
                                     revealed != nullptr);
}

namespace {

template <typename View>
bool validate_transaction_impl(const ConsensusParams& params, const Transaction& tx,
                               const View& view, uint32_t spend_height, std::string& err,
                               const PreverifiedSigs* pre, RevealedKeys* work,
                               bool allow_omission) {
    if (!check_tx_basic(tx, err)) return false;
    if (tx.is_coinbase()) {
        err = "coinbase transaction is not valid here";
        return false;
    }
    if (tx.chain_id != params.chain_id) {
        err = "transaction chain_id mismatch";
        return false;
    }
    std::set<OutPoint> seen_inputs;
    for (const auto& in : tx.inputs) {
        if (!seen_inputs.insert(in.previous).second) {
            err = "transaction contains duplicate inputs";
            return false;
        }
    }
    if (is_aggregate_spend(tx)) {
        // Aggregate spends verify one signature in this dedicated path;
        // per-input pre-verified verdicts (if any) do not apply.
        return validate_aggregate_impl(params, tx, view, spend_height, err, work,
                                       allow_omission);
    }
    unsigned __int128 in_sum = 0;
    unsigned __int128 out_sum = 0;
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        const OutPoint& prev = tx.inputs[i].previous;
        const Coin* coin = view.get(prev);
        if (!coin) {
            err = "input references missing UTXO";
            return false;
        }
        in_sum += coin->value;
        if (pre && i < pre->ok.size()) {
            // Pre-verified in parallel against this exact coin; consume the
            // stored verdict (and its exact error) in sequential order.
            if (!pre->ok[i]) {
                err = pre->errs[i];
                return false;
            }
            // F70: keep the working revealed set evolving in sequential
            // order even on the pre-verified path.
            record_reveal(*work, *coin,
                          resolve_input_pubkey(tx.inputs[i], *coin, *work));
        } else {
            const Bytes resolved = resolve_input_pubkey(tx.inputs[i], *coin, *work);
            if (!verify_input_signature(params, tx, i, *coin, resolved, allow_omission, err)) {
                return false;
            }
            record_reveal(*work, *coin, resolved);
        }
    }
    for (const auto& out : tx.outputs) {
        out_sum += out.value;
        if (out.locking_script.empty()) {
            err = "output has empty locking script";
            return false;
        }
        ParsedLockingScript parsed;
        if (!parse_p2sig_locking_script(out.locking_script, parsed)) {
            err = "output has unsupported locking script";
            return false;
        }
    }
    if (in_sum < out_sum) {
        err = "transaction outputs exceed inputs";
        return false;
    }
    unsigned __int128 fee = in_sum - out_sum;
    if (fee > std::numeric_limits<uint64_t>::max()) {
        err = "transaction fee overflow";
        return false;
    }
    // Coinbase maturity is enforced when an input spends a coinbase coin.
    for (const auto& in : tx.inputs) {
        const Coin* coin = view.get(in.previous);
        if (coin && coin->coinbase) {
            if (spend_height < coin->height || spend_height - coin->height < params.coinbase_maturity_blocks) {
                err = "coinbase output is not mature";
                return false;
            }
        }
    }
    (void)fee;
    return true;
}

} // namespace

void apply_transaction(CoinsView& view, const Transaction& tx, uint32_t height) {
    Hash256 txid = tx.txid();
    for (const auto& in : tx.inputs) view.spend(in.previous);
    for (size_t i = 0; i < tx.outputs.size(); ++i) {
        Coin coin;
        coin.value = tx.outputs[i].value;
        coin.locking_script = tx.outputs[i].locking_script;
        coin.height = height;
        coin.coinbase = false;
        view.add(OutPoint{txid, static_cast<uint32_t>(i)}, coin);
    }
}

static bool validate_coinbase(const ConsensusParams& params, const Transaction& tx,
                              uint64_t subsidy, uint64_t fees, uint32_t height, std::string& err) {
    if (tx.version != kTxVersion1) {
        err = "unsupported coinbase transaction version";
        return false;
    }
    if (tx.lock_time != 0) {
        err = "nonzero lock_time is reserved in transaction version 1";
        return false;
    }
    if (tx.chain_id != params.chain_id) {
        err = "coinbase chain_id mismatch";
        return false;
    }
    if (!tx.is_coinbase()) {
        err = "first transaction is not coinbase";
        return false;
    }
    if (tx.inputs.size() != 1 || !tx.inputs[0].previous.is_null()) {
        err = "coinbase must have exactly one null input";
        return false;
    }
    if (tx.inputs[0].signature.size() > kMaxTxSize || tx.inputs[0].public_key.size() > kMaxTxSize) {
        err = "coinbase witness data exceeds limit";
        return false;
    }
    unsigned __int128 out_sum = 0;
    for (const auto& out : tx.outputs) {
        out_sum += out.value;
        if (out.locking_script.empty()) {
            err = "coinbase output has empty locking script";
            return false;
        }
        ParsedLockingScript parsed;
        if (!parse_p2sig_locking_script(out.locking_script, parsed)) {
            err = "coinbase output has unsupported locking script";
            return false;
        }
    }
    unsigned __int128 allowed = static_cast<unsigned __int128>(subsidy) + fees;
    if (out_sum > allowed) {
        err = "coinbase outputs exceed subsidy plus fees";
        return false;
    }
    (void)height;
    return true;
}

static void apply_coinbase(CoinsView& view, const Transaction& tx, uint32_t height) {
    Hash256 txid = tx.txid();
    for (size_t i = 0; i < tx.outputs.size(); ++i) {
        Coin coin;
        coin.value = tx.outputs[i].value;
        coin.locking_script = tx.outputs[i].locking_script;
        coin.height = height;
        coin.coinbase = true;
        view.add(OutPoint{txid, static_cast<uint32_t>(i)}, coin);
    }
}

bool validate_block(const ConsensusParams& params, const Block& block, const CoinsView& parent_view,
                    uint32_t height, uint64_t median_time_past, uint64_t now, std::string& err,
                    CoinsView* post_view, const RevealedKeys* parent_revealed,
                    RevealedKeys* post_revealed) {
    if (!block.check_tx_count()) {
        err = "block tx_count mismatch";
        return false;
    }
    if (block.transactions.empty()) {
        err = "block has no transactions";
        return false;
    }
    if (block.header.version != kBlockVersion1) {
        err = "unsupported block version";
        return false;
    }
    if (target_is_zero(block.header.target)) {
        err = "block target is zero";
        return false;
    }
    BigUInt target = target_to_biguint(block.header.target);
    if (target > target_to_biguint(params.pow_limit)) {
        err = "block target exceeds pow_limit";
        return false;
    }
    if (!hash_meets_target(block.header.hash(), block.header.target)) {
        err = "block hash does not meet target";
        return false;
    }
    if (block.header.timestamp <= median_time_past) {
        err = "block timestamp is not greater than median time past";
        return false;
    }
    if (now != 0 && block.header.timestamp > now + params.max_future_block_time_seconds) {
        err = "block timestamp is too far in the future";
        return false;
    }
    {
        // Single txid pass + single leaf-hashing pass for both the mutation
        // check and the root (previously: txids computed twice and leaves
        // hashed twice). merkle_root_checked is exactly equivalent to
        // (merkle_is_mutated && merkle_root) — see primitives/merkle.cpp.
        std::vector<Hash256> txids;
        txids.reserve(block.transactions.size());
        for (const auto& tx : block.transactions) txids.push_back(tx.txid());
        Hash512 checked_root{};
        if (!merkle_root_checked(txids, checked_root)) {
            err = "mutated merkle tree";
            return false;
        }
        if (!(checked_root == block.header.merkle_root)) {
            err = "merkle root mismatch";
            return false;
        }
    }

    // F69: block space is priced in witness-discounted weight units
    // (4*stripped + witness per tx), not raw serialized bytes.
    size_t total_weight = 0;
    for (const auto& tx : block.transactions) {
        total_weight += tx.weight();
        if (total_weight > params.max_block_weight) {
            err = "block weight exceeds policy limit";
            return false;
        }
    }

    if (!block.transactions.front().is_coinbase()) {
        err = "first transaction is not coinbase";
        return false;
    }
    for (size_t i = 1; i < block.transactions.size(); ++i) {
        if (block.transactions[i].is_coinbase()) {
            err = "block contains multiple coinbase transactions";
            return false;
        }
    }

    OverlayView work{&parent_view, {}};
    // F70 working revealed-key set: starts from the parent branch index
    // and evolves input-by-input in sequential tx order. Omission is
    // only honored when the caller supplied a branch index.
    RevealedKeys revealed_work = parent_revealed ? *parent_revealed : RevealedKeys{};
    const bool allow_omission = parent_revealed != nullptr;
    unsigned __int128 fees128 = 0;

    // Parallel signature pre-verification (F52). Validity semantics are
    // unchanged: phase A resolves each input's coin by replaying the exact
    // sequential UTXO evolution on a scratch view; phase B verifies input
    // signatures against those coins on worker threads (pure functions of
    // tx+coin, results stored per input index); phase C below runs the
    // original sequential validation in tx order, consuming pre-verified
    // verdicts at the same points (and with the same errors) as before.
    // Applying transactions and all state transitions stay sequential.
    std::vector<PreverifiedSigs> pre_sigs;
    const size_t spend_txs = block.transactions.size() - 1;
    const unsigned workers = validation_threads();
    if (workers > 1 && spend_txs >= 8) {
        struct ResolvedTx {
            std::vector<std::optional<Coin>> coins;
            std::vector<Bytes> pubkeys; // F70-resolved public key per input
        };
        std::vector<ResolvedTx> resolved(spend_txs);
        {
            OverlayView scratch{&parent_view, {}};
            // F70: phase A replays the sequential revealed-set evolution
            // (parent index + earlier inputs in block order) so workers
            // verify against exactly the key the sequential phase would
            // resolve. Reveals are recorded even for inputs whose
            // signature later fails — such verdicts are never consumed
            // because the sequential phase stops at the failing input.
            RevealedKeys work_a = revealed_work;
            auto apply_overlay = [&](const Transaction& tx, uint32_t h) {
                apply_tx_overlay(scratch, tx, h, false);
            };
            for (size_t i = 0; i < spend_txs; ++i) {
                const Transaction& tx = block.transactions[i + 1];
                resolved[i].coins.resize(tx.inputs.size());
                resolved[i].pubkeys.resize(tx.inputs.size());
                for (size_t j = 0; j < tx.inputs.size(); ++j) {
                    if (const Coin* c = scratch.get(tx.inputs[j].previous)) {
                        resolved[i].coins[j] = *c;
                        resolved[i].pubkeys[j] =
                            resolve_input_pubkey(tx.inputs[j], *c, work_a);
                        record_reveal(work_a, *c, resolved[i].pubkeys[j]);
                    }
                }
                apply_overlay(tx, height);
            }
        }
        pre_sigs.resize(spend_txs);
        std::atomic<size_t> next{0};
        const unsigned nworkers = static_cast<unsigned>(std::min<size_t>(workers, spend_txs));
        std::vector<std::thread> pool;
        pool.reserve(nworkers);
        for (unsigned w = 0; w < nworkers; ++w) {
            pool.emplace_back([&] {
                for (;;) {
                    const size_t idx = next.fetch_add(1, std::memory_order_relaxed);
                    if (idx >= spend_txs) break;
                    const Transaction& tx = block.transactions[idx + 1];
                    PreverifiedSigs ps;
                    ps.ok.assign(tx.inputs.size(), char{1});
                    ps.errs.resize(tx.inputs.size());
                    if (is_aggregate_spend(tx)) {
                        // Verified once, in the sequential aggregate path.
                        pre_sigs[idx] = std::move(ps);
                        continue;
                    }
                    for (size_t j = 0; j < tx.inputs.size(); ++j) {
                        const auto& coin = resolved[idx].coins[j];
                        if (!coin) continue; // sequential phase reports missing UTXO
                        ps.ok[j] = verify_input_signature(params, tx, j, *coin,
                                                          resolved[idx].pubkeys[j],
                                                          allow_omission, ps.errs[j])
                                       ? char{1}
                                       : char{0};
                    }
                    pre_sigs[idx] = std::move(ps);
                }
            });
        }
        for (auto& th : pool) th.join();
    }

    for (size_t tx_index = 1; tx_index < block.transactions.size(); ++tx_index) {
        const Transaction& tx = block.transactions[tx_index];
        const PreverifiedSigs* pre =
            pre_sigs.empty() ? nullptr : &pre_sigs[tx_index - 1];
        if (!validate_transaction_impl(params, tx, work, height, err, pre, &revealed_work,
                                       allow_omission)) {
            return false;
        }
        // fee = inputs - outputs; recompute cheaply from the view before applying.
        unsigned __int128 in_sum = 0;
        unsigned __int128 out_sum = 0;
        for (const auto& in : tx.inputs) {
            const Coin* coin = work.get(in.previous);
            if (coin) in_sum += coin->value;
        }
        for (const auto& out : tx.outputs) out_sum += out.value;
        if (in_sum >= out_sum) fees128 += in_sum - out_sum;
        apply_tx_overlay(work, tx, height, false);
    }

    if (fees128 > std::numeric_limits<uint64_t>::max()) {
        err = "block fee overflow";
        return false;
    }
    uint64_t fees = static_cast<uint64_t>(fees128);
    const Transaction& coinbase = block.transactions.front();
    uint64_t subsidy = subsidy_at_height(params, height);
    if (!validate_coinbase(params, coinbase, subsidy, fees, height, err)) return false;
    apply_tx_overlay(work, coinbase, height, true);

    if (post_view) {
        // Materialize only on request: copy parent once and fold the small
        // overlay diff in. Callers that apply the block themselves (the
        // straight-extension fast path in ChainState) pass nullptr and pay
        // no copy at all.
        *post_view = parent_view;
        for (const auto& [op, change] : work.changes) {
            if (change) {
                post_view->add(op, *change);
            } else {
                post_view->spend(op);
            }
        }
    }
    if (post_revealed) *post_revealed = revealed_work;
    return true;
}

} // namespace aurelia
