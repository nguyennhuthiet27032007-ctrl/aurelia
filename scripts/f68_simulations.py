#!/usr/bin/env python3
"""F68 simulations: block-interval, difficulty algorithms, mining economics.

These are MODELS with stated assumptions (not live-network measurements).
Measured inputs: SHA3-512 rate 893,147 H/s single-core (bench_mining.cpp,
this host). Outputs JSON + tables. Deterministic (seeded PRNG where used).

  python3 scripts/f68_simulations.py [--out artifacts/adversarial/f68]
"""
import argparse
import json
import math
import os

S_UNITS = 5_000_000_000_000_000  # 50M AUR * 1e8
N_EMISSION = 52_596_000
DIFF_INTERVAL = 2016
MEASURED_H_PER_CORE = 893_147  # hashes/sec, bench_mining.cpp (this host)
WATTS_PER_CORE = 65.0          # stated assumption for economics scenarios


# ---------------- block interval model ----------------
def interval_model():
    rows = []
    for T in (300, 480, 600, 720, 900, 1200):
        emission_years = N_EMISSION * T / (365.25 * 86400)
        retarget_days = DIFF_INTERVAL * T / 86400
        forks = {d: 1 - math.exp(-d / T) for d in (0.5, 2.0, 10.0)}
        rows.append({
            "interval_s": T,
            "emission_duration_years": round(emission_years, 1),
            "retarget_span_days": round(retarget_days, 2),
            "confirm_1block_min": T / 60,
            "confirm_6blocks_min": 6 * T / 60,
            "fork_prob_prop0.5s_pct": round(100 * forks[0.5], 3),
            "fork_prob_prop2s_pct": round(100 * forks[2.0], 3),
            "fork_prob_prop10s_pct": round(100 * forks[10.0], 3),
            "blocks_per_day": 86400 // T,
            "bandwidth_100KB_blocks_MB_day": round((86400 // T) * 100 * 1024 / 1e6, 1),
        })
    return rows


# ---------------- difficulty algorithms ----------------
def simulate_difficulty(kind, T, trace, halflife_blocks=96):
    """Block-step simulation. Difficulty D = pow_limit/target (>=1).
    Expected interval = T * D / hashrate_factor. Deterministic fluid model
    (no Poisson noise): each block advances time by its expected interval.
    Recovery = first block after the shock segment starts where the
    trailing 100-block mean interval is within +-10% of T."""
    pow_log = 480.0  # log2(pow_limit) for mainnet-like params (difficulty floor)
    REF_LOG = pow_log - 8.0  # genesis difficulty: interval == T at hashrate factor 1.0
    log_target = REF_LOG
    anchor_log = log_target
    anchor_t = 0.0
    anchor_h = 0
    t = 0.0
    h = 0
    last_t = 0.0
    intervals = []
    window = []
    segs = []
    acc = 0.0
    for dur, f in trace:
        segs.append((acc, acc + dur, f))
        acc += dur
    total = acc

    def factor_at(tt):
        for a, b, f in segs:
            if a <= tt < b:
                return f
        return segs[-1][2]

    shock_start_block = None
    recovery_block = None
    deviated = False
    peak_ratio = 0.0
    while t < total and h < 300000:
        f = factor_at(t)
        D = 2 ** (REF_LOG - log_target)
        dt = T * D / f
        t += dt
        h += 1
        solvetime = t - last_t
        last_t = t
        intervals.append(solvetime)
        peak_ratio = max(peak_ratio, solvetime / T)
        if shock_start_block is None and len(trace) > 1 and t >= trace[0][0]:
            shock_start_block = h
        if kind == "aur-diff-1":
            if h % DIFF_INTERVAL == 0 and h >= DIFF_INTERVAL:
                span = DIFF_INTERVAL * T
                observed = min(max(t - anchor_t, span / 4), span * 4)
                log_target = anchor_log + math.log2(observed / span)
                log_target = min(max(log_target, pow_log - 32), pow_log)
                anchor_t, anchor_h, anchor_log = t, h, log_target
        elif kind == "asert":
            halflife_s = halflife_blocks * T
            expected = (h - anchor_h) * T
            actual = t - anchor_t
            # Exponential anchor controller: one bit easier per halflife of
            # cumulative slippage (ASERT-style, anchor = genesis/epoch start
            # refreshed only via the anchor values captured at h==0 here;
            # sliding anchor every 2016 blocks to bound memory of shock).
            log_target = anchor_log + (actual - expected) / halflife_s * 1.0
            log_target = min(max(log_target, pow_log - 32), pow_log)
            if h % DIFF_INTERVAL == 0:
                anchor_t, anchor_h, anchor_log = t, h, log_target
        elif kind == "lwma":
            window.append(solvetime)
            if len(window) > 90:
                window = window[-90:]
            if len(window) >= 20:
                num = sum(min(max(st, T / 6), 6 * T) * (i + 1) for i, st in enumerate(window))
                den = sum(range(1, len(window) + 1))
                avg = num / den
                log_target = log_target + math.log2(avg / T)
                log_target = min(max(log_target, pow_log - 32), pow_log)
        if recovery_block is None and shock_start_block is not None and len(intervals) >= 100:
            avg100 = sum(intervals[-100:]) / 100
            # Recovery only counts after the trailing average has actually
            # been pushed OUTSIDE the +-10% band by the shock (otherwise
            # the pristine pre-shock window reports instant recovery).
            if abs(avg100 / T - 1.0) >= 0.10:
                deviated = True
            elif deviated and abs(avg100 / T - 1.0) < 0.10:
                recovery_block = h - shock_start_block
    return {"blocks_simulated": h,
            "peak_interval_ratio": round(peak_ratio, 2),
            "recovery_blocks_after_shock": recovery_block,
            "shock_start_block": shock_start_block}


def difficulty_model():
    T = 600
    scenarios = {
        "hashrate_-50%_from_day30": [(30 * 86400, 1.0), (90 * 86400, 0.5)],
        "hashrate_+300%_from_day30": [(30 * 86400, 1.0), (90 * 86400, 4.0)],
        "oscillation_+-50%_every_1000_blocks": [(1000 * T, 1.5 if i % 2 == 0 else 0.5) for i in range(12)],
    }
    out = {}
    for name, trace in scenarios.items():
        out[name] = {kind: simulate_difficulty(kind, T, trace)
                     for kind in ("aur-diff-1", "asert", "lwma")}
    out["asert_halflife_sweep_-50pct"] = {
        str(hl): simulate_difficulty("asert", T, scenarios["hashrate_-50%_from_day30"], halflife_blocks=hl)
        for hl in (48, 96, 192, 384)
    }
    out["timestamp_manipulation_bound"] = {
        "aur-diff-1": "observed clamped to [span/4, 4*span] => <=4x target shift per 2016-block boundary; MTP+future rules bound forged timestamps",
        "asert": "per-block exponential toward anchor schedule; forged timestamps shift target gradually within MTP/future bounds",
        "lwma": "solvetime clamped [T/6, 6T] per block in window average; gradual drift possible, bounded by MTP",
    }
    return out


# ---------------- mining economics ----------------
def subsidy_at(h):
    S = S_UNITS
    N = N_EMISSION
    if h <= 0:
        return 0
    if h >= N:
        return 0 if h > N else S - (S * (N - 1) * (2 * N - (N - 1) + 1)) // (N * (N + 1))
    def C(x):
        if x <= 0:
            return 0
        if x >= N:
            return S
        return (S * x * (2 * N - x + 1)) // (N * (N + 1))
    return C(h) - C(h - 1)


def economics_model():
    rows = []
    hashes_per_joule = MEASURED_H_PER_CORE / WATTS_PER_CORE
    for price in (0.01, 0.10, 1.0, 10.0):
        for elec in (0.03, 0.08, 0.20):
            # equilibrium hashrate: revenue/sec = cost/sec
            # revenue/sec at 600s spacing, year-1 subsidy:
            sub = subsidy_at(1000) / 1e8  # AUR per block
            rev_per_sec = sub * price / 600
            cost_per_hash_usd = (WATTS_PER_CORE / 3600 / 1000 * elec) / MEASURED_H_PER_CORE  # $/hash (kWh->W)
            # $/s per hash/s = elec $/kWh * W /1000 /3600 / (hash/s/W...) -> use per-core:
            cost_per_sec_per_core = WATTS_PER_CORE / 1000 * elec / 3600
            cores_eq = rev_per_sec / cost_per_sec_per_core if cost_per_sec_per_core else 0
            hash_eq = cores_eq * MEASURED_H_PER_CORE
            attack_1h_usd = hash_eq * 3600 * (cost_per_sec_per_core / MEASURED_H_PER_CORE)
            rows.append({
                "price_usd_per_aur": price, "electricity_usd_per_kwh": elec,
                "subsidy_aur_per_block_yr1": round(sub, 4),
                "equilibrium_hashrate_MHs": round(hash_eq / 1e6, 2),
                "equilibrium_cores": round(cores_eq),
                "attack_cost_1h_usd_at_equilibrium": round(attack_1h_usd),
                "annual_security_budget_usd": round(sub * price * (365.25 * 86400 / 600)),
            })
    phases = []
    for year in (1, 5, 10, 25, 50):
        h = int(year * 365.25 * 86400 / 600)
        phases.append({"year": year, "height_approx": h,
                       "subsidy_aur_per_block": round(subsidy_at(h) / 1e8, 6),
                       "cumulative_issued_pct": round(100 * sum(subsidy_at(x) for x in range(1, min(h, 200000) + 1)) / S_UNITS, 4) if h <= 200001 else None})
    return {"assumptions": {"measured_h_per_core": MEASURED_H_PER_CORE, "watts_per_core": WATTS_PER_CORE,
                            "note": "CPU-only measured rate; GPU NOT TESTED (no GPU miner exists); electricity/price are scenario inputs, not forecasts"},
            "scenarios": rows, "emission_phases_sampled": phases,
            "energy_per_genesis_block_kwh_mainnet": round((2**32) / MEASURED_H_PER_CORE / 3600 * WATTS_PER_CORE / 1000, 4)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="artifacts/adversarial/f68")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    result = {"block_interval": interval_model(),
              "difficulty": difficulty_model(),
              "economics": economics_model()}
    with open(os.path.join(args.out, "simulations.json"), "w") as fh:
        json.dump(result, fh, indent=2)
    print("=== BLOCK INTERVAL ===")
    for r in result["block_interval"]:
        print(r)
    print("=== DIFFICULTY ===")
    print(json.dumps(result["difficulty"], indent=1)[:2000])
    print("=== ECONOMICS (first rows) ===")
    for r in result["economics"]["scenarios"][:4]:
        print(r)
    print("written", os.path.join(args.out, "simulations.json"))


if __name__ == "__main__":
    main()
