#!/usr/bin/env python3
"""Aurelia genesis parameter validator / freeze gate (F62).

Purpose: let the owner (and CI) check a proposed testnet parameter set for
structural and consensus coherence BEFORE any genesis is frozen, and make
the freeze step refuse to run while any parameter is still PROPOSED.

This tool never creates a genesis block and never touches a chain. The only
file `freeze` can write is a JSON *freeze manifest* recording the approved
parameter set hash, and it writes even that only when every approval below
is recorded as APPROVED. With the shipped proposed parameters it always
refuses (exit 3).

Consistency source of truth: make_testnet() in src/consensus/params.cpp and
the invariants in doc/CONSENSUS.md / doc/ECONOMICS.md. If code and JSON
disagree, the code wins and the JSON must be re-transcribed.

Usage:
  python3 scripts/genesis_tool.py validate [--params FILE]
  python3 scripts/genesis_tool.py show [--params FILE] [--binary PATH]
  python3 scripts/genesis_tool.py self-test
  python3 scripts/genesis_tool.py freeze --params FILE --output FILE
          [--owner-approved]
"""
import argparse
import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

# Identities that must never be reused (src/consensus/params.h).
MAINNET_MAGIC = 0x31525541
REGTEST_MAGIC = 0x32474552
MAINNET_CHAIN_ID = 1
REGTEST_CHAIN_ID = 2
MAINNET_PREFIX = "aur1"

REQUIRED_APPROVALS = [
    "chain_id", "network_magic", "address_prefix", "genesis_timestamp",
    "pow_limit_targets", "ports_and_data_dir", "emission_schedule",
    "seed_nodes", "checkpoint_hashes",
]

INT_FIELDS = [
    "chain_id", "genesis_timestamp", "total_supply_units", "emission_blocks",
    "block_interval_seconds", "difficulty_interval_blocks", "mtp_blocks",
    "max_future_block_time_seconds", "coinbase_maturity_blocks",
    "max_block_weight", "max_tx_size", "default_p2p_port", "default_rpc_port",
]
HEX_TARGET_FIELDS = ["pow_limit", "initial_target", "min_target"]


def parse_target(value):
    """Return int value of a 128-hex-char 512-bit target, or None if bad."""
    if not isinstance(value, str) or len(value) != 128:
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def validate(p):
    """Return (errors, warnings) lists for parameter dict p."""
    errors, warnings = [], []
    if not isinstance(p, dict):
        return [f"params: top-level JSON must be an object, got {type(p).__name__}"], []

    for f in INT_FIELDS:
        v = p.get(f)
        if not isinstance(v, int) or isinstance(v, bool):
            errors.append(f"{f}: missing or non-integer ({v!r})")
        elif v == 0:
            errors.append(f"{f}: zero/placeholder value is not a real parameter")
        elif v < 0:
            errors.append(f"{f}: negative value {v}")

    # Width/range checks matching the C++ types in ConsensusParams
    # (params.h): values outside these ranges would silently truncate when
    # transcribed into code, producing a different network than validated.
    UINT32_FIELDS = ["chain_id", "difficulty_interval_blocks", "mtp_blocks",
                     "coinbase_maturity_blocks"]
    UINT64_FIELDS = ["genesis_timestamp", "total_supply_units", "emission_blocks",
                     "block_interval_seconds", "max_future_block_time_seconds",
                     "max_block_weight", "max_tx_size"]
    for f in UINT32_FIELDS:
        v = p.get(f)
        if isinstance(v, int) and not isinstance(v, bool) and v > 0xFFFFFFFF:
            errors.append(f"{f}: exceeds uint32 range ({v})")
    for f in UINT64_FIELDS:
        v = p.get(f)
        if isinstance(v, int) and not isinstance(v, bool) and v > 0xFFFFFFFFFFFFFFFF:
            errors.append(f"{f}: exceeds uint64 range ({v})")
    for f in ("default_p2p_port", "default_rpc_port"):
        v = p.get(f)
        if isinstance(v, int) and not isinstance(v, bool) and not (1 <= v <= 65535):
            errors.append(f"{f}: port out of range 1..65535 ({v})")

    # Identity separation from existing networks.
    if p.get("chain_id") in (MAINNET_CHAIN_ID, REGTEST_CHAIN_ID):
        errors.append("chain_id: collides with mainnet (1) or regtest (2)")
    magic = p.get("network_magic")
    magic_val = None
    if isinstance(magic, str) and magic.lower().startswith("0x"):
        try:
            magic_val = int(magic, 16)
        except ValueError:
            errors.append(f"network_magic: not hex ({magic!r})")
    else:
        errors.append(f"network_magic: expected '0x........' string, got {magic!r}")
    if magic_val is not None:
        if magic_val in (MAINNET_MAGIC, REGTEST_MAGIC):
            errors.append("network_magic: collides with mainnet/regtest magic")
        if magic_val > 0xFFFFFFFF:
            errors.append("network_magic: wider than 32 bits")
    prefix = p.get("address_prefix")
    if not isinstance(prefix, str) or len(prefix) != 4:
        errors.append(f"address_prefix: expected 4 chars, got {prefix!r}")
    elif prefix == MAINNET_PREFIX:
        errors.append("address_prefix: must differ from mainnet prefix 'aur1'")
    elif not prefix.isalnum():
        errors.append("address_prefix: must be alphanumeric")

    # Targets: pow_limit >= initial_target > 0, min_target == pow_limit/2^32
    # (the exact relationship implemented in make_testnet()).
    targets = {}
    for f in HEX_TARGET_FIELDS:
        t = parse_target(p.get(f))
        targets[f] = t
        if t is None:
            errors.append(f"{f}: expected 128 hex chars")
    if all(t is not None for t in targets.values()):
        if targets["pow_limit"] == 0:
            errors.append("pow_limit: zero target")
        if targets["initial_target"] == 0:
            errors.append("initial_target: zero target")
        if targets["initial_target"] > targets["pow_limit"]:
            errors.append("initial_target: exceeds pow_limit")
        if targets["min_target"] != targets["pow_limit"] >> 32:
            errors.append("min_target: must equal pow_limit / 2^32 (params.cpp formula)")
        if targets["min_target"] == 0:
            errors.append("min_target: zero (would disable the difficulty floor)")

    # Signature policy: a public testnet must not accept legacy Ed25519.
    if p.get("allow_legacy_signatures") is not False:
        errors.append("allow_legacy_signatures: must be false for public testnet")

    # Ports / data dir.
    if p.get("default_p2p_port") == p.get("default_rpc_port"):
        errors.append("ports: p2p and rpc default ports must differ")
    if p.get("default_data_dir") in ("", "mainnet", "regtest"):
        errors.append("default_data_dir: must be a testnet-specific name")
    if p.get("network_name") != "testnet":
        warnings.append("network_name: expected 'testnet'")

    # Size relations.
    mbw, mtx = p.get("max_block_weight"), p.get("max_tx_size")
    if isinstance(mbw, int) and isinstance(mtx, int) and mtx > mbw:
        errors.append("max_tx_size: exceeds max_block_weight")

    # Emission: duration at target interval must be sane vs emission_blocks.
    S, N = p.get("total_supply_units"), p.get("emission_blocks")
    if isinstance(S, int) and isinstance(N, int) and S > 0 and N > 0:
        # Cumulative issuance C(h)=floor(S*h*(2N-h+1)/(N*(N+1))); check C(N)==S
        # exactly and C is non-decreasing at sampled heights (ECONOMICS.md).
        def cum(h):
            if h <= 0:
                return 0
            if h >= N:
                return S
            return (S * h * (2 * N - h + 1)) // (N * (N + 1))
        if cum(N) != S:
            errors.append("emission: C(N) != total supply")
        prev = 0
        for h in (1, 2, N // 2, N - 1, N):
            c = cum(h)
            if c < prev:
                errors.append(f"emission: cumulative issuance decreases at h={h}")
                break
            prev = c

    # Maturity must be reachable well before the first retarget boundary
    # matters for spendability tests (structural coherence check).
    cm, di = p.get("coinbase_maturity_blocks"), p.get("difficulty_interval_blocks")
    if isinstance(cm, int) and isinstance(di, int) and cm >= di:
        warnings.append("coinbase_maturity_blocks >= difficulty_interval_blocks: "
                        "early coinbase rewards cannot be spent within the first epoch")

    # Approvals are warnings for validate, hard gate for freeze.
    approvals = p.get("approvals")
    if approvals is None:
        approvals = {}
    elif not isinstance(approvals, dict):
        errors.append(f"approvals: must be an object mapping decision keys to "
                      f"PROPOSED/APPROVED, got {type(approvals).__name__}")
        approvals = {}
    for key in REQUIRED_APPROVALS:
        if approvals.get(key) != "APPROVED":
            warnings.append(f"approval '{key}' is {approvals.get(key, 'MISSING')} (not APPROVED)")
    if p.get("approval_status") != "APPROVED":
        warnings.append(f"approval_status is {p.get('approval_status')!r} (not APPROVED)")

    for field in ("seed_nodes", "checkpoint_hashes"):
        v = p.get(field)
        if v is not None and not isinstance(v, list):
            errors.append(f"{field}: must be a list, got {type(v).__name__}")
    seeds = p.get("seed_nodes") if isinstance(p.get("seed_nodes"), list) else []
    for node in seeds:
        if not isinstance(node, str) or ":" not in node:
            errors.append(f"seed_nodes: bad entry {node!r} (expected host:port)")
    checkpoints = p.get("checkpoint_hashes") if isinstance(p.get("checkpoint_hashes"), list) else []
    for cp in checkpoints:
        if not (isinstance(cp, str) and len(cp) == 64 and all(c in "0123456789abcdef" for c in cp.lower())):
            errors.append(f"checkpoint_hashes: bad entry {cp!r} (expected 64-char hex)")

    return errors, warnings


def load_params(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def cmd_validate(args):
    p = load_params(args.params)
    errors, warnings = validate(p)
    for w in warnings:
        print(f"WARN: {w}")
    for e in errors:
        print(f"ERROR: {e}")
    if errors:
        print(f"validate: FAIL ({len(errors)} error(s)) for {args.params}")
        return 1
    print(f"validate: PASS (structural) for {args.params} "
          f"[{len(warnings)} warning(s); warnings include pending approvals]")
    return 0


def cmd_show(args):
    p = load_params(args.params)
    errors, warnings = validate(p)
    print(json.dumps({k: p.get(k) for k in
                      ["network_name", "chain_id", "network_magic",
                       "address_prefix", "genesis_timestamp",
                       "default_p2p_port", "default_rpc_port",
                       "allow_legacy_signatures", "approval_status"]},
                     indent=2))
    print(f"structural errors: {len(errors)}; warnings: {len(warnings)}")
    if args.binary:
        bin_path = str(Path(args.binary).resolve())
        try:
            out = subprocess.run([bin_path, "--network",
                                  p.get("network_name", "testnet"), "info"],
                                 capture_output=True, text=True, timeout=30)
            for line in out.stdout.splitlines():
                if line.startswith("genesis="):
                    print(f"binary genesis: {line.split('=', 1)[1]} "
                          f"(from {args.binary}; NOT frozen unless approvals recorded)")
                    break
            else:
                print("binary: no genesis line in output (see docs/PUBLIC_TESTNET_PARAMETERS.md)")
        except Exception as exc:  # noqa: BLE001 - CLI tool, report and continue
            print(f"binary: could not run ({exc})")
    else:
        print("binary: pass --binary PATH to print the genesis hash derived by "
              "the compiled parameter set (code is source of truth)")
    return 1 if errors else 0


def pending_approvals(p):
    if not isinstance(p, dict):
        return list(REQUIRED_APPROVALS)
    approvals = p.get("approvals") or {}
    if not isinstance(approvals, dict):
        return list(REQUIRED_APPROVALS)
    return [k for k in REQUIRED_APPROVALS if approvals.get(k) != "APPROVED"]


def launch_gate_missing(p):
    """Items a public launch needs beyond approvals (docs/TESTNET_LAUNCH_PREP_F62.md §8):
    at least one seed node and at least one checkpoint hash."""
    if not isinstance(p, dict):
        return ["seed_nodes", "checkpoint_hashes"]
    missing = []
    if not p.get("seed_nodes"):
        missing.append("seed_nodes (non-empty list required to freeze)")
    if not p.get("checkpoint_hashes"):
        missing.append("checkpoint_hashes (non-empty list required to freeze)")
    return missing


def cmd_freeze(args):
    p = load_params(args.params)
    errors, _warnings = validate(p)
    pending = pending_approvals(p)
    if errors:
        print("freeze: REFUSED - parameter errors:", file=sys.stderr)
        for e in errors:
            print(f"  ERROR: {e}", file=sys.stderr)
        return 2
    if p.get("approval_status") != "APPROVED" or pending:
        print("freeze: REFUSED - owner approval incomplete. Pending:", file=sys.stderr)
        for key in pending:
            print(f"  {key}: {(p.get('approvals') or {}).get(key, 'MISSING')}", file=sys.stderr)
        if p.get("approval_status") != "APPROVED":
            print(f"  approval_status: {p.get('approval_status')!r}", file=sys.stderr)
        print("No genesis has been created or frozen. Record approvals in "
              "docs/PUBLIC_TESTNET_PARAMETERS.md and the parameter file first.",
              file=sys.stderr)
        return 3
    if not args.owner_approved:
        print("freeze: REFUSED - pass --owner-approved to acknowledge the "
              "owner decision recorded in docs/PUBLIC_TESTNET_PARAMETERS.md.",
              file=sys.stderr)
        return 3
    missing_launch = launch_gate_missing(p)
    if missing_launch:
        print("freeze: REFUSED - launch prerequisites missing:", file=sys.stderr)
        for item in missing_launch:
            print(f"  {item}", file=sys.stderr)
        return 2
    if Path(args.output).exists():
        print(f"freeze: REFUSED - output {args.output} already exists; "
              "refusing to overwrite an existing freeze manifest.", file=sys.stderr)
        return 2
    canonical = json.dumps(p, sort_keys=True, separators=(",", ":")).encode()
    manifest = {
        "kind": "aurelia-genesis-freeze-manifest",
        "params_sha256": hashlib.sha256(canonical).hexdigest(),
        "params": p,
        "note": "Approval gate passed. This manifest is NOT a genesis block; "
                "create the genesis with the approved build and publish its "
                "hash for independent reproduction.",
    }
    Path(args.output).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"freeze: manifest written to {args.output} "
          f"(params_sha256={manifest['params_sha256']})")
    return 0


def cmd_self_test(_args):
    here = Path(__file__).resolve().parent
    proposed = load_params(here / "genesis-parameters.proposed.json")
    errors, _w = validate(proposed)
    assert not errors, f"proposed parameters should validate, got {errors}"
    assert pending_approvals(proposed), "proposed set must be unapproved"

    def mutated(**kw):
        q = copy.deepcopy(proposed)
        q.update(kw)
        return q

    cases = [
        ("zero timestamp", mutated(genesis_timestamp=0)),
        ("mainnet chain_id", mutated(chain_id=1)),
        ("mainnet magic", mutated(network_magic="0x31525541")),
        ("mainnet prefix", mutated(address_prefix="aur1")),
        ("legacy allowed", mutated(allow_legacy_signatures=True)),
        ("bad min_target", mutated(min_target="00" * 64)),
        ("oversized tx", mutated(max_tx_size=8 * 1024 * 1024)),
        ("same ports", mutated(default_rpc_port=19331)),
        # F63 regression cases:
        ("port out of range", mutated(default_rpc_port=70000)),
        ("chain_id uint32 overflow", mutated(chain_id=0x100000000)),
        ("supply uint64 overflow", mutated(total_supply_units=1 << 64)),
        ("approvals not a dict", mutated(approvals="APPROVED")),
    ]
    for name, q in cases:
        errs, _ww = validate(q)
        assert errs, f"self-test case '{name}' unexpectedly passes"
    # F63 regression: non-object JSON and missing approvals dict must be
    # errors / pending, never a pass.
    errs, _ww = validate(["not", "an", "object"])
    assert errs, "self-test case 'non-dict params' unexpectedly passes"
    assert pending_approvals(["not", "an", "object"]) == REQUIRED_APPROVALS
    assert pending_approvals(mutated(approvals="APPROVED")) == REQUIRED_APPROVALS
    assert launch_gate_missing(proposed), "proposed set must fail the launch gate"

    # Freeze gate: fully-approved copy (with launch items) must pass.
    approved = copy.deepcopy(proposed)
    approved["approval_status"] = "APPROVED"
    approved["approvals"] = {k: "APPROVED" for k in REQUIRED_APPROVALS}
    approved["seed_nodes"] = ["seed1.example:19331"]
    approved["checkpoint_hashes"] = ["00" * 32]
    assert not pending_approvals(approved)
    assert not launch_gate_missing(approved)
    no_seeds = copy.deepcopy(approved)
    no_seeds["seed_nodes"] = []
    assert launch_gate_missing(no_seeds), "empty seed list must fail the launch gate"
    errs, _ww = validate(approved)
    assert not errs, f"approved copy should validate, got {errs}"

    print("self-test: PASS (proposed validates; mutations rejected; "
          "freeze + launch gate logic ok)")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    default_params = str(Path(__file__).resolve().parent
                         / "genesis-parameters.proposed.json")
    pv = sub.add_parser("validate")
    pv.add_argument("--params", default=default_params)
    pv.set_defaults(fn=cmd_validate)
    ps = sub.add_parser("show")
    ps.add_argument("--params", default=default_params)
    ps.add_argument("--binary", default=None)
    ps.set_defaults(fn=cmd_show)
    pf = sub.add_parser("freeze")
    pf.add_argument("--params", default=default_params)
    pf.add_argument("--output", required=True)
    pf.add_argument("--owner-approved", action="store_true")
    pf.set_defaults(fn=cmd_freeze)
    pst = sub.add_parser("self-test")
    pst.set_defaults(fn=cmd_self_test)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
