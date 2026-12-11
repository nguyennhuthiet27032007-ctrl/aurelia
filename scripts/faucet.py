#!/usr/bin/env python3
"""Aurelia testnet faucet client (F62) - preparation tooling, NOT deployed.

Sends testnet coins from an operator wallet via the node's own CLI
(`aurelia --network testnet wallet send ...`). Safety properties:

  * DRY-RUN by default: prints the exact command that would run and exits.
    Nothing is sent unless ALL of --live, env AURELIA_FAUCET_LIVE=1 and an
    exact --confirm-address match are present.
  * Per-address rate limit persisted in --state-file (default: refuse a
    second payout to the same address within --cooldown-seconds).
  * Amount capped at --max-amount atomic units.
  * No shell: the binary is invoked via argv list. Encrypted wallets are
    supported only via --password-stdin, which passes '-' as the CLI
    password argument (the node CLI then reads the password from a hidden
    prompt / stdin - never from argv). That mode requires --storage,
    because the CLI's positional layout is send <wallet> <to> <amount>
    [storage] [password].

This tool exists so the public-testnet faucet can be reviewed and drilled
against a private testnet before any public deployment. No faucet is
running from this code in F62.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path


def load_state(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - missing/corrupt state = empty ledger
        return {"payouts": {}}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Aurelia testnet faucet (dry-run default)")
    ap.add_argument("--binary", default=os.environ.get("AURELIA_BINARY", "aurelia"))
    ap.add_argument("--network", default="testnet")
    ap.add_argument("--wallet", required=True, help="operator wallet file (encrypted: use --password-stdin)")
    ap.add_argument("--storage", default=None, help="node storage dir for the wallet's chain view")
    ap.add_argument("--password-stdin", action="store_true",
                    help="pass '-' as the CLI password arg so the node reads the "
                         "wallet password from a hidden prompt (requires --storage)")
    ap.add_argument("--to", required=True, help="recipient address (exact string)")
    ap.add_argument("--amount", type=int, required=True, help="amount in atomic units")
    ap.add_argument("--max-amount", type=int, default=100000,
                    help="hard cap per payout in atomic units (default 100000 = 0.001 AUR)")
    ap.add_argument("--cooldown-seconds", type=int, default=3600)
    ap.add_argument("--state-file", default=".faucet-state.json")
    ap.add_argument("--live", action="store_true", help="actually send (triple-gated, see docstring)")
    ap.add_argument("--confirm-address", default=None,
                    help="must equal --to exactly in live mode")
    args = ap.parse_args(argv)

    if args.amount <= 0 or args.amount > args.max_amount:
        print(f"REFUSED: amount {args.amount} outside (0, {args.max_amount}]")
        return 1
    if args.password_stdin and not args.storage:
        print("REFUSED: --password-stdin requires --storage (CLI positional "
              "layout: send <wallet> <to> <amount> [storage] [password])")
        return 1
    if Path(args.state_file).is_symlink():
        print(f"REFUSED: state file {args.state_file} is a symlink")
        return 1

    state = load_state(args.state_file)
    last = state.get("payouts", {}).get(args.to)
    now = int(time.time())
    if last and now - int(last.get("ts", 0)) < args.cooldown_seconds:
        print(f"REFUSED: {args.to} was paid {now - int(last['ts'])}s ago "
              f"(cooldown {args.cooldown_seconds}s)")
        return 1

    cmd = [args.binary, "--network", args.network, "wallet", "send",
           args.wallet, args.to, str(args.amount)]
    if args.storage:
        cmd.append(args.storage)
    if args.password_stdin:
        cmd.append("-")
    print("command:", " ".join(cmd))

    live_ok = (args.live and os.environ.get("AURELIA_FAUCET_LIVE") == "1"
               and args.confirm_address == args.to)
    if not live_ok:
        print("DRY-RUN: nothing sent. Live mode requires --live, "
              "AURELIA_FAUCET_LIVE=1 and --confirm-address == --to.")
        return 0

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    print(proc.stdout)
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        print("faucet: send FAILED (exit %d); state not updated" % proc.returncode)
        return 1
    state.setdefault("payouts", {})[args.to] = {"ts": now, "amount": args.amount}
    Path(args.state_file).write_text(json.dumps(state, indent=2), encoding="utf-8")
    print("faucet: payout recorded in", args.state_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
