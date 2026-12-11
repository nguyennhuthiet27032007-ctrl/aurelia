#!/usr/bin/env python3
"""Aurelia node monitor (F62): poll RPC /info + /blockcount and local disk.

Checks performed (see ops/monitoring.md for thresholds):
  * RPC reachable and returns chain_id/height/tip (network identity sanity
    against --expect-chain-id / --expect-tip when given);
  * height not regressing vs the last observation kept in --state-file;
  * tip hash stable-or-advancing (a *changed* tip at same height is a reorg
    signal, reported but not by itself an alert);
  * free disk above --min-free-pct on --disk-path.

Exit codes: 0 healthy, 1 alert condition, 2 node unreachable/bad response.
Read-only: this tool never mutates node state and never sends anything but
authenticated GETs with the bearer token from AURELIA_RPC_TOKEN.

Usage:
  AURELIA_RPC_TOKEN=... python3 scripts/monitor_node.py \
      --rpc-url https://127.0.0.1:19332 --disk-path /srv/aurelia/data \
      --state-file /var/lib/aurelia-monitor/state.json
"""
import argparse
import json
import os
import shutil
import sys
import urllib.error
import urllib.request
from pathlib import Path


def fetch_info(base, token, timeout=10):
    req = urllib.request.Request(base.rstrip("/") + "/info", method="GET")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Aurelia node health monitor")
    ap.add_argument("--rpc-url", default=os.environ.get("AURELIA_RPC_URL", "http://127.0.0.1:19332"))
    ap.add_argument("--disk-path", default=".")
    ap.add_argument("--min-free-pct", type=float, default=20.0)
    ap.add_argument("--expect-chain-id", type=int, default=None)
    ap.add_argument("--expect-tip", default=None)
    ap.add_argument("--state-file", default=None,
                    help="JSON file remembering last height/tip across polls")
    args = ap.parse_args(argv)

    token = os.environ.get("AURELIA_RPC_TOKEN", "")
    if token and args.rpc_url.lower().startswith("http://"):
        host = args.rpc_url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if host not in ("127.0.0.1", "localhost", "::1", "[::1]"):
            print("WARNING: bearer token will be sent over plaintext http:// "
                  "to a non-loopback host; use https:// (RPC TLS).", file=sys.stderr)
    try:
        info = fetch_info(args.rpc_url, token)
    except Exception as exc:  # noqa: BLE001 - monitor must report, not crash
        print(f"ALERT(unreachable): GET {args.rpc_url}/info failed: {exc}")
        return 2

    alerts = []
    height = info.get("height")
    tip = info.get("tip")
    if not isinstance(height, int) or not tip:
        print(f"ALERT(bad-response): /info missing height/tip: {info!r}")
        return 2
    if args.expect_chain_id is not None and info.get("chain_id") != args.expect_chain_id:
        alerts.append(f"chain_id mismatch: got {info.get('chain_id')}, "
                      f"expected {args.expect_chain_id} (wrong network?)")
    if args.expect_tip and tip != args.expect_tip:
        alerts.append(f"tip mismatch vs expected pinned tip {args.expect_tip[:12]}...")

    note = ""
    if args.state_file:
        state_path = Path(args.state_file)
        if state_path.is_symlink():
            print(f"ALERT(bad-state): state file {state_path} is a symlink; "
                  "refusing to follow it")
            return 2
        prev = {}
        if state_path.exists():
            try:
                prev = json.loads(state_path.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001 - a corrupt state file is not an alert
                prev = {}
        if isinstance(prev.get("height"), int):
            if height < prev["height"]:
                alerts.append(f"height regressed {prev['height']} -> {height} "
                              "(storage replaced, wrong network, or rollback?)")
            elif height == prev["height"] and prev.get("tip") and tip != prev["tip"]:
                note = "tip changed at same height (reorg)"
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps({"height": height, "tip": tip}), encoding="utf-8")

    usage = shutil.disk_usage(args.disk_path)
    free_pct = 100.0 * usage.free / usage.total if usage.total else 100.0
    if free_pct < args.min_free_pct:
        alerts.append(f"disk free {free_pct:.1f}% on {args.disk_path} "
                      f"below {args.min_free_pct}% threshold")

    summary = (f"height={height} tip={str(tip)[:16]}... "
               f"chain_id={info.get('chain_id')} mempool={info.get('mempool')} "
               f"disk_free={free_pct:.1f}%")
    if note:
        summary += f" [{note}]"
    if alerts:
        print(f"ALERT: {summary}")
        for a in alerts:
            print(f"  - {a}")
        return 1
    print(f"OK: {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
