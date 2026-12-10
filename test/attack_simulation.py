#!/usr/bin/env python3
"""Multi-node adversarial simulation for Aurelia (regtest, local only).

Spawns real aurelia serve processes in a chain topology, then runs
scenarios: mesh convergence through seed/gossip hops, partition + heal,
malicious garbage/flood probes against a node, and invalid-AUTH2 rejection.
Observers are short-lived sync clients; convergence means identical
(height, tip) from every honest node. Writes a JSON report and exits
nonzero if any scenario fails.

Usage: python test/attack_simulation.py [path-to-aurelia-binary] [report.json] [node_count] [chain|star] [node_count]
"""

import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build/cmake-debug/src/aurelia.exe")
REPORT = sys.argv[2] if len(sys.argv) > 2 else ".tmp/attack_report.json"
WORK = tempfile.mkdtemp(prefix="attacksim.", dir=".tmp")
procs = []


def env_for(identity, extra=None):
    env = dict(os.environ)
    env["AURELIA_NODE_IDENTITY_FILE"] = os.path.join(WORK, identity)
    if extra:
        env.update(extra)
    return env


def start_node(name, port, seed=None):
    env = env_for(f"id{name}.dat")
    if seed:
        env["AURELIA_SEED_PEERS"] = seed
    log = open(os.path.join(WORK, f"{name}.log"), "wb")
    proc = subprocess.Popen(
        [BIN, "serve", str(port), os.path.join(WORK, name)],
        stdout=log, stderr=subprocess.STDOUT, env=env,
    )
    procs.append(proc)
    return proc


def run_cli(args, identity, timeout=90, extra_env=None):
    env = env_for(identity, extra_env)
    return subprocess.run([BIN] + args, capture_output=True, text=True,
                          timeout=timeout, env=env)


def sync_observer(port, tag):
    out = run_cli(["sync", "127.0.0.1", str(port), os.path.join(WORK, f"obs{tag}")],
                  f"idObs{tag}.dat", timeout=120)
    m = re.search(r"height=(\d+)", out.stdout)
    t = re.search(r"tip=([0-9a-f]{128})", out.stdout)
    if out.returncode != 0 or not m or not t:
        return None
    return int(m.group(1)), t.group(1)


def wait_converged(port, want_height, timeout_s):
    deadline = time.time() + timeout_s
    attempt = 0
    while time.time() < deadline:
        attempt += 1
        got = sync_observer(port, f"w{port}_{attempt}")
        if got and got[0] >= want_height:
            return got
        time.sleep(5)
    return None


def malicious_probe(port):
    def connect():
        return socket.create_connection(("127.0.0.1", port), timeout=5)

    for _ in range(5):
        try:
            s = connect()
            s.sendall(os.urandom(4096))
            s.close()
        except OSError:
            pass
    try:
        s = connect()
        s.sendall(b"AUR1" + (1).to_bytes(4, "little") + (3).to_bytes(2, "little")
                  + (4 * 1024 * 1024).to_bytes(4, "little") + b"\x00" * 8)
        s.close()
    except OSError:
        pass
    socks = []
    try:
        for _ in range(80):
            try:
                socks.append(connect())
            except OSError:
                break
        time.sleep(1.0)
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass


def stop_all():
    for p in procs:
        if p.poll() is None:
            try:
                p.terminate()
            except OSError:
                pass
    for p in procs:
        try:
            p.wait(timeout=10)
        except Exception:
            try:
                p.kill()
            except OSError:
                pass


def main():
    results = {}
    node_count = int(sys.argv[3]) if len(sys.argv) > 3 else 5
    topology = sys.argv[4] if len(sys.argv) > 4 else "chain"
    names = [f"n{i}" for i in range(node_count)]
    ports = {name: 18571 + i for i, name in enumerate(names)}
    nodes = {}
    try:
        for i, name in enumerate(names):
            if i == 0:
                seed = None
            elif topology == "star":
                seed = f"127.0.0.1:{ports[names[0]]}"
            else:
                seed = f"127.0.0.1:{ports[names[i - 1]]}"
            nodes[name] = start_node(name, ports[name], seed=seed)
        time.sleep(3)

        # Seed A with 5 blocks from a pusher.
        push = run_cli(["push", "127.0.0.1", "18571", "5",
                        os.path.join(WORK, "push1")], "idP1.dat")
        assert push.returncode == 0, push.stdout + push.stderr

        leaf = names[-1]
        got_leaf = wait_converged(ports[leaf], 5, timeout_s=240)
        got_a = sync_observer(ports[names[0]], "finalA")
        results["mesh_converge"] = {
            "pass": bool(got_leaf and got_a and got_leaf[1] == got_a[1]),
            "tip": got_leaf[1] if got_leaf else None,
            "nodes": node_count,
        }
        print("mesh_converge:", results["mesh_converge"])

        # Partition: kill the middle node, extend A via a synced pusher, heal it.
        mid = names[node_count // 2]
        mid_prev = names[node_count // 2 - 1]
        nodes[mid].terminate()
        nodes[mid].wait(timeout=20)
        run_cli(["sync", "127.0.0.1", "18571", os.path.join(WORK, "push2")], "idP2.dat")
        push2 = run_cli(["push", "127.0.0.1", "18571", "3",
                         os.path.join(WORK, "push2")], "idP2.dat")
        assert push2.returncode == 0, push2.stdout + push2.stderr
        nodes[mid] = start_node(mid, ports[mid], seed=f"127.0.0.1:{ports[mid_prev]}")
        procs.append(nodes[mid])
        got_mid = wait_converged(ports[mid], 8, timeout_s=240)
        got_a2 = sync_observer(ports[names[0]], "finalA2")
        results["partition_heal"] = {
            "pass": bool(got_mid and got_a2 and got_mid[1] == got_a2[1]),
            "tip": got_mid[1] if got_mid else None,
        }
        print("partition_heal:", results["partition_heal"])

        # Malicious garbage/flood at A; honest sync must still work after.
        malicious_probe(ports[names[0]])
        got_a3 = sync_observer(ports[names[0]], "finalA3")
        results["malicious_flood"] = {
            "pass": bool(got_a3 and got_a2 and got_a3[1] == got_a2[1]),
            "tip": got_a3[1] if got_a3 else None,
        }
        print("malicious_flood:", results["malicious_flood"])

        # Invalid AUTH2: strict client whose trust file lacks A's identity.
        bad = run_cli(["sync", "127.0.0.1", "18571", os.path.join(WORK, "badobs")],
                      "idBad.dat", extra_env={"AURELIA_PEER_AUTH_MODE": "strict"})
        results["invalid_auth_rejected"] = {
            "pass": bad.returncode != 0 and "not trusted" in (bad.stdout + bad.stderr),
            "detail": (bad.stdout + bad.stderr).strip().splitlines()[:2],
        }
        print("invalid_auth_rejected:", results["invalid_auth_rejected"])
    finally:
        stop_all()

    def dir_bytes(path):
        total = 0
        for root, _dirs, files in os.walk(path):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
        return total

    disk = {name: dir_bytes(os.path.join(WORK, name)) for name in names}
    report = {
        "workdir": WORK,
        "node_count": node_count,
        "topology": topology,
        "disk_bytes_per_node": disk,
        "scenarios": results,
        "all_pass": all(r["pass"] for r in results.values()) and len(results) == 4,
    }
    with open(REPORT, "w") as f:
        json.dump(report, f, indent=2)
    print("attack simulation:", "PASS" if report["all_pass"] else "FAIL", "report:", REPORT)
    return 0 if report["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
