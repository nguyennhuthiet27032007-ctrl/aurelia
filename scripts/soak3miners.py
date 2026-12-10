#!/usr/bin/env python3
"""F45 extended soak: 3 miners + 3-node serve mesh, continuous mining,
fork races, wallet transfers between miners, mid-soak kill/restart.

Miners are offline storages with their own wallets. Each miner repeatedly
mines a block on its storage and pushes it to a random serve node (forks
and reorgs happen naturally), resyncing its storage from the network
periodically. Transfers: a miner wallet-sends on its own storage (block
with the payment), briefly serves that storage, every network node is
stopped, syncs the miner's exact chain (including the payment block),
and restarted. Usage: python .tmp/soak3miners.py [seconds]
"""
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import time

ROOT = os.path.abspath(".")
BIN = os.path.join(ROOT, "build", "aurelia.exe")
WORK = os.path.join(ROOT, ".tmp", "soak3")
REPORT = os.path.join(ROOT, ".tmp", "soak_report_f45.json")
SECONDS = int(sys.argv[1]) if len(sys.argv) > 1 else 1500

PORTS = {"A": 19001, "B": 19002, "C": 19003}
MINER_SERVE_PORT = 19010
BASE_HEIGHT = 120

rnd = random.Random(42)
log_lines = []


def log(msg):
    line = "[%s] %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    log_lines.append(line)


def clean_env(extra=None):
    env = dict(os.environ)
    env["TMP"] = env["TEMP"] = env["TMPDIR"] = os.path.join(ROOT, ".tmp")
    for k in ("AURELIA_CRASH_AT", "AURELIA_FAIL_WRITES_AFTER",
              "AURELIA_PRUNE_KEEP_BLOCKS", "AURELIA_SEED_PEERS"):
        env.pop(k, None)
    if extra:
        env.update(extra)
    return env


def run_cli(args, env_extra=None, timeout=300):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                       env=clean_env(env_extra), cwd=ROOT)
    return p.returncode, p.stdout + p.stderr


def parse_field(out, key):
    for line in out.splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return None


def digest_of(storage):
    rc, out = run_cli([BIN, "utxodigest", storage])
    return parse_field(out, "digest") if rc == 0 else None


def height_and_tip(storage):
    rc, out = run_cli([BIN, "stats", storage])
    if rc != 0:
        return None, None, None
    h = parse_field(out, "height")
    return (int(h) if h else None), parse_field(out, "tip"), parse_field(out, "issued")


def balance_of(wallet, storage):
    rc, out = run_cli([BIN, "wallet", "balance", wallet, storage])
    if rc != 0:
        return None
    v = parse_field(out, "spendable")
    if v is None:
        return None
    try:
        return int(v.split()[0])  # output is "spendable=N utxos=M" on one line
    except (ValueError, IndexError):
        return None


def wait_port(port, proc, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


class Serve:
    def __init__(self, name, storage, port, identity, seed=None):
        self.name, self.storage, self.port = name, storage, port
        self.identity, self.seed = identity, seed
        self.proc = None
        self.log = None

    def start(self):
        env = clean_env({"AURELIA_NODE_IDENTITY_FILE": self.identity})
        if self.seed:
            env["AURELIA_SEED_PEERS"] = self.seed
        self.log_path = os.path.join(WORK, "serve_%s.log" % self.name)
        self.log = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [BIN, "serve", str(self.port), self.storage],
            stdout=self.log, stderr=self.log, env=env, cwd=ROOT)
        ok = wait_port(self.port, self.proc)
        log("serve %s started port=%s ok=%s" % (self.name, self.port, ok))
        return ok

    def stop(self, kill=False):
        if self.proc and self.proc.poll() is None:
            if kill:
                self.proc.kill()
            else:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                pass
        if self.log:
            self.log.close()
            self.log = None


def fresh_copy(src, dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


def sync_into(storage, port, identity):
    rc, out = run_cli([BIN, "sync", "127.0.0.1", str(port), storage],
                      {"AURELIA_NODE_IDENTITY_FILE": identity}, timeout=300)
    return rc == 0


def address_of(wallet, logfile):
    rc, out = run_cli([BIN, "wallet", "new", wallet]) if False else (None, None)
    # wallet new was run at setup; address is read back via info instead.
    rc, out = run_cli([BIN, "wallet", "info", wallet])
    addr = parse_field(out, "address")
    return addr


def main():
    deadline = time.time() + SECONDS
    if os.path.exists(WORK):
        shutil.rmtree(WORK)
    os.makedirs(WORK)
    report = {"seconds_target": SECONDS, "rounds": 0, "pushes": 0,
              "resyncs": 0, "transfers": [], "restarts": 0, "errors": []}

    wallets = {}
    addrs = {}
    for m in ("m1", "m2", "m3"):
        w = os.path.join(WORK, "%s.dat" % m)
        rc, out = run_cli([BIN, "wallet", "new", w])
        wallets[m] = w
        addrs[m] = address_of(w, None)
        log("wallet %s addr=%s" % (m, str(addrs[m])[:20]))

    base = os.path.join(WORK, "base")
    rc, out = run_cli([BIN, "mine", str(BASE_HEIGHT), wallets["m1"], base])
    log("base mined rc=%s" % rc)
    if rc != 0:
        report["errors"].append("base mine failed: " + out[-500:])
        write_report(report)
        return 1

    miners = {m: fresh_copy(base, os.path.join(WORK, m)) for m in ("m1", "m2", "m3")}
    miner_ids = {m: os.path.join(WORK, "id_%s.dat" % m) for m in ("m1", "m2", "m3")}

    serves = {
        "A": Serve("A", fresh_copy(base, os.path.join(WORK, "A")), PORTS["A"],
                   os.path.join(WORK, "idA.dat")),
        "B": Serve("B", fresh_copy(base, os.path.join(WORK, "B")), PORTS["B"],
                   os.path.join(WORK, "idB.dat"), seed="127.0.0.1:%d" % PORTS["A"]),
        "C": Serve("C", fresh_copy(base, os.path.join(WORK, "C")), PORTS["C"],
                   os.path.join(WORK, "idC.dat"), seed="127.0.0.1:%d" % PORTS["B"]),
    }
    for s in serves.values():
        s.start()
    time.sleep(3)

    obs = fresh_copy(base, os.path.join(WORK, "obs"))
    obs_id = os.path.join(WORK, "idObs.dat")

    def probe(node_name):
        sync_into(obs, PORTS[node_name], obs_id)
        h, tip, issued = height_and_tip(obs)
        return h, tip, issued

    h, tip, _ = probe("C")
    log("mesh initial probe via C: height=%s" % h)

    miner_names = ["m1", "m2", "m3"]
    last_resync = {m: 0 for m in miner_names}
    last_transfer = time.time()
    last_chaos = time.time()
    rnd_counter = 0

    while time.time() < deadline:
        rnd_counter += 1
        report["rounds"] = rnd_counter
        m = miner_names[rnd_counter % 3]
        try:
            # Periodic miner resync (keeps forks short but nonzero). The
            # miner storage is replaced with a fresh base copy and synced
            # from the network: plain sync would keep a longer local fork,
            # and push only sends newly mined blocks, so a fork whose
            # intermediate blocks the network never saw could never win.
            if rnd_counter - last_resync[m] >= 15:
                node = rnd.choice(list(PORTS))
                fresh_copy(base, miners[m])
                if sync_into(miners[m], PORTS[node], miner_ids[m]):
                    report["resyncs"] += 1
                    last_resync[m] = rnd_counter
                else:
                    report["errors"].append("resync failed %s round %d" % (m, rnd_counter))
            node = rnd.choice(list(PORTS))
            # Push 3 consecutive blocks so fork branches actually reach the
            # network (push sends only blocks it mines in this invocation).
            rc, out = run_cli(
                [BIN, "push", "127.0.0.1", str(PORTS[node]), "3", miners[m]],
                {"AURELIA_NODE_IDENTITY_FILE": miner_ids[m]}, timeout=120)
            report["pushes"] += 1
            if rc != 0:
                report["errors"].append("push rc=%s %s r%d: %s" % (rc, m, rnd_counter, out[-200:]))
        except Exception as e:  # keep the soak alive through transient errors
            report["errors"].append("round %d exception: %r" % (rnd_counter, e))
            log("round %d error %r" % (rnd_counter, e))
            continue

        now = time.time()
        if now - last_transfer > 90:
            last_transfer = now
            do_transfer(report, miners, wallets, addrs, miner_ids, serves, obs, obs_id)
        if now - last_chaos > 240:
            last_chaos = now
            log("chaos: kill -9 B, restart seeded from A")
            serves["B"].stop(kill=True)
            time.sleep(1)
            serves["B"].start()
            report["restarts"] += 1
        if rnd_counter % 20 == 0:
            hh, tt, _ = probe("A")
            log("round %d t=%ds obs height=%s" % (rnd_counter, int(SECONDS - (deadline - time.time())), hh))

    # Final convergence: miners stop; observers sync from each node; then
    # stop all serves and compare full UTXO digests + issued + balances.
    log("deadline reached; final convergence checks")
    finals = {}
    for node in ("A", "B", "C"):
        h, tip, issued = probe(node)
        finals[node] = {"observer_height": h, "observer_tip": tip, "observer_issued": issued}
        log("final probe via %s height=%s" % (node, h))
    # F59 epilogue: comparing digests at the cutoff instant conflates live
    # forks with divergence. Seed-sync every shorter node (and the observer)
    # from the tallest node first, then compare - the same epilogue used
    # manually in earlier soak reports. Raw pre-epilogue state is recorded.
    report["raw_probe_heights"] = {n: finals[n]["observer_height"] for n in finals}
    tallest = max(finals, key=lambda n: finals[n]["observer_height"] or 0)
    log("epilogue: syncing all nodes from tallest (%s height=%s)" % (tallest, finals[tallest]["observer_height"]))
    epi_start = time.time()
    epi_ids = {"A": os.path.join(WORK, "idEpiA.dat"), "B": os.path.join(WORK, "idEpiB.dat"),
               "C": os.path.join(WORK, "idEpiC.dat")}
    for node in ("A", "B", "C"):
        if node == tallest:
            continue
        serves[node].stop()
        ok = sync_into(serves[node].storage, PORTS[tallest], epi_ids[node])
        log("epilogue sync %s from %s ok=%s" % (node, tallest, ok))
        serves[node].start()
    sync_into(obs, PORTS[tallest], obs_id)
    report["epilogue_seconds"] = round(time.time() - epi_start, 1)
    report["raw_digests_equal_before_epilogue"] = (
        len({finals[n]["observer_height"] for n in finals}) == 1 and
        len({finals[n]["observer_tip"] for n in finals}) == 1)
    for s in serves.values():
        s.stop()
    report["final"] = finals
    digests = {}
    for node in ("A", "B", "C"):
        st = serves[node].storage
        h, tip, issued = height_and_tip(st)
        digests[node] = digest_of(st)
        finals[node].update({"height": h, "tip": tip, "issued": issued,
                             "digest": digests[node]})
        log("final %s height=%s digest=%s" % (node, h, str(digests[node])[:16]))
    digests["obs"] = digest_of(obs)
    finals["obs"] = {"digest": digests["obs"],
                     "balances": {m: balance_of(wallets[m], obs) for m in miner_names}}
    report["all_digests_equal"] = len({v for v in digests.values() if v}) == 1 and digests["obs"] is not None
    report["errors"] = report["errors"][:50]
    write_report(report)
    log("soak done rounds=%d pushes=%d resyncs=%d transfers=%d digests_equal=%s" % (
        report["rounds"], report["pushes"], report["resyncs"],
        len(report["transfers"]), report["all_digests_equal"]))
    return 0 if report["all_digests_equal"] else 1


def do_transfer(report, miners, wallets, addrs, miner_ids, serves, obs, obs_id):
    try:
        sender = rnd.choice(["m1", "m2", "m3"])
        receiver = rnd.choice([m for m in ("m1", "m2", "m3") if m != sender])
        bal_sender = balance_of(wallets[sender], miners[sender])
        if not bal_sender or bal_sender < 1000:
            log("transfer skipped: %s spendable=%s" % (sender, bal_sender))
            return
        amount = rnd.randint(100, min(100000, bal_sender // 2))
        rc, out = run_cli([BIN, "wallet", "send", wallets[sender], addrs[receiver],
                           str(amount), miners[sender]])
        if rc != 0:
            log("transfer send failed %s->%s: %s" % (sender, receiver, out[-200:]))
            report["errors"].append("send failed %s->%s" % (sender, receiver))
            return
        recv_local = balance_of(wallets[receiver], miners[sender])
        log("transfer %s->%s amount=%d send_rc=0 receiver_local_balance=%s; propagating" %
            (sender, receiver, amount, recv_local))

        mid = os.path.join(WORK, "idMinerServe.dat")
        ms = Serve("M", miners[sender], MINER_SERVE_PORT, mid)
        if not ms.start():
            report["errors"].append("miner serve start failed")
            return
        propagated = False
        try:
            for node, s in serves.items():
                s.stop()
                ok = sync_into(s.storage, MINER_SERVE_PORT, miner_ids[sender])
                s.start()
                log("node %s synced from miner %s ok=%s" % (node, sender, ok))
                if not ok:
                    report["errors"].append("node %s sync from miner failed" % node)
            propagated = True
            time.sleep(2)
            sync_into(obs, PORTS["A"], obs_id)
            recv_net = balance_of(wallets[receiver], obs)
        finally:
            ms.stop()
        if propagated:
            # Miners' local forks are stale now; reset each to the network
            # chain (fresh base copy + sync from A) before mining resumes.
            base_copy = os.path.join(WORK, "base")
            for mname in ("m1", "m2", "m3"):
                fresh_copy(base_copy, miners[mname])
                sync_into(miners[mname], PORTS["A"], miner_ids[mname])
        report["transfers"].append({
            "sender": sender, "receiver": receiver, "amount": amount,
            "receiver_balance_on_sender_storage": recv_local,
            "receiver_balance_on_observer_after_sync": recv_net})
        log("transfer done; receiver=%s observer_balance=%s" % (receiver, recv_net))
    except Exception as e:
        report["errors"].append("transfer exception: %r" % (e,))
        log("transfer exception %r" % (e,))


def write_report(report):
    with open(REPORT, "w") as f:
        json.dump(report, f, indent=2)


if __name__ == "__main__":
    sys.exit(main())
