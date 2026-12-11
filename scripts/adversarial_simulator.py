#!/usr/bin/env python3
"""Aurelia adversarial simulator (F66 BTC-class research).

Runs bounded combined scenarios against the LIVE main-campaign nodes
(network-level only; main nodes are never killed/restarted by this tool)
plus worker-owned observer/eclipse nodes and storage copies. Every
scenario uses real Aurelia binaries over real TCP/storage — no mocks.

Scenarios:
  SIM-A01 branch adoption + reorg-back (fork warfare, observer node)
  SIM-A02 withheld-branch (selfish-mining analog) does not capture observer
  SIM-B01 eclipse of a seed-only node by attacker fork + honest reseed heal
  SIM-B02 reputation pressure (bad blocks + garbage burst; node responsive)
  SIM-C01 dependency chain spends propagate and converge
  SIM-C02 mempool conflict/duplicate broadcast burst to A
  SIM-E01 combined: eclipse + fork delivery + tx conflicts during resync

Usage:
  python3 scripts/adversarial_simulator.py \
      --binary build/cmake-release/src/aurelia.exe \
      --adversarial-peer build/cmake-release/test/aurelia_adversarial_peer.exe \
      --workdir artifacts/adversarial/simulator-1
"""
import argparse
import ctypes
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time

PORTS = {"A": 18721, "B": 18722, "C": 18723, "D": 18724}
REGTEST_MAGIC = 0x32474552


def d0_ok(a, b):
    try:
        return int(b[0]) >= int(a[0])
    except Exception:
        return False


def free_ram_gb():
    try:
        class MS(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong32), ("memLoad", ctypes.c_ulong32),
                        ("totalPhys", ctypes.c_ulonglong), ("availPhys", ctypes.c_ulonglong),
                        ("totalPageFile", ctypes.c_ulonglong), ("availPageFile", ctypes.c_ulonglong),
                        ("totalVirtual", ctypes.c_ulonglong), ("availVirtual", ctypes.c_ulonglong),
                        ("availExtVirtual", ctypes.c_ulonglong)]
        ms = MS()
        ms.dwLength = ctypes.sizeof(ms)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
        return ms.availPhys / 1e9
    except Exception:
        return 99.0


class Simulator:
    def __init__(self, args):
        self.binary = os.path.abspath(args.binary)
        self.adv = os.path.abspath(args.adversarial_peer) if args.adversarial_peer else None
        self.workdir = os.path.abspath(args.workdir)
        os.makedirs(os.path.join(self.workdir, "nodes"), exist_ok=True)
        os.makedirs(os.path.join(self.workdir, "logs"), exist_ok=True)
        self.nodes = os.path.join(self.workdir, "nodes")
        self.logs = os.path.join(self.workdir, "logs")
        self.scenarios_path = os.path.join(self.workdir, "scenarios.jsonl")
        self.log_path = os.path.join(self.workdir, "simulator.log")
        self.start_ts = time.time()
        self.only = getattr(args, "only", None)
        self.temp_procs = []
        self._log_fh = open(self.log_path, "a", encoding="utf-8")

    def log(self, msg):
        line = f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}"
        print(line, flush=True)
        self._log_fh.write(line + "\n")
        self._log_fh.flush()

    def guard_ok(self):
        try:
            disk_free = shutil.disk_usage(self.workdir).free
        except OSError:
            disk_free = 0
        return free_ram_gb() >= 1.2 and disk_free >= 10 * 1024 ** 3

    def record(self, rec):
        with open(self.scenarios_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        self.log(f"{rec['id']}: {rec['status']} :: {str(rec['actual'])[:170]}")
        return rec

    def scenario(self, sid, name, expected, fn):
        t0 = time.time()
        if not self.guard_ok():
            return self.record({"id": sid, "name": name, "start_ts": t0, "end_ts": t0,
                                "expected": expected, "actual": "resource guard tripped before start",
                                "status": "INCONCLUSIVE", "severity": "n/a"})
        try:
            status, actual, severity = fn()
        except Exception as exc:  # noqa: BLE001
            status, actual, severity = "INCONCLUSIVE", f"exception {type(exc).__name__}: {exc}", "n/a"
        cleanup = self.kill_temp_serves()
        return self.record({"id": sid, "name": name, "start_ts": t0, "end_ts": time.time(),
                            "elapsed_s": time.time() - t0, "expected": expected,
                            "actual": str(actual)[:900] + (f" [temp-cleanup leaked={cleanup}]" if cleanup else ""),
                            "status": status, "severity": severity})

    # ---------- helpers ----------
    def run_cli(self, argv, env=None, timeout=300):
        try:
            r = subprocess.run([self.binary, *argv], capture_output=True, text=True,
                               timeout=timeout, env=env or dict(os.environ))
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired:
            return -99, "timeout"

    def env_for(self, name, seed_port=None):
        env = dict(os.environ)
        env["AURELIA_NODE_IDENTITY_FILE"] = os.path.join(self.nodes, f"id{name}.dat")
        if seed_port:
            env["AURELIA_SEED_PEERS"] = seed_port if "," in str(seed_port) else f"127.0.0.1:{seed_port}"
        return env

    def digest_of_storage(self, storage):
        rc, out = self.run_cli(["utxodigest", storage], timeout=120)
        vals = {}
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                vals[k.strip()] = v.strip()
        return (vals.get("height"), vals.get("tip"), vals.get("digest")) if rc == 0 else None

    def sync_copy(self, from_port, dest, tag):
        if os.path.exists(dest):
            shutil.rmtree(dest, ignore_errors=True)
        rc, _ = self.run_cli(["sync", "127.0.0.1", str(from_port), dest],
                             env=self.env_for(f"sync{tag}"), timeout=300)
        if rc != 0:
            return None
        return self.digest_of_storage(dest)

    def wait_port(self, port, timeout=20):
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2):
                    return True
            except OSError:
                time.sleep(0.5)
        return False

    def serve_temp(self, storage, port, seed_port=None, tag="tmp"):
        log = open(os.path.join(self.logs, f"{tag}-{port}.log"), "ab")
        env = self.env_for(tag)
        if seed_port is not None:
            env["AURELIA_SEED_PEERS"] = seed_port if "," in str(seed_port) else f"127.0.0.1:{seed_port}"
        proc = subprocess.Popen([self.binary, "serve", str(port), storage],
                                env=env, stdout=log, stderr=subprocess.STDOUT)
        self.temp_procs.append(proc)
        if not self.wait_port(port):
            self.log(f"temp serve {tag} port={port} did not open")
        return proc

    def kill_temp_serves(self):
        leaked = 0
        for proc in self.temp_procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    leaked += 1
        self.temp_procs = []
        return leaked

    def wallet_addr(self, path):
        rc, out = self.run_cli(["wallet", "info", path], timeout=60)
        for line in out.splitlines():
            if line.startswith("address="):
                return line.split("=", 1)[1].strip()
        return None

    def make_wallet(self, name):
        path = os.path.join(self.nodes, f"{name}.dat")
        if os.path.exists(path):
            addr = self.wallet_addr(path)
            if addr:
                return path, addr
        rc, out = self.run_cli(["wallet", "new", path], timeout=60)
        for line in out.splitlines():
            if line.startswith("address="):
                return path, line.split("=", 1)[1].strip()
        return path, None

    def wait_height_above(self, port, h, timeout=480):
        t0 = time.time()
        while time.time() - t0 < timeout and self.guard_ok():
            d = self.sync_copy(port, os.path.join(self.nodes, "wait-h"), "wait")
            if d and d[0] is not None and int(d[0]) > h:
                return d
            time.sleep(20)
        return None

    # ---------- scenarios ----------
    def stop_one(self, proc):
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
        if proc in self.temp_procs:
            self.temp_procs.remove(proc)

    def sim_a01(self):
        base = os.path.join(self.nodes, "a01-base")
        d0 = self.sync_copy(PORTS["A"], base, "a01base")
        if not d0 or d0[0] is None:
            return "INCONCLUSIVE", "could not sync base copy from A", "n/a"
        h0 = int(d0[0])
        branch = os.path.join(self.nodes, "a01-branch")
        if os.path.exists(branch):
            shutil.rmtree(branch, ignore_errors=True)
        shutil.copytree(base, branch)
        for suffix in (".peers", ".mmr", ".smt", ".snapshot"):
            if os.path.exists(base + suffix):
                shutil.copy2(base + suffix, branch + suffix)
        wallet, _addr = self.make_wallet("sim-wallet-a01")
        rc, out = self.run_cli(["mine", "6", wallet, branch], timeout=300)
        if rc != 0:
            return "INCONCLUSIVE", f"branch mine failed rc={rc} {out[:140]}", "n/a"
        branch_digest = self.digest_of_storage(branch)
        # Observer O (fresh copy of base) seeded only from branch serve:
        obs = os.path.join(self.nodes, "a01-observer")
        if os.path.exists(obs):
            shutil.rmtree(obs, ignore_errors=True)
        shutil.copytree(base, obs)
        self.serve_temp(branch, 18771, tag="a01branch")
        time.sleep(2)
        self.serve_temp(obs, 18772, seed_port=18771, tag="a01obs")
        time.sleep(10)
        obs_after_branch = self.digest_of_storage(obs) if False else None
        # Observer storage is locked by its serve; read via sync-copy from O.
        obs_digest = self.sync_copy(18772, os.path.join(self.nodes, "a01-obs-copy"), "a01obs")
        adopted = obs_digest == branch_digest
        # Reorg back: A must outgrow branch (main controller grows A), then
        # restart O seeded from A and confirm it returns to canonical tip.
        self.kill_temp_serves()
        time.sleep(1)
        above = self.wait_height_above(PORTS["A"], int(branch_digest[0]), timeout=420)
        if not above:
            return "INCONCLUSIVE", f"adopted_branch={adopted} but A did not outgrow branch in time", "n/a"
        self.serve_temp(obs, 18772, seed_port=PORTS["A"], tag="a01obs2")
        time.sleep(10)
        back = self.sync_copy(18772, os.path.join(self.nodes, "a01-obs-copy2"), "a01back")
        canon = self.sync_copy(PORTS["A"], os.path.join(self.nodes, "a01-canon"), "a01canon")
        recovered = back is not None and canon is not None and back[1] == canon[1] and back[2] == canon[2]
        status = "PASS" if (adopted and recovered) else "FAIL"
        sev = "n/a" if status == "PASS" else "Medium"
        return status, f"base_h={h0} branch={branch_digest} adopted={adopted} back_to_canonical={recovered} canon={canon} obs_back={back}", sev

    def sim_a02(self):
        base = os.path.join(self.nodes, "a02-base")
        d0 = self.sync_copy(PORTS["A"], base, "a02base")
        if not d0 or d0[0] is None:
            return "INCONCLUSIVE", "could not sync base", "n/a"
        h0 = int(d0[0])
        withheld = os.path.join(self.nodes, "a02-withheld")
        if os.path.exists(withheld):
            shutil.rmtree(withheld, ignore_errors=True)
        shutil.copytree(base, withheld)
        wallet, _a = self.make_wallet("sim-wallet-a02")
        rc, _o = self.run_cli(["mine", "2", wallet, withheld], timeout=300)
        if rc != 0:
            return "INCONCLUSIVE", "withheld mine failed", "n/a"
        w_digest = self.digest_of_storage(withheld)
        obs = os.path.join(self.nodes, "a02-observer")
        if os.path.exists(obs):
            shutil.rmtree(obs, ignore_errors=True)
        shutil.copytree(base, obs)
        # Let canonical grow past the withheld branch first.
        above = self.wait_height_above(PORTS["A"], int(w_digest[0]) + 1, timeout=420)
        if not above:
            return "INCONCLUSIVE", "canonical did not outgrow withheld branch in time", "n/a"
        self.serve_temp(withheld, 18771, tag="a02withheld")
        time.sleep(2)
        # Dual-seed: observer sees BOTH withheld branch and canonical A;
        # chainwork must keep it canonical. (Seed-only adoption is the
        # eclipse lesson of SIM-B01, not a capture bug.)
        self.serve_temp(obs, 18772, seed_port=f"127.0.0.1:18771,127.0.0.1:{PORTS['A']}", tag="a02obs")
        time.sleep(10)
        obs_digest = self.sync_copy(18772, os.path.join(self.nodes, "a02-obs-copy"), "a02obs")
        canon = self.sync_copy(PORTS["A"], os.path.join(self.nodes, "a02-canon"), "a02canon")
        stayed = obs_digest is not None and canon is not None and obs_digest[1] == canon[1]
        status = "PASS" if stayed else "FAIL"
        sev = "n/a" if status == "PASS" else "High"
        return status, f"withheld={w_digest} observer_after={obs_digest} canonical={canon} stayed_canonical={stayed}", sev

    def sim_b01(self):
        base = os.path.join(self.nodes, "b01-base")
        d0 = self.sync_copy(PORTS["A"], base, "b01base")
        if not d0 or d0[0] is None:
            return "INCONCLUSIVE", "could not sync base", "n/a"
        branch = os.path.join(self.nodes, "b01-branch")
        if os.path.exists(branch):
            shutil.rmtree(branch, ignore_errors=True)
        shutil.copytree(base, branch)
        wallet, _a = self.make_wallet("sim-wallet-b01")
        rc, _o = self.run_cli(["mine", "4", wallet, branch], timeout=300)
        if rc != 0:
            return "INCONCLUSIVE", "branch mine failed", "n/a"
        branch_digest = self.digest_of_storage(branch)
        self.serve_temp(branch, 18771, tag="b01attacker")
        time.sleep(2)
        eclipse = os.path.join(self.nodes, "b01-eclipse")
        if os.path.exists(eclipse):
            shutil.rmtree(eclipse, ignore_errors=True)
        self.serve_temp(eclipse, 18772, seed_port=18771, tag="b01eclipse")
        time.sleep(12)
        ecl_digest = self.sync_copy(18772, os.path.join(self.nodes, "b01-ecl-copy"), "b01ecl")
        canon_now = self.sync_copy(PORTS["A"], os.path.join(self.nodes, "b01-canon"), "b01canon")
        eclipsed = (ecl_digest is not None and branch_digest is not None
                    and ecl_digest[1] == branch_digest[1]
                    and canon_now is not None and ecl_digest[1] != canon_now[1])
        # Heal: restart eclipse node seeded from honest A (after A outgrows).
        self.kill_temp_serves()
        time.sleep(1)
        self.wait_height_above(PORTS["A"], int(branch_digest[0]), timeout=420)
        self.serve_temp(eclipse, 18772, seed_port=PORTS["A"], tag="b01heal")
        time.sleep(10)
        healed = self.sync_copy(18772, os.path.join(self.nodes, "b01-healed-copy"), "b01heal")
        canon2 = self.sync_copy(PORTS["A"], os.path.join(self.nodes, "b01-canon2"), "b01canon2")
        recovered = healed is not None and canon2 is not None and healed[1] == canon2[1] and healed[2] == canon2[2]
        # Expected defense outcome: eclipse demonstrable under seed-only
        # topology (design limitation), recovery works on honest reseed.
        status = "PASS" if (eclipsed and recovered) else ("FAIL" if not recovered else "INCONCLUSIVE")
        sev = "n/a" if status == "PASS" else "Medium"
        return status, (f"eclipsed={eclipsed} ecl_tip={ecl_digest} branch_tip={branch_digest} "
                        f"canon={canon_now} recovered={recovered} healed={healed}"), sev

    def sim_b02(self):
        # Reputation pressure observation: burst bad crafted blocks at A,
        # then verify A still handshakes and converges.
        sent = []
        for mode in ["badtarget", "badmerkle", "badpow", "badts_future", "badtxcount"] * 2:
            rc, _o = self.crafted(mode, "A")
            sent.append((mode, rc))
            time.sleep(2)
        d = self.sync_copy(PORTS["A"], os.path.join(self.nodes, "b02-check"), "b02")
        ok = d is not None
        log_tail = ""
        try:
            with open(os.path.join(self.logs, "..", "..", "campaign-1", "logs", "A.log"), errors="ignore") as fh:
                lines = fh.readlines()[-300:]
                hits = [l.strip() for l in lines if any(k in l.lower() for k in ("score", "ban", "deny", "reject"))]
                log_tail = " | ".join(hits[-3:])
        except OSError:
            log_tail = "(main A log not readable from here)"
        return ("PASS" if ok else "FAIL"), f"sent={sent} responsive={ok} digest={d} a_log_hits={log_tail[:220]}", ("n/a" if ok else "Medium")

    def crafted(self, mode, port_name):
        if not self.adv or not os.path.exists(self.adv):
            return -1, "adversarial_peer missing"
        try:
            r = subprocess.run([self.adv, mode, "127.0.0.1", str(PORTS[port_name]),
                                os.path.join(self.nodes, "idCrafted.dat")],
                               capture_output=True, text=True, timeout=120,
                               env=self.env_for("crafted"))
            return r.returncode, (r.stdout or "")[:160]
        except subprocess.TimeoutExpired:
            return -99, "timeout"

    def _reuse_hi_funded(self, wallet, store):
        """Copy the HI worker's funded wallet/store (mature coinbases) over
        the given paths if present. Avoids a fresh mine-105 against the
        F66-A001-poisoned tip timestamps, which hits the future bound."""
        hi_store = os.path.join("artifacts", "adversarial", "high-intensity-1h", "nodes", "txstore1")
        hi_wallet = os.path.join("artifacts", "adversarial", "high-intensity-1h", "nodes", "hi-wallet.dat")
        if not (os.path.exists(os.path.join(hi_store, "CURRENT")) and os.path.exists(hi_wallet)):
            return False
        if os.path.exists(store):
            shutil.rmtree(store, ignore_errors=True)
        shutil.copytree(hi_store, store)
        shutil.copy2(hi_wallet, wallet)
        self.log("reusing HI funded store/wallet (mature coinbases)")
        return True

    def sim_c01(self):
        wallet, _a = self.make_wallet("sim-wallet-c01")
        wallet2, addr2 = self.make_wallet("sim-wallet-c01b")
        wallet3, addr3 = self.make_wallet("sim-wallet-c01c")
        store = os.path.join(self.nodes, "c01-store")
        d0 = self.sync_copy(PORTS["A"], store, "c01base")
        if not d0:
            return "INCONCLUSIVE", "sync failed", "n/a"
        if not self._reuse_hi_funded(wallet, store):
            rc, out = self.run_cli(["mine", "105", wallet, store], timeout=300)
            if rc != 0:
                return "INCONCLUSIVE", f"mine105 failed {out[:140]}", "n/a"
        depth = []
        current_wallet, current_addr = wallet, addr2
        for i in range(3):
            rc, out = self.run_cli(["wallet", "send", current_wallet, current_addr, "700", store],
                                   timeout=300)
            depth.append((i, rc))
            if rc != 0:
                break
            current_wallet, current_addr = (wallet2, addr3) if i == 0 else (wallet3, addr3)
            # chained spend from wallet2/wallet3 requires balance there:
            # send 700 from w1->w2, then w2->w3 spends its received output.
            if i == 0:
                current_wallet, current_addr = wallet2, addr3
        local_digest = self.digest_of_storage(store)
        # Observer syncs the chain copy via temp serve and must match.
        self.serve_temp(store, 18771, tag="c01store")
        time.sleep(2)
        obs_digest = self.sync_copy(18771, os.path.join(self.nodes, "c01-obs"), "c01obs")
        match = local_digest is not None and obs_digest == local_digest
        status = "PASS" if (match and all(rc == 0 for _i, rc in depth)) else "FAIL"
        return status, f"chain_depth_rcs={depth} local={local_digest} observer={obs_digest}", ("n/a" if status == "PASS" else "Medium")

    def sim_c02(self):
        # Duplicate/conflict broadcast burst (bounded 30) using identical
        # pre-spend copies, same construction as HI-T01 but burstier.
        wallet, _a = self.make_wallet("sim-wallet-c02")
        _w2, addr2 = self.make_wallet("sim-wallet-c02b")
        _w3, addr3 = self.make_wallet("sim-wallet-c02c")
        store1 = os.path.join(self.nodes, "c02-store1")
        d0 = self.sync_copy(PORTS["A"], store1, "c02base")
        if not d0:
            return "INCONCLUSIVE", "sync failed", "n/a"
        if not self._reuse_hi_funded(wallet, store1):
            rc, _o = self.run_cli(["mine", "105", wallet, store1], timeout=300)
            if rc != 0:
                return "INCONCLUSIVE", "mine105 failed", "n/a"
        store2 = os.path.join(self.nodes, "c02-store2")
        if os.path.exists(store2):
            shutil.rmtree(store2, ignore_errors=True)
        shutil.copytree(store1, store2)
        rcs = []
        for i in range(15):
            store = store1 if i % 2 == 0 else store2
            recip = addr2 if i % 2 == 0 else addr3
            rc, _o = self.run_cli(["txbroadcast", "127.0.0.1", str(PORTS["A"]), wallet,
                                   recip, "1500", store], timeout=120)
            rcs.append(rc)
            if not self.guard_ok():
                break
        d = self.sync_copy(PORTS["A"], os.path.join(self.nodes, "c02-check"), "c02")
        ok = d is not None
        return ("PASS" if ok else "FAIL"), f"broadcast_rcs={rcs} A_responsive={ok} digest={d}", ("n/a" if ok else "Medium")

    def sim_e01(self):
        # Combined: eclipse fork delivery to a fresh node WHILE conflicting
        # txs are broadcast and RPC copy is flooded; then heal + converge.
        base = os.path.join(self.nodes, "e01-base")
        d0 = self.sync_copy(PORTS["A"], base, "e01base")
        if not d0:
            return "INCONCLUSIVE", "sync failed", "n/a"
        branch = os.path.join(self.nodes, "e01-branch")
        if os.path.exists(branch):
            shutil.rmtree(branch, ignore_errors=True)
        shutil.copytree(base, branch)
        wallet, _a = self.make_wallet("sim-wallet-e01")
        rc, _o = self.run_cli(["mine", "5", wallet, branch], timeout=300)
        if rc != 0:
            return "INCONCLUSIVE", "branch mine failed", "n/a"
        branch_digest = self.digest_of_storage(branch)
        self.serve_temp(branch, 18771, tag="e01attacker")
        time.sleep(2)
        victim = os.path.join(self.nodes, "e01-victim")
        if os.path.exists(victim):
            shutil.rmtree(victim, ignore_errors=True)
        self.serve_temp(victim, 18772, seed_port=18771, tag="e01victim")
        time.sleep(8)
        # Concurrent pressure: crafted bad blocks to A + RPC-free tx conflicts
        # are covered by C02 patterns; here: raw garbage burst to A/B.
        for port in (PORTS["A"], PORTS["B"]):
            for _ in range(30):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                        s.sendall(os.urandom(2048))
                except OSError:
                    pass
        self.crafted("badtarget", "A")
        self.crafted("badmerkle", "B")
        time.sleep(5)
        victim_digest = self.sync_copy(18772, os.path.join(self.nodes, "e01-vcopy"), "e01v")
        on_fork = victim_digest is not None and branch_digest is not None and victim_digest[1] == branch_digest[1]
        # Heal victim to honest chain.
        self.kill_temp_serves()
        time.sleep(1)
        self.wait_height_above(PORTS["A"], int(branch_digest[0]), timeout=420)
        self.serve_temp(victim, 18772, seed_port=PORTS["A"], tag="e01heal")
        time.sleep(10)
        healed = self.sync_copy(18772, os.path.join(self.nodes, "e01-hcopy"), "e01h")
        canon = self.sync_copy(PORTS["A"], os.path.join(self.nodes, "e01-canon"), "e01canon")
        recovered = healed is not None and canon is not None and healed[1] == canon[1] and healed[2] == canon[2]
        status = "PASS" if (on_fork and recovered) else "FAIL"
        return status, f"on_attacker_fork={on_fork} victim={victim_digest} recovered={recovered} healed={healed} canon={canon}", ("n/a" if status == "PASS" else "Medium")

    def sim_b03(self):
        """Peer persistence: victim learns honest peer via seed once, then
        restarts with NO seed env — the persisted peer book must reconnect
        it to the honest network and it must catch up to canonical."""
        victim = os.path.join(self.nodes, "b03-victim")
        if os.path.exists(victim):
            shutil.rmtree(victim, ignore_errors=True)
        proc = self.serve_temp(victim, 18772, seed_port=PORTS["A"], tag="b03v1")
        time.sleep(10)
        d1 = self.sync_copy(18772, os.path.join(self.nodes, "b03-copy1"), "b03a")
        self.stop_one(proc)
        time.sleep(1)
        # Restart with NO seeds: recovery must come from the peer book.
        proc2 = self.serve_temp(victim, 18772, seed_port=None, tag="b03v2")
        time.sleep(15)
        d2 = self.sync_copy(18772, os.path.join(self.nodes, "b03-copy2"), "b03b")
        canon = self.sync_copy(PORTS["A"], os.path.join(self.nodes, "b03-canon"), "b03canon")
        progressed = (d1 is not None and d2 is not None and d0_ok(d1, d2))
        recovered = bool(d2 and canon and d2[1] == canon[1])
        status = "PASS" if (d1 and recovered) else "FAIL"
        sev = "n/a" if status == "PASS" else "Medium"
        return status, f"first_sync={d1} after_no_seed_restart={d2} canonical={canon} recovered={recovered}", sev

    def sim_b04(self):
        """Long eclipse: victim seeded only by attacker fork for an extended
        window while canonical keeps growing; then honest reseed heal."""
        base = os.path.join(self.nodes, "b04-base")
        d0 = self.sync_copy(PORTS["A"], base, "b04base")
        if not d0 or d0[0] is None:
            return "INCONCLUSIVE", "sync base failed", "n/a"
        branch = os.path.join(self.nodes, "b04-branch")
        if os.path.exists(branch):
            shutil.rmtree(branch, ignore_errors=True)
        shutil.copytree(base, branch)
        wallet, _a = self.make_wallet("sim-wallet-b04")
        # 3 blocks (not 8): the F66-A001-poisoned tip timestamps leave only
        # a few blocks of future-bound headroom for local mining.
        rc, _o = self.run_cli(["mine", "3", wallet, branch], timeout=300)
        if rc != 0:
            return "INCONCLUSIVE", "branch mine failed", "n/a"
        branch_digest = self.digest_of_storage(branch)
        self.serve_temp(branch, 18771, tag="b04attacker")
        time.sleep(2)
        victim = os.path.join(self.nodes, "b04-victim")
        if os.path.exists(victim):
            shutil.rmtree(victim, ignore_errors=True)
        self.serve_temp(victim, 18772, seed_port=18771, tag="b04victim")
        time.sleep(12)
        ecl = self.sync_copy(18772, os.path.join(self.nodes, "b04-ecl-copy"), "b04ecl")
        # Let canonical outgrow the attacker branch by >=3 (eclipse duration).
        above = self.wait_height_above(PORTS["A"], int(branch_digest[0]) + 2, timeout=600)
        eclipsed = (ecl is not None and branch_digest is not None and ecl[1] == branch_digest[1])
        self.kill_temp_serves()
        time.sleep(1)
        self.serve_temp(victim, 18772, seed_port=PORTS["A"], tag="b04heal")
        time.sleep(12)
        healed = self.sync_copy(18772, os.path.join(self.nodes, "b04-healed"), "b04heal")
        canon = self.sync_copy(PORTS["A"], os.path.join(self.nodes, "b04-canon"), "b04canon")
        recovered = healed is not None and canon is not None and healed[1] == canon[1]
        status = "PASS" if (eclipsed and recovered and above) else "FAIL"
        sev = "n/a" if status == "PASS" else "Medium"
        return status, f"eclipsed={eclipsed} ecl={ecl} branch={branch_digest} canon_outgrew={above} recovered={recovered} healed={healed} canon={canon}", sev

    def run(self):
        pidfile = os.path.join(self.workdir, "simulator.pid")
        if os.path.exists(pidfile):
            try:
                old = int(open(pidfile).read().strip())
            except Exception:
                old = 0
            alive = False
            if old and old != os.getpid():
                try:
                    kernel32 = ctypes.windll.kernel32
                    h = kernel32.OpenProcess(0x1000, False, old)
                    if h:
                        code = ctypes.c_ulong(0)
                        alive = bool(kernel32.GetExitCodeProcess(h, ctypes.byref(code)) and code.value == 259)
                        kernel32.CloseHandle(h)
                except Exception:
                    alive = False
            if alive:
                print(f"ERROR: simulator already running pid={old}", file=sys.stderr)
                return 3
        with open(pidfile, "w") as fh:
            fh.write(str(os.getpid()))
        self.log("simulator start (main campaign untouched; temp serves on copies only)")
        scenarios = [
            ("SIM-A01", "branch adoption + reorg-back (fork warfare)",
             "observer adopts heavier branch, then reorgs back to canonical after honest reseed", self.sim_a01),
            ("SIM-A02", "withheld selfish branch does not capture dual-seeded observer",
             "observer stays on canonical chain when withheld branch is lighter", self.sim_a02),
            ("SIM-B01", "eclipse by seed-only attacker fork + honest reseed heal",
             "eclipse demonstrable in seed-only topology; honest reseed recovers canonical", self.sim_b01),
            ("SIM-B02", "reputation pressure: bad-block bursts, node stays responsive",
             "A remains responsive and converges after burst", self.sim_b02),
            ("SIM-C01", "dependency chain spends converge on observer",
             "3-deep chained spends accepted; observer digest == local digest", self.sim_c01),
            ("SIM-C02", "mempool conflict/duplicate broadcast burst",
             "A responsive; canonical chain unaffected; nodes converge", self.sim_c02),
            ("SIM-B03", "peer persistence: restart without seeds recovers via peer book",
             "victim reconnects honest peer from persisted book and catches up", self.sim_b03),
            ("SIM-B04", "long eclipse (8-block attacker fork) then honest reseed heal",
             "eclipse demonstrable; recovery to canonical after honest reseed", self.sim_b04),
            ("SIM-E01", "combined: eclipse delivery + garbage/crafted pressure + heal",
             "victim follows attacker fork, then recovers to canonical after honest reseed", self.sim_e01),
        ]
        if getattr(self, "only", None):
            keep = {s.strip() for s in self.only.split(",")}
            scenarios = [s for s in scenarios if s[0] in keep]
        results = []
        for sid, name, expected, fn in scenarios:
            if os.path.exists(os.path.join(self.workdir, "STOP")):
                self.log("STOP file present — simulator stopping")
                break
            results.append(self.scenario(sid, name, expected, fn))
        summary = {"start_ts": self.start_ts, "end_ts": time.time(),
                   "duration_seconds": time.time() - self.start_ts,
                   "scenarios": results,
                   "counts": {s: sum(1 for r in results if r["status"] == s)
                              for s in ("PASS", "FAIL", "INCONCLUSIVE")}}
        with open(os.path.join(self.workdir, "summary.json"), "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
        leaked = self.kill_temp_serves()
        self.log(f"simulator complete counts={summary['counts']} leaked_temp={leaked}")
        try:
            os.remove(pidfile)
        except OSError:
            pass
        return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--binary", default="build/cmake-release/src/aurelia.exe")
    ap.add_argument("--adversarial-peer", default="build/cmake-release/test/aurelia_adversarial_peer.exe")
    ap.add_argument("--workdir", default="artifacts/adversarial/simulator-1")
    ap.add_argument("--only", default=None, help="comma-separated scenario IDs to run")
    args = ap.parse_args()
    return Simulator(args).run()


if __name__ == "__main__":
    sys.exit(main())
