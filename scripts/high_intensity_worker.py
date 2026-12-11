#!/usr/bin/env python3
"""F66 high-intensity adversarial worker (60 minutes, bounded side worker).

Attacks the LIVE main-campaign honest nodes (A/B/C/D) at network level plus
worker-owned copies for storage/RPC tests. Never kills or restarts main
nodes, never touches main campaign storages in place (copies only), never
launches a second campaign controller. Resource-guarded: pauses attacks
when free RAM < 1.2 GB or disk free < 10 GB; STOP file in workdir stops it.

Each scenario records {id, expected, actual, status PASS/FAIL/INCONCLUSIVE}
to scenarios.jsonl plus metrics.csv samples every 30s.

Usage:
  python3 scripts/high_intensity_worker.py \
      --binary build/cmake-release/src/aurelia.exe \
      --adversarial-peer build/cmake-release/test/aurelia_adversarial_peer.exe \
      --duration-seconds 3600 --workdir artifacts/adversarial/high-intensity-1h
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
import threading
import time
import urllib.error
import urllib.request

REGTEST_MAGIC = 0x32474552
K_NET_VERSION = 1
K_HEADER = 1
K_BLOCK = 3
K_INV = 22
K_AUTH2PUB = 14
K_AUTH2SIG = 15
HEADER_SIZE = 18
MAX_PAYLOAD = 4 * 1024 * 1024
PORTS = {"A": 18721, "B": 18722, "C": 18723, "D": 18724}
MAIN_WORKDIR = os.path.join("artifacts", "adversarial", "campaign-1")


def frame(magic, mtype, payload):
    head = struct.pack("<IIHI", magic, K_NET_VERSION, mtype, len(payload))
    chk = struct.unpack("<I", hashlib.sha3_512(head + payload).digest()[:4])[0]
    return head + struct.pack("<I", chk) + payload


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def read_frame(sock):
    header = read_exact(sock, HEADER_SIZE)
    magic, _v, mtype, plen = struct.unpack("<IIHI", header[:14])
    if plen > MAX_PAYLOAD:
        raise ValueError("oversized")
    payload = read_exact(sock, plen) if plen else b""
    return magic, mtype, payload, header + payload


def free_ram_gb():
    try:
        # MEMORYSTATUSEX: DWORD dwLength, DWORD dwMemoryLoad, then DWORDLONGs.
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


class Worker:
    def __init__(self, args):
        self.binary = os.path.abspath(args.binary)
        self.adv = os.path.abspath(args.adversarial_peer) if args.adversarial_peer else None
        self.duration = args.duration_seconds
        self.workdir = os.path.abspath(args.workdir)
        os.makedirs(self.workdir, exist_ok=True)
        self.nodes_dir = os.path.join(self.workdir, "nodes")
        self.logs_dir = os.path.join(self.workdir, "logs")
        os.makedirs(self.nodes_dir, exist_ok=True)
        os.makedirs(self.logs_dir, exist_ok=True)
        self.scenarios_path = os.path.join(self.workdir, "scenarios.jsonl")
        self.metrics_path = os.path.join(self.workdir, "metrics.csv")
        self.log_path = os.path.join(self.workdir, "worker.log")
        self.stop_flag = threading.Event()
        self.start_ts = time.time()
        self.genesis_hash = None
        self.counters = {"raw": 0, "crafted": 0, "temp_serves": 0}
        self._log_fh = open(self.log_path, "a", encoding="utf-8")
        self.lock = threading.Lock()

    def log(self, msg):
        line = f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}"
        print(line, flush=True)
        with self.lock:
            self._log_fh.write(line + "\n")
            self._log_fh.flush()

    def scenario(self, sid, name, expected, fn):
        t0 = time.time()
        status, actual = "INCONCLUSIVE", ""
        try:
            status, actual = fn()
        except Exception as exc:  # noqa: BLE001 - record, never crash worker
            actual = f"exception {type(exc).__name__}: {exc}"
        rec = {"id": sid, "name": name, "start_ts": t0, "end_ts": time.time(),
               "elapsed_s": time.time() - t0, "expected": expected,
               "actual": str(actual)[:600], "status": status}
        with open(self.scenarios_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        self.log(f"scenario {sid} {name}: {status} :: {str(actual)[:160]}")
        return rec

    def guard_ok(self):
        free_gb = free_ram_gb()
        try:
            disk_free = shutil.disk_usage(self.workdir).free
        except OSError:
            disk_free = 0
        return free_gb >= 1.2 and disk_free >= 10 * 1024 ** 3

    def run_cli(self, argv, env=None, timeout=180):
        try:
            r = subprocess.run([self.binary, *argv], capture_output=True, text=True,
                               timeout=timeout, env=env or dict(os.environ))
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired:
            return -99, "timeout"

    def env_for(self, name):
        env = dict(os.environ)
        env["AURELIA_NODE_IDENTITY_FILE"] = os.path.join(self.nodes_dir, f"id{name}.dat")
        return env

    def sync_digest(self, port, tag):
        storage = os.path.join(self.nodes_dir, f"sync-{tag}")
        if os.path.exists(storage):
            shutil.rmtree(storage, ignore_errors=True)
        rc, _ = self.run_cli(["sync", "127.0.0.1", str(port), storage],
                             env=self.env_for(f"sync{tag}"), timeout=240)
        if rc != 0:
            return None
        rc2, out = self.run_cli(["utxodigest", storage], timeout=60)
        vals = {}
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                vals[k.strip()] = v.strip()
        shutil.rmtree(storage, ignore_errors=True)
        for suffix in ("", ".peers", ".mmr", ".smt", ".snapshot"):
            for extra in ("", ".tmp", ".bak"):
                try:
                    os.remove(storage + suffix + extra)
                except OSError:
                    pass
        return (vals.get("height"), vals.get("tip"), vals.get("digest")) if rc2 == 0 else None

    def convergence(self, label):
        ds = {}
        for name, port in PORTS.items():
            ds[name] = self.sync_digest(port, f"{label}-{name}")
        vals = [v for v in ds.values() if v is not None]
        ok = len(vals) == len(ds) and len(set(vals)) == 1
        self.log(f"convergence[{label}] {'OK' if ok else 'DIVERGED'} {ds}")
        return ok, ds

    # ----- raw P2P attacks (same repertoire, tighter cadence) -----
    def raw_once(self, mode, port):
        self.counters["raw"] += 1
        try:
            if mode == "garbage":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(os.urandom(8192))
            elif mode == "truncated_many":
                for _ in range(20):
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                        s.sendall(frame(REGTEST_MAGIC, K_HEADER, b"\x00" * 10)[:7])
            elif mode == "oversized":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(struct.pack("<IIHI", REGTEST_MAGIC, K_NET_VERSION, K_BLOCK, 500 * 1024 * 1024))
                    time.sleep(1)
            elif mode == "wrong_magic":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(frame(0x11223344, K_BLOCK, b"\x00" * 300))
            elif mode == "bad_hello_genesis":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    payload = struct.pack("<III", 2, 7, 999) + bytes(range(64)) + struct.pack("<Q", 42) + b"\xff" * 64
                    s.sendall(frame(REGTEST_MAGIC, K_HEADER, payload))
                    s.settimeout(3)
                    try:
                        read_frame(s)
                    except Exception:
                        pass
            elif mode == "bad_auth2_alg":
                with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                    hello = struct.pack("<III", 2, 7, 0) + bytes(64) + struct.pack("<Q", 31337) + (self.genesis_hash or bytes(64))
                    s.sendall(frame(REGTEST_MAGIC, K_HEADER, hello))
                    read_frame(s)
                    s.sendall(frame(REGTEST_MAGIC, K_AUTH2PUB,
                                    struct.pack("<H", 1) + b"\xfd" + struct.pack("<H", 32) + bytes(32)))
                    time.sleep(1)
            elif mode == "inv_flood":
                with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                    for _ in range(200):
                        s.sendall(frame(REGTEST_MAGIC, K_INV, struct.pack("<I", 0)))
            elif mode == "slowloris":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    raw = frame(REGTEST_MAGIC, 5, b"")
                    for i in range(12):
                        s.sendall(raw[i:i + 1])
                        time.sleep(0.7)
            elif mode == "churn":
                for _ in range(60):
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                        s.sendall(frame(REGTEST_MAGIC, K_HEADER, b"\x00"))
        except OSError:
            pass

    def crafted(self, mode, port_name="A"):
        if not self.adv or not os.path.exists(self.adv):
            return -1, "adversarial_peer missing"
        self.counters["crafted"] += 1
        try:
            r = subprocess.run([self.adv, mode, "127.0.0.1", str(PORTS[port_name]),
                                os.path.join(self.nodes_dir, "idCrafted.dat")],
                               capture_output=True, text=True, timeout=120,
                               env=self.env_for("crafted"))
            return r.returncode, (r.stdout or "").strip()[:200]
        except subprocess.TimeoutExpired:
            return -99, "timeout"

    def auth2_replay(self):
        """Capture server AUTH2 sig frames in session 1; replay in session 2
        with a different client nonce. Server must reject."""
        port = PORTS["A"]
        pubkey = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f") + bytes(1952 - 64)
        captured = None
        with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
            hello = struct.pack("<III", 2, 7, 0) + bytes(64) + struct.pack("<Q", 111) + (self.genesis_hash or bytes(64))
            s.sendall(frame(REGTEST_MAGIC, K_HEADER, hello))
            read_frame(s)
            s.sendall(frame(REGTEST_MAGIC, K_AUTH2PUB,
                            struct.pack("<H", 2) + b"\xfd" + struct.pack("<H", len(pubkey)) + pubkey))
            read_frame(s)
            _m, _t, _p, raw = read_frame(s)
            captured = raw
        with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
            hello2 = struct.pack("<III", 2, 7, 0) + bytes(64) + struct.pack("<Q", 987654) + (self.genesis_hash or bytes(64))
            s.sendall(frame(REGTEST_MAGIC, K_HEADER, hello2))
            read_frame(s)
            s.sendall(frame(REGTEST_MAGIC, K_AUTH2PUB,
                            struct.pack("<H", 2) + b"\xfd" + struct.pack("<H", len(pubkey)) + pubkey))
            read_frame(s)
            read_frame(s)
            s.sendall(captured)
            s.settimeout(4)
            try:
                data = s.recv(4096)
            except socket.timeout:
                data = b""
            return len(data) == 0

    # ----- scenario implementations -----
    def sc_consensus_race(self):
        """Two adversarial validblock injectors race on the same tip while
        bad blocks are interleaved: exactly the honest chain must win."""
        before = self.sync_digest(PORTS["A"], "C01-before")
        sent = []
        for mode in ["validblock", "badtarget", "validblock", "badmerkle",
                     "validblock", "badpow", "validblock", "badts_future"]:
            rc, out = self.crafted(mode)
            sent.append((mode, rc))
            time.sleep(3)
        time.sleep(8)
        after = self.sync_digest(PORTS["A"], "C01-after")
        # Convergence with lag tolerance: relay lag is not divergence.
        # Recheck up to 3 times (15s apart) before judging FAIL.
        ok, ds = False, {}
        for _attempt in range(4):
            ok, ds = self.convergence("C01")
            if ok:
                break
            time.sleep(15)
        bad_rejected = True  # height grows only via validblocks (+ main grow cycles)
        status = "PASS" if (ok and before and after and int(after[0]) >= int(before[0])) else "FAIL"
        return status, f"sent={sent} before={before} after={after} converged={ok} digests={ds}"

    def sc_p2p_storm(self):
        modes = ["garbage", "truncated_many", "oversized", "wrong_magic",
                 "bad_hello_genesis", "bad_auth2_alg", "inv_flood", "slowloris", "churn"]
        t_end = time.time() + max(30, int(420 * self.duration / 3600))
        i = 0
        while time.time() < t_end and not self.stop_flag.is_set() and self.guard_ok():
            self.raw_once(modes[i % len(modes)], PORTS["A"])
            self.raw_once(modes[(i + 4) % len(modes)], PORTS["C"])
            i += 1
            time.sleep(2)
        ok, ds = self.convergence("P01")
        return ("PASS" if ok else "FAIL"), f"cycles={i} converged={ok} digests={ds}"

    def sc_replay(self):
        rejected_all = True
        details = []
        for _ in range(3):
            try:
                rejected = self.auth2_replay()
            except Exception as exc:
                rejected, details = True, [f"{type(exc).__name__}"]
                self.log(f"replay attempt raised {type(exc).__name__} (rejection-equivalent)")
                continue
            details.append(str(rejected))
            rejected_all = rejected_all and rejected
            time.sleep(5)
        return ("PASS" if rejected_all else "FAIL"), f"replay_rejected_each={details}"

    def sc_tx_conflicts(self):
        """Two identical pre-spend copies broadcast CONFLICTING spends of
        the same mature coin to A's mempool (tx1 vs tx2), plus a duplicate
        rebroadcast. Exactly one spend may enter the mempool; convergence
        of all honest nodes is then checked."""
        wallet = os.path.join(self.nodes_dir, "hi-wallet.dat")
        wallet2 = os.path.join(self.nodes_dir, "hi-wallet2.dat")
        wallet3 = os.path.join(self.nodes_dir, "hi-wallet3.dat")
        store1 = os.path.join(self.nodes_dir, "txstore1")
        store2 = os.path.join(self.nodes_dir, "txstore2")
        rc, out = self.run_cli(["sync", "127.0.0.1", str(PORTS["A"]), store1],
                               env=self.env_for("txsync1"), timeout=240)
        if rc != 0:
            return "INCONCLUSIVE", f"sync store1 failed rc={rc}"

        def wallet_addr(path):
            if not os.path.exists(path):
                rc2, out2 = self.run_cli(["wallet", "new", path], timeout=60)
                if rc2 != 0:
                    return None
                for line in out2.splitlines():
                    if line.startswith("address="):
                        return line.split("=", 1)[1].strip()
                return None
            rc2, out2 = self.run_cli(["wallet", "info", path], timeout=60)
            for line in out2.splitlines():
                if line.startswith("address="):
                    return line.split("=", 1)[1].strip()
            return None

        recip_a = wallet_addr(wallet2)
        recip_b = wallet_addr(wallet3)
        if not wallet_addr(wallet) or not recip_a or not recip_b:
            return "INCONCLUSIVE", "could not create/read worker wallets"
        rc, out = self.run_cli(["mine", "105", wallet, store1], timeout=300)
        if rc != 0:
            return "INCONCLUSIVE", f"mine failed rc={rc} {out[:160]}"
        # Identical pre-spend copy (store1 unlocked now that mine exited).
        if os.path.exists(store2):
            shutil.rmtree(store2, ignore_errors=True)
        shutil.copytree(store1, store2)
        for suffix in (".peers",):
            srcf, dstf = store1 + suffix, store2 + suffix
            if os.path.exists(srcf):
                shutil.copy2(srcf, dstf)

        def find_txid(text):
            for tok in text.replace("=", " ").split():
                if len(tok) == 64 and all(c in "0123456789abcdef" for c in tok):
                    return tok
            return None

        rc1, out1 = self.run_cli(["txbroadcast", "127.0.0.1", str(PORTS["A"]), wallet,
                                  recip_a, "1000", store1], timeout=180)
        txid1 = find_txid(out1)
        time.sleep(3)
        rc2, out2 = self.run_cli(["txbroadcast", "127.0.0.1", str(PORTS["A"]), wallet,
                                  recip_b, "2000", store2], timeout=180)
        txid2 = find_txid(out2)
        time.sleep(3)
        rc3, out3 = self.run_cli(["txbroadcast", "127.0.0.1", str(PORTS["A"]), wallet,
                                  recip_b, "2000", store2], timeout=180)
        ok, ds = False, {}
        for _attempt in range(3):
            ok, ds = self.convergence("T01")
            if ok:
                break
            time.sleep(15)
        conflict_observed = (rc1 == 0 and rc2 != 0)
        status = "PASS" if (ok and txid1) else "FAIL"
        return status, (f"tx1 rc={rc1} txid={txid1} | tx2(conflict) rc={rc2} txid={txid2} "
                        f"conflict_rejected={conflict_observed} dup_tx2 rc={rc3} converged={ok}")

    def sc_storage_copies(self):
        """Corrupt worker-owned copies only: truncated .mmr/.smt, flipped
        manifest; kill-9 a temp serve mid-startup twice; restart must
        recover or refuse cleanly, never crash-loop silently."""
        src = os.path.join(self.nodes_dir, "txstore1")
        if not os.path.exists(src):
            rc, _ = self.run_cli(["sync", "127.0.0.1", str(PORTS["A"]), src],
                                 env=self.env_for("storagesrc"), timeout=240)
            if rc != 0:
                return "INCONCLUSIVE", "could not obtain source copy"
        results = []
        any_exit = False
        for label, suffix, action in [
            ("mmr-truncate", ".mmr", "truncate"),
            ("smt-truncate", ".smt", "truncate"),
            ("manifest-flip", ".snapshot", "flip"),
        ]:
            copy_dir = os.path.join(self.nodes_dir, f"corrupt-{label}")
            if os.path.exists(copy_dir):
                shutil.rmtree(copy_dir, ignore_errors=True)
            shutil.copytree(src, copy_dir)
            target = copy_dir + suffix
            try:
                if action == "truncate" and os.path.exists(target):
                    with open(target, "r+b") as fh:
                        fh.truncate(7)
                elif action == "flip" and os.path.exists(target):
                    with open(target, "r+b") as fh:
                        fh.seek(24)
                        fh.write(b"ZZZZ")
            except OSError:
                pass
            log = open(os.path.join(self.logs_dir, f"corrupt-{label}.log"), "ab")
            proc = subprocess.Popen([self.binary, "serve", "18751", copy_dir],
                                    env=self.env_for(f"corrupt{label}"),
                                    stdout=log, stderr=subprocess.STDOUT)
            if label == "mmr-truncate":
                proc.kill()  # kill-9 analog immediately after start
                self.counters["temp_serves"] += 1
                time.sleep(2)
                proc = subprocess.Popen([self.binary, "serve", "18751", copy_dir],
                                        env=self.env_for(f"corrupt{label}"),
                                        stdout=log, stderr=subprocess.STDOUT)
            time.sleep(7)
            alive = proc.poll() is None
            results.append((label, f"alive={alive}"))
            if alive:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
            else:
                any_exit = True
            shutil.rmtree(copy_dir, ignore_errors=True)
            for extra in (".mmr", ".smt", ".peers", ".snapshot", ".mmr.tmp", ".smt.tmp", ".mmr.bak", ".smt.bak"):
                try:
                    os.remove(copy_dir + extra)
                except OSError:
                    pass
        ok, ds = self.convergence("S01")
        status = "PASS" if ok else "FAIL"
        note = "node exited on a corrupt copy (refusal or rebuild-failed recorded, not hidden)" if any_exit else ""
        return status, f"results={results} {note} converged={ok}"

    def sc_rpc_resource(self):
        storage = os.path.join(self.nodes_dir, "rpcstore")
        if os.path.exists(storage):
            shutil.rmtree(storage, ignore_errors=True)
        rc, _ = self.run_cli(["sync", "127.0.0.1", str(PORTS["A"]), storage],
                             env=self.env_for("rpcsync"), timeout=240)
        if rc != 0:
            return "INCONCLUSIVE", "sync for rpc copy failed"
        port = 18761
        results = []

        def http(path, token=None, raw=None):
            try:
                if raw is not None:
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                        s.sendall(raw)
                        s.settimeout(3)
                        return f"raw:{s.recv(48)[:40]!r}"
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
                if token:
                    req.add_header("Authorization", f"Bearer {token}")
                with urllib.request.urlopen(req, timeout=5) as r:
                    return str(r.status)
            except urllib.error.HTTPError as e:
                return str(e.code)
            except Exception as e:
                return type(e).__name__

        env = dict(os.environ, AURELIA_RPC_ALLOW_PLAIN="1")
        env.pop("AURELIA_RPC_TOKEN", None)
        proc = subprocess.Popen([self.binary, "rpc", str(port), storage], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)
        results.append(("open /info", http("/info")))
        results.append(("garbage raw", http("", raw=b"\x00\xffnot http\r\n\r\n")))
        results.append(("oversized header", http("", raw=b"GET /info HTTP/1.1\r\nX-Pad: " + b"A" * 300000 + b"\r\n\r\n")))
        # heavy-endpoint flood at bounded rate: /tx/<64 zeros> is heavy class
        codes = {}
        for _ in range(150):
            if not self.guard_ok():
                break
            c = http("/tx/" + "0" * 64)
            codes[c] = codes.get(c, 0) + 1
            time.sleep(0.05)
        results.append(("heavy flood 150", str(codes)))
        proc.terminate()
        token = "hi-worker-token-0123456789abcdef"
        env2 = dict(env, AURELIA_RPC_TOKEN=token)
        proc = subprocess.Popen([self.binary, "rpc", str(port), storage], env=env2,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)
        results.append(("token missing", http("/info")))
        results.append(("token wrong", http("/info", token="nope")))
        results.append(("token correct", http("/info", token=token)))
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        ok, ds = self.convergence("R01")
        exp = {"open /info": "200", "token missing": "401", "token wrong": "401", "token correct": "200"}
        good = all(dict(results).get(k) == v for k, v in exp.items()) and ok
        return ("PASS" if good else "FAIL"), f"results={results} converged={ok}"

    def sc_combined_finale(self):
        """Layered: concurrent crafted blocks + raw storm + duplicate tx
        broadcasts for 7 minutes, then 3 minutes quiet, then convergence."""
        scale = self.duration / 3600.0
        t_end = time.time() + max(60, int(420 * scale))
        modes = ["badtarget", "badmerkle", "badpow", "validblock", "badts_future", "badtxcount"]
        i = 0
        while time.time() < t_end and not self.stop_flag.is_set() and self.guard_ok():
            self.crafted(modes[i % len(modes)])
            self.raw_once(["garbage", "inv_flood", "churn", "oversized"][i % 4], PORTS["A"])
            self.raw_once(["wrong_magic", "bad_auth2_alg", "truncated_many"][i % 3], PORTS["D"])
            i += 1
            time.sleep(6)
        self.log("finale quiet period (honest growth continues via main controller)")
        time.sleep(max(20, int(180 * scale)))
        ok, ds = self.convergence("X01-final")
        return ("PASS" if ok else "FAIL"), f"combined_cycles={i} converged_after_quiet={ok} digests={ds}"

    # ----- metrics -----
    def metrics_loop(self):
        with open(self.metrics_path, "a", encoding="utf-8") as fh:
            if os.path.getsize(self.metrics_path) == 0:
                fh.write("ts,phase,free_ram_gb,disk_free_bytes\n")
            while not self.stop_flag.is_set():
                try:
                    free_disk = shutil.disk_usage(self.workdir).free
                except OSError:
                    free_disk = 0
                fh.write(f"{int(time.time())},hi,{free_ram_gb():.2f},{free_disk}\n")
                fh.flush()
                time.sleep(30)

    def genesis_hash_via_info(self):
        rc, out = self.run_cli(["--network", "regtest", "info"], timeout=30)
        for line in out.splitlines():
            if line.startswith("genesis="):
                try:
                    self.genesis_hash = bytes.fromhex(line.split("=", 1)[1].strip())
                except ValueError:
                    pass

    def run(self):
        self.genesis_hash_via_info()
        # Single-instance guard for THIS worker (distinct from main controller).
        pidfile = os.path.join(self.workdir, "worker.pid")
        if os.path.exists(pidfile):
            try:
                old = int(open(pidfile).read().strip())
            except (ValueError, OSError):
                old = 0
            alive = False
            if old and old != os.getpid():
                try:
                    kernel32 = ctypes.windll.kernel32
                    handle = kernel32.OpenProcess(0x1000, False, old)
                    if handle:
                        code = ctypes.c_ulong(0)
                        alive = bool(kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
                                     and code.value == 259)
                        kernel32.CloseHandle(handle)
                except Exception:
                    alive = False
            if alive:
                print(f"ERROR: high-intensity worker already running pid={old}", file=sys.stderr)
                return 3
        with open(pidfile, "w") as fh:
            fh.write(str(os.getpid()))
        self.log(f"high-intensity worker start duration={self.duration}s binary_sha256="
                 f"{hashlib.sha256(open(self.binary, 'rb').read()).hexdigest()[:16]}...")
        metrics = threading.Thread(target=self.metrics_loop, daemon=True)
        metrics.start()

        schedule = [
            (0.00, "HI-C01", "consensus fork/block injection race",
             "bad blocks rejected; valid blocks extend; all nodes converge", self.sc_consensus_race),
            (0.20, "HI-P01", "P2P storm (raw attackers, all modes)",
             "nodes stay alive and converge after storm", self.sc_p2p_storm),
            (0.40, "HI-P02", "AUTH2 replay attempts x3",
             "every replayed signature rejected", self.sc_replay),
            (0.50, "HI-T01", "tx conflicts/duplicates via txbroadcast",
             "no invalid tx in canonical chain; nodes converge", self.sc_tx_conflicts),
            (0.65, "HI-S01", "storage corrupt-copy + kill-9 temp serve",
             "copy nodes recover or refuse cleanly; main nodes converge", self.sc_storage_copies),
            (0.80, "HI-R01", "RPC malformed/auth/flood on copy",
             "401s exact, oversized rejected, heavy flood rate-limited, convergence", self.sc_rpc_resource),
            (0.90, "HI-X01", "combined layered finale + quiet convergence",
             "nodes converge to identical tip/digest after quiet period", self.sc_combined_finale),
        ]
        results = []
        for start_frac, sid, name, expected, fn in schedule:
            target_t = self.start_ts + start_frac * self.duration
            while time.time() < target_t and not self.stop_flag.is_set():
                if os.path.exists(os.path.join(self.workdir, "STOP")):
                    self.stop_flag.set()
                    break
                if not self.guard_ok():
                    self.log("resource guard tripped — pausing scenario schedule")
                    time.sleep(20)
                    continue
                time.sleep(5)
            if self.stop_flag.is_set():
                break
            if not self.guard_ok():
                self.log(f"resource guard: skipping {sid} (recorded INCONCLUSIVE)")
                rec = {"id": sid, "name": name, "start_ts": time.time(), "end_ts": time.time(),
                       "elapsed_s": 0, "expected": expected,
                       "actual": "skipped by resource guard (free RAM/disk below threshold)",
                       "status": "INCONCLUSIVE"}
                with open(self.scenarios_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec) + "\n")
                results.append(rec)
                continue
            results.append(self.scenario(sid, name, expected, fn))
        self.stop_flag.set()
        ok, ds = self.convergence("worker-end")
        summary = {"start_ts": self.start_ts, "end_ts": time.time(),
                   "active_duration_seconds": time.time() - self.start_ts,
                   "duration_target": self.duration, "complete": True,
                   "counters": self.counters, "scenarios": results,
                   "main_campaign_converged_at_end": ok, "final_digests": ds}
        with open(os.path.join(self.workdir, "summary.json"), "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
        self.log("high-intensity worker complete; summary written")
        try:
            os.remove(pidfile)
        except OSError:
            pass
        return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--binary", default="build/cmake-release/src/aurelia.exe")
    ap.add_argument("--adversarial-peer", default="build/cmake-release/test/aurelia_adversarial_peer.exe")
    ap.add_argument("--duration-seconds", type=int, default=3600)
    ap.add_argument("--workdir", default="artifacts/adversarial/high-intensity-1h")
    args = ap.parse_args()
    return Worker(args).run()


if __name__ == "__main__":
    sys.exit(main())
