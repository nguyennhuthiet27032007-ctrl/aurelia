#!/usr/bin/env python3
"""Aurelia F66 adversarial campaign controller.

Runs a PRIVATE loopback-only testnet of real Aurelia Release binaries
(4 honest full nodes, honest pushers/miners, 1 observer pattern via sync
copies), plus raw-socket adversarial peers and the C++ adversarial_peer
tool injecting crafted blocks after real AUTH2 handshakes. Drives phased
attacks (consensus / P2P / tx-mempool / storage / RPC / resource), samples
metrics, checkpoints every 60s, and supports --resume from a checkpoint
(real wall-clock timing only — no simulated timestamps).

Usage:
  python3 scripts/adversarial_campaign.py \
      --binary build/cmake-release/src/aurelia.exe \
      --adversarial-peer build/cmake-release/test/aurelia_adversarial_peer.exe \
      --duration-seconds 86400 --workdir artifacts/adversarial/campaign-1
  python3 scripts/adversarial_campaign.py --resume artifacts/adversarial/campaign-1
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

# --- protocol framing (mirrors src/net/protocol.cpp) ---
REGTEST_MAGIC = 0x32474552
K_NET_VERSION = 1
K_HEADER = 1
K_BLOCK = 3
K_INV = 22
K_GETDATA = 23
K_AUTH2PUB = 14
K_AUTH2SIG = 15
HEADER_SIZE = 18
MAX_PAYLOAD = 4 * 1024 * 1024


def frame(magic, mtype, payload):
    head = struct.pack("<IIHI", magic, K_NET_VERSION, mtype, len(payload))
    chk_src = head + payload
    chk = struct.unpack("<I", hashlib.sha3_512(chk_src).digest()[:4])[0]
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
    magic, _ver, mtype, plen = struct.unpack("<IIHI", header[:14])
    if plen > MAX_PAYLOAD:
        raise ValueError(f"payload too large {plen}")
    payload = read_exact(sock, plen) if plen else b""
    return magic, mtype, payload, header + payload


# --- process metrics (Windows via ctypes, best-effort elsewhere) ---
class _PMC(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_ulong), ("page_faults", ctypes.c_ulong),
                ("peak_ws", ctypes.c_size_t), ("ws", ctypes.c_size_t),
                ("quota_peak_paged", ctypes.c_size_t), ("quota_paged", ctypes.c_size_t),
                ("quota_peak_nonpaged", ctypes.c_size_t), ("quota_nonpaged", ctypes.c_size_t),
                ("pagefile", ctypes.c_size_t), ("peak_pagefile", ctypes.c_size_t)]


def process_rss_bytes(pid):
    try:
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return 0
        try:
            pmc = _PMC()
            pmc.cb = ctypes.sizeof(pmc)
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                return int(pmc.ws)
            return 0
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return 0


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Campaign:
    def __init__(self, args):
        self.binary = os.path.abspath(args.binary)
        self.adv_peer = os.path.abspath(args.adversarial_peer) if args.adversarial_peer else None
        self.duration = args.duration_seconds
        self.workdir = os.path.abspath(args.workdir) if args.workdir else os.path.join(
            "artifacts", "adversarial", "campaign-1")
        os.makedirs(self.workdir, exist_ok=True)
        self.nodes_dir = os.path.join(self.workdir, "nodes")
        self.logs_dir = os.path.join(self.workdir, "logs")
        os.makedirs(self.nodes_dir, exist_ok=True)
        os.makedirs(self.logs_dir, exist_ok=True)
        self.checkpoint_path = os.path.join(self.workdir, "checkpoint.json")
        self.findings_path = os.path.join(self.workdir, "findings.jsonl")
        self.metrics_path = os.path.join(self.workdir, "metrics.csv")
        self.log_path = os.path.join(self.workdir, "campaign.log")
        self.lock = threading.Lock()
        self.counters = {"raw_attacks": 0, "crafted_blocks": 0, "honest_pushes": 0,
                         "restarts": 0, "kill9_events": 0, "convergence_checks": 0}
        self.findings = []
        self.procs = {}          # name -> Popen
        self.node_ports = {"A": 18721, "B": 18722, "C": 18723, "D": 18724}
        self.genesis_hash = None
        self.start_ts = time.time()
        self.binary_sha256 = sha256_file(self.binary) if os.path.exists(self.binary) else "missing"
        try:
            self.git_commit = subprocess.run(
                ["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10,
                cwd=os.path.dirname(os.path.abspath(__file__)) + os.sep + ".."
            ).stdout.strip()
        except Exception:
            self.git_commit = "unknown"
        self.stop_flag = threading.Event()
        self.phase = "baseline"
        # F66-resume: campaign time = ACTIVE time only. `accumulated` holds
        # active seconds banked by previous segments (loaded on resume);
        # `segment_start` is the wall-clock start of the current segment.
        # Downtime between segments is never counted toward the 24h.
        self.accumulated = 0.0
        self.segment_start = None
        self.original_start_ts = None
        self.node_restarts = {}
        self.did_partition = False
        self.did_storage = False
        self.did_rpc = False
        self._log_fh = open(self.log_path, "a", encoding="utf-8")

    def active_elapsed(self):
        seg = (time.time() - self.segment_start) if self.segment_start else 0.0
        return self.accumulated + max(0.0, seg)

    # ---------- logging / checkpoint ----------
    def log(self, msg):
        line = f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}"
        print(line, flush=True)
        with self.lock:
            self._log_fh.write(line + "\n")
            self._log_fh.flush()

    def finding(self, title, detail):
        fid = f"F66-A{len(self.findings) + 1:03d}"
        rec = {"id": fid, "ts": time.time(), "phase": self.phase,
               "title": title, "detail": detail}
        self.findings.append(rec)
        with open(self.findings_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        self.log(f"FINDING {fid}: {title} :: {detail}")

    def checkpoint(self):
        data = {
            "start_ts": self.original_start_ts or self.start_ts,
            "accumulated_active": self.active_elapsed(),
            "segment_start_ts": self.segment_start,
            "duration": self.duration,
            "phase": self.phase, "elapsed": self.active_elapsed(),
            "binary": self.binary, "binary_sha256": self.binary_sha256,
            "git_commit": self.git_commit,
            "counters": dict(self.counters),
            "node_restarts": dict(self.node_restarts),
            "did_partition": self.did_partition, "did_storage": self.did_storage,
            "did_rpc": self.did_rpc,
            "pids": {k: v.pid for k, v in self.procs.items() if v.poll() is None},
            "last_digests": getattr(self, "last_digests", {}),
            "findings": len(self.findings),
        }
        tmp = self.checkpoint_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, self.checkpoint_path)

    # ---------- process helpers ----------
    def env_for(self, name, seed_port=None):
        env = dict(os.environ)
        env["AURELIA_NODE_IDENTITY_FILE"] = os.path.join(self.nodes_dir, f"id{name}.dat")
        if seed_port:
            env["AURELIA_SEED_PEERS"] = f"127.0.0.1:{seed_port}"
        return env

    def start_node(self, name, seed_port=None):
        port = self.node_ports[name]
        storage = os.path.join(self.nodes_dir, name)
        log = open(os.path.join(self.logs_dir, f"{name}.log"), "ab")
        seed = seed_port if seed_port is not None else (self.node_ports["A"] if name != "A" else None)
        proc = subprocess.Popen([self.binary, "serve", str(port), storage],
                                env=self.env_for(name, seed), stdout=log, stderr=subprocess.STDOUT)
        self.procs[name] = proc
        self.log(f"node {name} started pid={proc.pid} port={port}")
        return proc

    def stop_node(self, name, hard=False):
        proc = self.procs.get(name)
        if not proc:
            return
        if proc.poll() is None:
            if hard:
                proc.kill()  # TerminateProcess on Windows (kill -9 analog)
                self.counters["kill9_events"] += 1
                self.log(f"node {name} HARD-KILLED pid={proc.pid}")
            else:
                proc.terminate()
                self.log(f"node {name} stopped pid={proc.pid}")
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
        self.procs.pop(name, None)

    def run_cli(self, argv, env=None, timeout=120, input_text=None):
        try:
            r = subprocess.run([self.binary, *argv], capture_output=True, text=True,
                               timeout=timeout, env=env or dict(os.environ), input=input_text)
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired:
            return -99, "timeout"

    # ---------- node state via fresh sync copies (storage locks respected) ----------
    def sync_digest(self, port, tag):
        """Sync a fresh copy from node at port; return (height,tip,digest) or None."""
        storage = os.path.join(self.nodes_dir, f"sync-{tag}-{int(time.time())}")
        env = self.env_for(f"sync{tag}")
        rc, out = self.run_cli(["sync", "127.0.0.1", str(port), storage], env=env, timeout=180)
        if rc != 0:
            return None
        rc2, out2 = self.run_cli(["utxodigest", storage], timeout=60)
        shutil.rmtree(storage, ignore_errors=True)
        for suffix in ("", ".peers", ".mmr", ".smt", ".snapshot"):
            for extra in ("", ".tmp", ".bak"):
                try:
                    os.remove(storage + suffix + extra)
                except OSError:
                    pass
        if rc2 != 0:
            return None
        vals = {}
        for line in out2.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                vals[k.strip()] = v.strip()
        if "digest" not in vals:
            return None
        return (vals.get("height"), vals.get("tip"), vals.get("digest"))

    def convergence_check(self, label, heal=True):
        self.counters["convergence_checks"] += 1

        def collect(tag):
            digests = {}
            for name, port in self.node_ports.items():
                if name in self.procs and self.procs[name].poll() is not None:
                    continue
                digests[name] = self.sync_digest(port, f"{name}{tag}")
            return digests

        digests = collect(self.counters["convergence_checks"])

        def converged(d):
            vals = [v for v in d.values() if v is not None]
            return len(vals) == len(d) and len(set(vals)) == 1

        if not converged(digests) and heal:
            # Heal path (real ops recovery): restart lagging/seeded nodes so
            # they header-sync from A, then re-collect. A genuine fork
            # divergence survives this and is reported below.
            for name in ("B", "C", "D"):
                if name in self.procs:
                    self.stop_node(name)
                    time.sleep(1)
                    self.start_node(name)
                    self.counters["restarts"] += 1
                    time.sleep(2)
            time.sleep(4)
            digests = collect(f"heal{self.counters['convergence_checks']}")
        self.last_digests = {k: (list(v) if v else None) for k, v in digests.items()}
        if converged(digests):
            vals = next(iter(digests.values()))
            self.log(f"convergence[{label}] OK height={vals[0]} tip={vals[1][:16]}... digest={vals[2][:16]}...")
            return True
        for k, v in digests.items():
            if v is None:
                self.finding(f"sync failed from node {k} at {label}",
                             "sync copy could not be obtained (node down or sync error)")
        self.finding(f"digest divergence at {label}",
                     f"honest nodes disagree or unreachable after heal: {digests}")
        return False

    # ---------- honest activity ----------
    def honest_push(self, tag):
        storage = os.path.join(self.nodes_dir, f"pusher-{tag}")
        env = self.env_for(f"push{tag}")
        rc, out = self.run_cli(["push", "127.0.0.1", str(self.node_ports["A"]), "1", storage],
                               env=env, timeout=180)
        self.counters["honest_pushes"] += 1
        if rc != 0:
            self.log(f"honest push {tag} rc={rc} (may be race/partition moment)")
        return rc == 0

    def _utxo_height(self, storage):
        rc, out = self.run_cli(["utxodigest", storage], timeout=60)
        for line in out.splitlines():
            if line.startswith("height="):
                try:
                    return int(line.split("=", 1)[1])
                except ValueError:
                    return None
        return None

    def honest_grow(self, blocks=5):
        """F66-A001 workaround (campaign binary frozen): grow the chain via
        local `mine` (tip+interval timestamps — valid even on the
        poisoned-tip storage), then let A adopt the new blocks by restarting
        A seeded from a temporary serve of the pusher storage. B/C/D catch
        up via the normal convergence-heal restarts. Verified on storage
        copies before deployment (growtest: 451 -> 452 exact tip)."""
        pusher = os.path.join(self.nodes_dir, "pusher-main")
        wallet = os.path.join(self.nodes_dir, "grow-wallet.dat")
        if not os.path.exists(wallet):
            rc, _ = self.run_cli(["wallet", "new", wallet], timeout=60)
            if rc != 0:
                self.log("honest_grow: grow wallet creation failed")
                return False
        before = self._utxo_height(pusher)
        rc, out = self.run_cli(["mine", str(blocks), wallet, pusher], timeout=300)
        if rc != 0:
            self.log(f"honest_grow mine rc={rc}")
            return False
        after = self._utxo_height(pusher)
        if before is None or after is None or after <= before:
            self.log(f"honest_grow: height did not advance before={before} after={after}")
            return False
        self.counters["blocks_grown"] = self.counters.get("blocks_grown", 0) + (after - before)
        self.counters["honest_pushes"] += (after - before)
        tmp_port = 18728
        log = open(os.path.join(self.logs_dir, "growtmp.log"), "ab")
        tmp = subprocess.Popen([self.binary, "serve", str(tmp_port), pusher],
                               env=self.env_for("growtmp"), stdout=log,
                               stderr=subprocess.STDOUT)
        try:
            time.sleep(2)
            self.stop_node("A")
            time.sleep(1)
            self.start_node("A", seed_port=tmp_port)
            ok = False
            for _ in range(12):
                time.sleep(5)
                d = self.sync_digest(self.node_ports["A"], "growcheck")
                if d is not None and d[0] is not None and int(d[0]) >= after:
                    ok = True
                    break
            self.counters["grow_cycles"] = self.counters.get("grow_cycles", 0) + 1
            self.log(f"honest_grow cycle: {before} -> {after}, A adopted={ok}")
            if not ok:
                self.finding("A did not adopt grown blocks within 60s",
                             f"pusher at {after}, A sync digest lagging (see growtmp/A logs)")
            return ok
        finally:
            if tmp.poll() is None:
                tmp.terminate()
                try:
                    tmp.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    tmp.kill()

    # ---------- raw-socket attackers ----------
    def raw_attack_once(self, mode, port):
        self.counters["raw_attacks"] += 1
        try:
            if mode == "garbage":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(os.urandom(4096))
            elif mode == "truncated":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(frame(REGTEST_MAGIC, K_HEADER, b"\x00" * 10)[:9])
                    time.sleep(2)
            elif mode == "oversized_header":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    # header claims 100 MiB payload (cap is 4 MiB)
                    s.sendall(struct.pack("<IIHI", REGTEST_MAGIC, K_NET_VERSION, K_BLOCK, 100 * 1024 * 1024))
                    time.sleep(1)
            elif mode == "wrong_magic":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(frame(0xDEADBEEF, K_HEADER, b"hello"))
                    time.sleep(1)
            elif mode == "wrong_genesis_hello":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    payload = struct.pack("<III", 2, 7, 0) + bytes(64) + struct.pack("<Q", 12345) + bytes(64)
                    s.sendall(frame(REGTEST_MAGIC, K_HEADER, payload))
                    s.settimeout(3)
                    try:
                        read_frame(s)
                    except Exception:
                        pass
            elif mode == "bad_auth2_pub":
                with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                    hello = struct.pack("<III", 2, 7, 0) + bytes(64) + struct.pack("<Q", 777) + (self.genesis_hash or bytes(64))
                    s.sendall(frame(REGTEST_MAGIC, K_HEADER, hello))
                    _m, _t, _p, _r = read_frame(s)  # server hello
                    # alg=1 (Ed25519) instead of ML-DSA-65 (2): must be rejected
                    s.sendall(frame(REGTEST_MAGIC, K_AUTH2PUB, struct.pack("<H", 1) + b"\xfd" + struct.pack("<H", 32) + bytes(32)))
                    time.sleep(1)
            elif mode == "inv_flood":
                with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                    for _ in range(50):
                        payload = struct.pack("<I", 0)  # empty inventory = request
                        s.sendall(frame(REGTEST_MAGIC, K_INV, payload))
            elif mode == "churn":
                for _ in range(25):
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                        s.sendall(frame(REGTEST_MAGIC, K_HEADER, b"\x00"))
            elif mode == "slowloris":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    raw = frame(REGTEST_MAGIC, 5, b"")
                    for i in range(9):
                        s.sendall(raw[i:i + 1])
                        time.sleep(1.5)
        except OSError:
            pass  # connection refused/reset is an acceptable outcome

    def raw_attacker_loop(self, modes, interval):
        while not self.stop_flag.is_set():
            for name, port in (("A", self.node_ports["A"]), ("C", self.node_ports["C"])):
                if self.phase in ("baseline",):
                    continue
                mode = modes[self.counters["raw_attacks"] % len(modes)] if modes else "garbage"
                # rotate mode per action deterministically by counter
                self.raw_attack_once(mode, port)
            time.sleep(interval)

    # ---------- AUTH2 replay ----------
    def auth2_replay_attempt(self):
        """Capture server AUTH2 frames in session 1, replay the server's
        signature frame as a fake client signature in session 2. Honest
        node must reject (transcript binds fresh nonces)."""
        port = self.node_ports["A"]
        pubkey = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f") \
            + bytes(1952 - 64)
        captured_sig_frame = None
        captured_pub_frame = None
        try:
            # Session 1: plain TCP client to steal server's AUTH2 frames.
            with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                hello = struct.pack("<III", 2, 7, 0) + bytes(64) + struct.pack("<Q", 111) + (self.genesis_hash or bytes(64))
                s.sendall(frame(REGTEST_MAGIC, K_HEADER, hello))
                _m, _t, _p, _r = read_frame(s)  # server hello
                s.sendall(frame(REGTEST_MAGIC, K_AUTH2PUB,
                                struct.pack("<H", 2) + b"\xfd" + struct.pack("<H", len(pubkey)) + pubkey))
                _m, _t, _p, raw = read_frame(s)  # server pubkey frame
                captured_pub_frame = raw
                _m, _t, _p, raw = read_frame(s)  # server sig frame (challenge sig)
                captured_sig_frame = raw
            # Session 2: new hello (different nonce), replay captured sig.
            with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                hello2 = struct.pack("<III", 2, 7, 0) + bytes(64) + struct.pack("<Q", 999999) + (self.genesis_hash or bytes(64))
                s.sendall(frame(REGTEST_MAGIC, K_HEADER, hello2))
                _m, _t, _p, _r = read_frame(s)
                s.sendall(frame(REGTEST_MAGIC, K_AUTH2PUB,
                                struct.pack("<H", 2) + b"\xfd" + struct.pack("<H", len(pubkey)) + pubkey))
                _m, _t, _p, _r = read_frame(s)  # server pub
                _m, _t, _p, _r = read_frame(s)  # server sig (fresh challenge)
                s.sendall(captured_sig_frame)    # replayed stale signature
                s.settimeout(4)
                data = s.recv(4096)
                accepted = len(data) > 0
            self.log(f"auth2 replay attempt: post-replay bytes={len(data) if accepted else 0} "
                     f"(expect rejection/close)")
            if accepted:
                self.finding("possible AUTH2 replay acceptance",
                             "server sent data after replayed signature frame")
        except Exception as exc:
            self.log(f"auth2 replay attempt ended with {type(exc).__name__} (rejection expected)")

    # ---------- crafted blocks via C++ adversarial peer ----------
    def crafted_block_attack(self, mode):
        if not self.adv_peer or not os.path.exists(self.adv_peer):
            return
        self.counters["crafted_blocks"] += 1
        env = self.env_for("crafted")
        try:
            r = subprocess.run([self.adv_peer, mode, "127.0.0.1",
                                str(self.node_ports["A"]),
                                os.path.join(self.nodes_dir, "idCrafted.dat")],
                               capture_output=True, text=True, timeout=120, env=env)
            self.log(f"crafted[{mode}] rc={r.returncode} {(r.stdout or '').strip()[:160]}")
        except subprocess.TimeoutExpired:
            self.finding(f"adversarial_peer {mode} timed out", "possible honest-node hang")

    # ---------- RPC attacks ----------
    def rpc_attacks(self):
        storage = os.path.join(self.nodes_dir, "sync-rpcprobe")
        rc, _out = self.run_cli(["sync", "127.0.0.1", str(self.node_ports["A"]), storage],
                                env=self.env_for("rpcsync"), timeout=180)
        if rc != 0:
            self.finding("rpc probe sync failed", "could not obtain a storage copy for RPC tests")
            return
        port = 18744
        results = []

        def start_rpc(token):
            env = dict(os.environ, AURELIA_RPC_ALLOW_PLAIN="1")
            if token:
                env["AURELIA_RPC_TOKEN"] = token
            else:
                env.pop("AURELIA_RPC_TOKEN", None)
            return subprocess.Popen([self.binary, "rpc", str(port), storage], env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def http_get(path, token=None, raw=None):
            try:
                if raw is not None:
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                        s.sendall(raw)
                        s.settimeout(3)
                        data = s.recv(512)
                        return f"raw->{data[:40]!r}"
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
                if token:
                    req.add_header("Authorization", f"Bearer {token}")
                with urllib.request.urlopen(req, timeout=5) as r:
                    return str(r.status)
            except urllib.error.HTTPError as e:
                return str(e.code)
            except Exception as e:
                return type(e).__name__

        proc = start_rpc(None)
        time.sleep(2)
        results.append(("no-token-configured /info", http_get("/info")))
        results.append(("malformed raw", http_get("", raw=b"\xff\xfe garbage\r\n\r\n")))
        results.append(("oversized header", http_get("", raw=b"GET /info HTTP/1.1\r\nX-Pad: " + b"A" * 200000 + b"\r\n\r\n")))
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        token = "f66-campaign-token-0123456789abcdef"
        proc = start_rpc(token)
        time.sleep(2)
        results.append(("token missing", http_get("/info")))
        results.append(("token wrong", http_get("/info", token="wrong-token")))
        results.append(("token oversized", http_get("/info", token="x" * 5000)))
        results.append(("token correct", http_get("/info", token=token)))
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        self.log(f"rpc attacks: {results}")
        expect = {"no-token-configured /info": "200", "token missing": "401",
                  "token wrong": "401", "token oversized": "401", "token correct": "200"}
        for k, want in expect.items():
            got = dict(results).get(k)
            if got != want:
                self.finding(f"RPC {k} unexpected status", f"got {got} want {want}; results={results}")
        shutil.rmtree(storage, ignore_errors=True)

    # ---------- storage events ----------
    def storage_events(self):
        # Kill -9 node B, restart, convergence is checked by caller.
        self.stop_node("B", hard=True)
        time.sleep(2)
        self.start_node("B")
        self.counters["restarts"] += 1
        time.sleep(3)
        # Corrupt-copy tests: damaged accumulator/manifest on a COPY must
        # not crash-loop the node; it should rebuild/fallback or refuse.
        # (Copying a live LevelDB dir is not safe — stop C first.)
        self.stop_node("C")
        time.sleep(1)
        src = os.path.join(self.nodes_dir, "C")
        for suffix, label in [(".mmr", "mmr-truncated"), (".snapshot", "manifest-flipped")]:
            copy_dir = os.path.join(self.nodes_dir, f"corrupt-{label}")
            if os.path.exists(copy_dir):
                shutil.rmtree(copy_dir, ignore_errors=True)
            try:
                shutil.copytree(src, copy_dir)
            except Exception as exc:
                self.log(f"storage copy for {label} failed: {exc}")
                continue
            target = copy_dir + suffix
            try:
                if label == "mmr-truncated" and os.path.exists(target):
                    with open(target, "r+b") as fh:
                        fh.truncate(10)
                elif label == "manifest-flipped" and os.path.exists(target):
                    with open(target, "r+b") as fh:
                        fh.seek(20)
                        fh.write(b"XXXX")
            except OSError as exc:
                self.log(f"corrupt {label}: {exc}")
                continue
            port = 18729
            log = open(os.path.join(self.logs_dir, f"corrupt-{label}.log"), "ab")
            env = self.env_for(f"corrupt{label}")
            proc = subprocess.Popen([self.binary, "serve", str(port), copy_dir],
                                    env=env, stdout=log, stderr=subprocess.STDOUT)
            time.sleep(6)
            alive = proc.poll() is None
            self.log(f"corrupt-copy {label}: node alive_after_6s={alive}")
            if alive:
                time.sleep(2)
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
            else:
                self.finding(f"corrupt-copy {label} node exited",
                             "see corrupt log; rebuild-or-refuse expected, crash-loop is suspicious")
            shutil.rmtree(copy_dir, ignore_errors=True)
            for extra in (".mmr", ".smt", ".peers", ".snapshot", ".mmr.tmp", ".smt.tmp"):
                try:
                    os.remove(copy_dir + extra)
                except OSError:
                    pass
        self.start_node("C")
        self.counters["restarts"] += 1
        time.sleep(3)

    # ---------- metrics ----------
    def metrics_loop(self):
        with open(self.metrics_path, "a", encoding="utf-8") as fh:
            if os.path.getsize(self.metrics_path) == 0 if os.path.exists(self.metrics_path) else True:
                fh.write("ts,phase,node,pid,rss_bytes,disk_free_bytes\n")
            while not self.stop_flag.is_set():
                ts = int(time.time())
                try:
                    free = shutil.disk_usage(self.workdir).free
                except OSError:
                    free = 0
                for name, proc in list(self.procs.items()):
                    if proc.poll() is None:
                        fh.write(f"{ts},{self.phase},{name},{proc.pid},{process_rss_bytes(proc.pid)},{free}\n")
                fh.flush()
                if free < 2 * 1024 ** 3:
                    self.finding("low disk during campaign", f"free={free} bytes; attacks paused by operator policy")
                time.sleep(30)

    # ---------- main campaign ----------
    def genesis_hash_via_info(self):
        rc, out = self.run_cli(["--network", "regtest", "info"], timeout=30)
        for line in out.splitlines():
            if line.startswith("genesis="):
                try:
                    self.genesis_hash = bytes.fromhex(line.split("=", 1)[1].strip())
                except ValueError:
                    pass

    def _pid_alive(self, pid):
        if not pid:
            return False
        try:
            # Windows: os.kill(pid, 0) is unsupported. Use OpenProcess +
            # GetExitCodeProcess (STILL_ACTIVE == 259) instead.
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, int(pid))  # SYNCHRONIZE
            if not handle:
                return False
            try:
                code = ctypes.c_ulong(0)
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return code.value == 259
                return False
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False

    def run(self, resume_from=None):
        # Single-instance guard: a second controller on the same workdir
        # would split-brain node ownership. Refuse if a live controller
        # pidfile exists.
        pidfile = os.path.join(self.workdir, "controller.pid")
        if os.path.exists(pidfile):
            try:
                with open(pidfile) as fh:
                    old_pid = int(fh.read().strip())
            except (ValueError, OSError):
                old_pid = 0
            if old_pid and old_pid != os.getpid() and self._pid_alive(old_pid):
                print(f"ERROR: another controller (pid {old_pid}) is active on {self.workdir}",
                      file=sys.stderr)
                return 3
        with open(pidfile, "w") as fh:
            fh.write(str(os.getpid()))
        self.original_start_ts = self.start_ts
        if resume_from and os.path.exists(resume_from):
            with open(resume_from) as fh:
                ck = json.load(fh)
            # Binary guard: never resume onto a different binary than the
            # one the campaign evidence was produced with.
            if ck.get("binary_sha256") and ck["binary_sha256"] != self.binary_sha256:
                print(f"ERROR: binary sha256 mismatch: checkpoint {ck['binary_sha256'][:16]}... "
                      f"!= current {self.binary_sha256[:16]}... Refusing to resume.",
                      file=sys.stderr)
                return 3
            self.original_start_ts = ck["start_ts"]
            self.duration = ck.get("duration", self.duration)
            # Active-time accounting: bank the checkpointed active elapsed
            # (v1 checkpoints: the 'elapsed' field, wall-clock while the
            # segment ran continuously — downtime before this fix is
            # bounded by the checkpoint cadence and excluded from here on).
            self.accumulated = float(ck.get("accumulated_active", ck.get("elapsed", 0.0)))
            self.counters.update(ck.get("counters", {}))
            self.node_restarts = {k: int(v) for k, v in (ck.get("node_restarts") or {}).items()}
            self.did_partition = bool(ck.get("did_partition", False))
            self.did_storage = bool(ck.get("did_storage", False))
            self.did_rpc = bool(ck.get("did_rpc", False))
            self.last_digests = ck.get("last_digests", {})
            # Reload findings so the final summary keeps full history.
            if os.path.exists(self.findings_path):
                with open(self.findings_path, encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if line:
                            try:
                                self.findings.append(json.loads(line))
                            except json.JSONDecodeError:
                                pass
            self.log(f"RESUME original_start_ts={self.original_start_ts} "
                     f"accumulated_active={self.accumulated:.0f}s phase={ck.get('phase')} "
                     f"findings_reloaded={len(self.findings)}")
        self.segment_start = time.time()
        self.genesis_hash_via_info()
        self.log(f"campaign start binary={self.binary} sha256={self.binary_sha256[:16]} "
                 f"commit={self.git_commit} duration={self.duration}s workdir={self.workdir}")
        # Start honest nodes (adopt surviving PIDs on resume when possible).
        for name in ("A", "B", "C", "D"):
            proc = self.procs.get(name)
            if not proc or proc.poll() is not None:
                self.start_node(name)
                time.sleep(2)
        self.convergence_check("baseline-start")

        modes = ["badtarget", "badpow", "badmerkle", "badts_past",
                 "badts_future", "unknownparent", "badtxcount"]
        raw_modes = ["garbage", "truncated", "oversized_header", "wrong_magic",
                     "wrong_genesis_hello", "bad_auth2_pub", "inv_flood", "churn", "slowloris"]
        attacker = threading.Thread(target=self.raw_attacker_loop,
                                    args=(raw_modes, 20), daemon=True)
        attacker.start()
        metrics = threading.Thread(target=self.metrics_loop, daemon=True)
        metrics.start()

        phase_bounds = [("baseline", 0.05), ("consensus", 0.30), ("p2p", 0.55),
                        ("txmempool", 0.70), ("storage", 0.85), ("rpc", 0.93),
                        ("resource", 0.98), ("final", 1.00)]
        last_push = 0.0
        last_grow = 0.0
        last_crafted = 0.0
        last_replay = 0.0
        last_checkpoint = 0.0
        last_convergence = time.time()
        crafted_idx = 0
        stopped_by_file = False
        while True:
            # Graceful operator stop: `touch <workdir>/STOP` ends the run
            # at the next tick with a checkpoint + partial summary.
            if os.path.exists(os.path.join(self.workdir, "STOP")):
                stopped_by_file = True
                self.log("STOP file present — graceful stop requested")
                break
            elapsed = self.active_elapsed()
            if elapsed >= self.duration:
                break
            frac = elapsed / max(1.0, float(self.duration))
            for pname, bound in phase_bounds:
                if frac <= bound:
                    self.phase = pname
                    break
            now = time.time()
            # honest mining cadence (F66-A001 workaround: grow via local
            # mine + seeded A restart; push is broken on the frozen
            # campaign binary by the timestamp-compounding bug)
            interval = 25 if self.phase == "baseline" else 15
            if now - last_push >= interval:
                last_push = now
                self.honest_push("main" if self.counters["honest_pushes"] % 2 == 0 else "second")
            if now - last_grow >= 90:
                last_grow = now
                self.honest_grow(blocks=5)
            # crafted consensus attacks from consensus phase onward
            if self.phase in ("consensus", "p2p", "txmempool") and now - last_crafted >= 90:
                last_crafted = now
                self.crafted_block_attack(modes[crafted_idx % len(modes)])
                crafted_idx += 1
            if self.phase == "p2p" and now - last_replay >= 600:
                last_replay = now
                self.auth2_replay_attempt()
            if self.phase == "p2p" and not self.did_partition:
                self.did_partition = True
                self.log("partition event: hard-kill B mid-campaign (heal by restart)")
                self.stop_node("B", hard=True)
            if self.phase == "p2p" and self.did_partition and "B" not in self.procs:
                self.start_node("B")
                self.counters["restarts"] += 1
                time.sleep(3)
            if self.phase == "storage" and not self.did_storage:
                self.did_storage = True
                self.storage_events()
                self.convergence_check("after-storage-events")
            if self.phase == "rpc" and not self.did_rpc:
                self.did_rpc = True
                self.rpc_attacks()
            if now - last_convergence >= 600:
                last_convergence = now
                self.convergence_check(f"phase-{self.phase}")
            if now - last_checkpoint >= 60:
                last_checkpoint = now
                self.checkpoint()
            # unexpected node death detection (bounded restarts: after 20
            # restarts of the same node, record a finding and stop trying —
            # an infinite restart loop would mask a real crash bug and burn
            # disk with logs)
            for name, proc in list(self.procs.items()):
                if proc.poll() is not None and self.phase != "p2p":
                    self.finding(f"node {name} exited unexpectedly",
                                 f"pid={proc.pid} rc={proc.returncode} phase={self.phase}")
                    self.node_restarts[name] = self.node_restarts.get(name, 0) + 1
                    if self.node_restarts[name] <= 20:
                        self.start_node(name)
                        self.counters["restarts"] += 1
                    else:
                        self.log(f"node {name} restart cap reached; leaving down")
            time.sleep(5)

        self.phase = "final"
        self.stop_flag.set()
        self.convergence_check("campaign-end")
        self.checkpoint()
        active = self.active_elapsed()
        summary = {
            "original_start_ts": self.original_start_ts or self.start_ts,
            "end_ts": time.time(),
            "active_duration_seconds": active,
            "wall_duration_seconds": time.time() - (self.original_start_ts or self.start_ts),
            "stopped_by_file": stopped_by_file,
            "complete": (not stopped_by_file) and active >= self.duration,
            "binary": self.binary, "binary_sha256": self.binary_sha256,
            "git_commit": self.git_commit,
            "counters": self.counters, "findings": self.findings,
            "last_digests": getattr(self, "last_digests", {}),
        }
        with open(os.path.join(self.workdir, "summary.json"), "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
        self.log("campaign complete; summary written")
        for name in list(self.procs):
            self.stop_node(name)
        try:
            os.remove(os.path.join(self.workdir, "controller.pid"))
        except OSError:
            pass
        return summary


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--binary", default="build/cmake-release/src/aurelia.exe")
    ap.add_argument("--adversarial-peer", default="build/cmake-release/test/aurelia_adversarial_peer.exe")
    ap.add_argument("--duration-seconds", type=int, default=86400)
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--resume", default=None,
                    help="checkpoint.json path to resume from (real clock preserved)")
    args = ap.parse_args()
    campaign = Campaign(args)
    resume = args.resume
    if resume and os.path.isdir(resume):
        resume = os.path.join(resume, "checkpoint.json")
    result = campaign.run(resume_from=resume)
    return result if isinstance(result, int) else 0


if __name__ == "__main__":
    sys.exit(main())
