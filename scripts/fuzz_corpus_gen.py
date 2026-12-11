#!/usr/bin/env python3
"""Generate fuzz seed corpus into fuzz/corpus/ (F66).

Seeds are REAL artifacts from the current binary where possible:
  * wallet files (throwaway generated keys, zero value, regtest only —
    committing them is safe precisely because they are disposable fuzz
    seeds; see fuzz/corpus/README.md),
  * a real mined block + transaction fetched over RPC /blockhex,
  * structured synthetic seeds for HELLO / AUTH2 / manifest / RPC head
    built from the wire formats in src/net/protocol.cpp and
    src/node/snapshot_manifest.cpp.

Usage: python3 scripts/fuzz_corpus_gen.py [path-to-aurelia-binary]
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

OUT = os.path.join(os.path.dirname(__file__), "..", "fuzz", "corpus")


def compact_size(v):
    if v < 253:
        return bytes([v])
    if v <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", v)
    return b"\xfe" + struct.pack("<I", v)


def write_seed(name, data):
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, name)
    with open(path, "wb") as fh:
        fh.write(data)
    print(f"seed {name} ({len(data)} bytes)")


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "build/cmake-release/src/aurelia.exe"
    if not os.path.exists(binary):
        binary = "build/cmake-release/src/aurelia"
    # Windows CreateProcess will not resolve a relative path with separators
    # against the cwd — always use an absolute path.
    binary = os.path.abspath(binary)
    tmp = tempfile.mkdtemp(prefix="aurelia-corpus-")
    env = dict(os.environ)

    def run(*args, **kw):
        return subprocess.run([binary, *args], capture_output=True, text=True,
                              timeout=120, env=env, **kw)

    # --- wallet seeds (throwaway keys) ---
    run("wallet", "new", os.path.join(tmp, "w_ed.dat"), "ed25519")
    run("wallet", "new", os.path.join(tmp, "w_ml.dat"), "mldsa")
    run("wallet", "newenc", os.path.join(tmp, "w_enc.dat"), "fuzz-seed-password", "ed25519")
    for src, dst in [("w_ed.dat", "wallet_plain_ed25519.txt"),
                     ("w_ml.dat", "wallet_plain_mldsa.txt"),
                     ("w_enc.dat", "wallet_encrypted.txt")]:
        with open(os.path.join(tmp, src), "rb") as fh:
            write_seed(dst, fh.read())

    # pubkey bytes from the ML-DSA wallet seed for AUTH2 pubkey message
    pub_hex = ""
    with open(os.path.join(tmp, "w_ml.dat")) as fh:
        for line in fh:
            if line.startswith("pub="):
                pub_hex = line.strip()[4:]
    pub = bytes.fromhex(pub_hex)
    assert len(pub) == 1952, len(pub)
    write_seed("auth2_pubkey.bin", struct.pack("<H", 2) + compact_size(len(pub)) + pub)
    write_seed("auth2_sig.bin", compact_size(3309) + bytes(3309))

    # --- HELLO seed (protocol.cpp HelloPayload::serialize layout) ---
    hello = struct.pack("<III", 2, 7, 3) + bytes(range(32)) + struct.pack("<Q", 0x1122334455667788) + bytes(64)
    write_seed("hello.bin", hello)

    # --- snapshot manifest seed (serialize_snapshot_manifest layout) ---
    body = (
        "version=1\nnetwork=regtest\nchain_id=2\nheight=3\n"
        "block_hash=" + "ab" * 64 + "\n"
        "smt_root=" + "cd" * 32 + "\n"
        "mmr_utxo_root=" + "ef" * 32 + "\n"
        "utxo_count=3\nspent_count=0\n"
    )
    checksum = hashlib.sha3_256(body.encode()).hexdigest()
    write_seed("snapshot_manifest.txt", (body + f"checksum={checksum}\n").encode())

    # --- RPC request head seeds ---
    write_seed("rpc_head_get.txt",
               b"GET /height/12 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nAccept: */*\r\n\r\n")
    write_seed("rpc_head_post.txt",
               b"POST /tx/deadbeef HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")

    # --- real block/tx seeds via regtest RPC ---
    storage = os.path.join(tmp, "chain")
    wallet = os.path.join(tmp, "w_ed.dat")
    # Mine BEFORE starting RPC: LevelDB allows one process opener, so the
    # rpc server and the miner must not hold the same storage at once.
    run("mine", "1", wallet, storage)
    rpc_env = dict(env, AURELIA_RPC_ALLOW_PLAIN="1")
    rpc = subprocess.Popen([binary, "rpc", "19443", storage], env=rpc_env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                with urllib.request.urlopen("http://127.0.0.1:19443/info", timeout=2) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.2)
        time.sleep(0.5)
        with urllib.request.urlopen("http://127.0.0.1:19443/block", timeout=5) as r:
            tip = json.loads(r.read())["hash"]
        with urllib.request.urlopen(f"http://127.0.0.1:19443/blockhex/{tip}", timeout=5) as r:
            block_hex = json.loads(r.read())["hex"]
        write_seed("block_real.bin", bytes.fromhex(block_hex))
        with urllib.request.urlopen("http://127.0.0.1:19443/block", timeout=5) as r:
            info = json.loads(r.read())
        # txid of coinbase: fetch via /txhex needs txid; get from block page not available,
        # so skip tx seed if unknown — block seed already contains a real tx.
        print(f"real block tip={tip[:16]}... height={info.get('height')}")
    finally:
        rpc.terminate()
        try:
            rpc.wait(timeout=10)
        except Exception:
            rpc.kill()

    print(f"corpus written to {os.path.normpath(OUT)}")


if __name__ == "__main__":
    main()
