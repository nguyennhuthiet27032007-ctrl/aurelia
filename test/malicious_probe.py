#!/usr/bin/env python3
"""Adversarial probe for a running Aurelia serve node.

Sends garbage bytes, a truncated frame claiming a huge payload, and a
connection flood (80 held sockets) at the target port. The node must stay
alive and keep serving afterwards (verified by the caller via sync).
Usage: malicious_probe.py <port>
"""

import os
import socket
import sys
import time

port = int(sys.argv[1]) if len(sys.argv) > 1 else 18571


def connect():
    return socket.create_connection(("127.0.0.1", port), timeout=5)


# 1) Garbage flood on fresh connections.
for _ in range(5):
    try:
        s = connect()
        s.sendall(os.urandom(4096))
        s.close()
    except OSError:
        pass

# 2) Truncated frame: header claiming a 4 MiB payload, then close early.
try:
    s = connect()
    s.sendall(
        b"AUR1"
        + (1).to_bytes(4, "little")
        + (3).to_bytes(2, "little")
        + (4 * 1024 * 1024).to_bytes(4, "little")
        + b"\x00" * 8
    )
    s.close()
except OSError:
    pass

# 3) Connection flood: hold 80 sockets briefly (server caps peers at 64
#    total and 8 per IP; excess must be refused/dropped, server stays alive).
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

print("malicious probe done")
