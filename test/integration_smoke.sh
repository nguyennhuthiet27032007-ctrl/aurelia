#!/usr/bin/env bash
# Multi-node integration smoke for Aurelia (regtest):
#   A serve (seedless) <- B serve (seed=A) <- C serve (seed=B), plus a
#   temporary D serve hosting alice's funded chain.
#   - a fresh pusher establishes A's branch (heights 1-3)
#   - alice syncs that branch, mines 102 more blocks (coinbase maturity),
#     sends 1000 to bob (height 106 on her local chain)
#   - A restarts hard (kill -9) seeding from D and header-syncs 4..106,
#     then alice pushes 107-109 racing a fresh fork pusher
#   - B is killed and restarted (partition/heal via periodic seed sync)
#   - malicious probe (garbage + truncated frame + connection flood) at A
#   - observer syncs from A, B and C must all reach height=109 with same tip
#   - bob's spendable balance on C's synced storage must be exactly 1000
# Usage: bash test/integration_smoke.sh [path-to-aurelia-binary]
set -euo pipefail
BIN="${1:-build/cmake-debug/src/aurelia.exe}"
mkdir -p .tmp
W="$(mktemp -d .tmp/integration.XXXXXX)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT

start() { # name port identity seed
  local name="$1" port="$2" id="$3" seed="${4:-}"
  if [ -n "$seed" ]; then
    AURELIA_NODE_IDENTITY_FILE="$W/$id" AURELIA_SEED_PEERS="$seed" \
      "$BIN" serve "$port" "$W/$name" > "$W/$name.log" 2>&1 &
  else
    AURELIA_NODE_IDENTITY_FILE="$W/$id" \
      "$BIN" serve "$port" "$W/$name" > "$W/$name.log" 2>&1 &
  fi
  PIDS+=($!)
}

start a 18571 idA.dat
start b 18572 idB.dat 127.0.0.1:18571
start c 18573 idC.dat 127.0.0.1:18572
sleep 3

# Establish A's branch with a fresh pusher (heights 1-3).
AURELIA_NODE_IDENTITY_FILE="$W/idP2.dat" "$BIN" push 127.0.0.1 18571 3 "$W/p2" > "$W/p2.log" 2>&1

# Wallet lifecycle on top of A's branch: alice syncs it, mines past
# coinbase maturity, and pays bob. Her chain (height 106) is local to p1.
"$BIN" wallet new "$W/alice.dat" > "$W/wallets.log" 2>&1
"$BIN" wallet new "$W/bob.dat" > "$W/bob_new.log" 2>&1
BOB="$(grep -oE 'aur1[0-9a-f]+' "$W/bob_new.log" | head -1)"
AURELIA_NODE_IDENTITY_FILE="$W/idP1.dat" "$BIN" sync 127.0.0.1 18571 "$W/p1" > "$W/p1sync.log" 2>&1
"$BIN" mine 102 "$W/alice.dat" "$W/p1" >> "$W/wallets.log" 2>&1
"$BIN" wallet send "$W/alice.dat" "$BOB" 1000 "$W/p1" >> "$W/wallets.log" 2>&1

# Serve alice's chain temporarily (D) and hard-restart A seeding from it,
# so A header-syncs heights 4..106 before any new blocks are pushed.
AURELIA_NODE_IDENTITY_FILE="$W/idP1.dat" "$BIN" serve 18575 "$W/p1" > "$W/d.log" 2>&1 &
DPID=$!
kill -9 "${PIDS[0]}" 2>/dev/null || true
sleep 1
AURELIA_NODE_IDENTITY_FILE="$W/idA.dat" AURELIA_SEED_PEERS=127.0.0.1:18575 \
  "$BIN" serve 18571 "$W/a" > "$W/a2.log" 2>&1 &
PIDS[0]=$!
sleep 5
kill "$DPID" 2>/dev/null || true

# Funded pusher extends the synced branch (107-109) racing a fresh fork pusher.
AURELIA_NODE_IDENTITY_FILE="$W/idP1.dat" "$BIN" push 127.0.0.1 18571 3 "$W/p1" > "$W/p1.log" 2>&1 &
P1=$!
AURELIA_NODE_IDENTITY_FILE="$W/idP3.dat" "$BIN" push 127.0.0.1 18571 3 "$W/p3" > "$W/p3.log" 2>&1 &
P2=$!
wait "$P1" "$P2"
sleep 17

# Partition: kill B, then heal by restarting it with the same seed/storage.
kill "${PIDS[1]}" 2>/dev/null || true
sleep 2
AURELIA_NODE_IDENTITY_FILE="$W/idB.dat" AURELIA_SEED_PEERS=127.0.0.1:18571 \
  "$BIN" serve 18572 "$W/b" > "$W/b2.log" 2>&1 &
PIDS[1]=$!
sleep 17

# Malicious probe against A; node must stay alive.
python3 test/malicious_probe.py 18571 || python test/malicious_probe.py 18571
sleep 2

tip_of() { # port dirname suffix
  AURELIA_NODE_IDENTITY_FILE="$W/idObs$3.dat" "$BIN" sync "127.0.0.1" "$1" "$W/$2" > "$W/$2.log" 2>&1
  grep -q 'height=109' "$W/$2.log"
  grep -oE 'tip=[0-9a-f]{128}' "$W/$2.log" | cut -d= -f2
}

TA="$(tip_of 18571 obsA a)"
TB="$(tip_of 18572 obsB b)"
TC="$(tip_of 18573 obsC c)"
[ "$TA" = "$TB" ] && [ "$TB" = "$TC" ]

# Bob's balance on C's synced storage must reflect the confirmed payment.
"$BIN" wallet balance "$W/bob.dat" "$W/obsC" > "$W/balance.log" 2>&1
grep -q 'spendable=1000' "$W/balance.log"

echo "integration smoke PASS tip=$TA (workdir $W)"
