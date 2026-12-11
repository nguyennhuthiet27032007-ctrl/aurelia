#!/usr/bin/env bash
# Cross-version compatibility smoke (F65) — REAL two-binary P2P test.
#
# OLD = binary built from pre-F64-01 code (no expected-target enforcement:
#       any target <= pow_limit with valid PoW is accepted).
# NEW = binary with F64-01 enforcement (header.target must equal the
#       branch-expected AUR-DIFF-1 target).
#
# Checks (regtest, both directions over real TCP + AUTH2):
#   1. NEW syncs a chain produced by OLD's miner      -> digests equal
#   2. OLD syncs a chain produced by NEW's miner      -> digests equal
#   3. NEW-mined blocks pushed to OLD serve           -> OLD accepts (h5)
#   4. OLD-mined blocks pushed to NEW serve           -> NEW accepts (h5)
# (3)/(4) are the upgrade-relevant directions: every block produced by the
# reference miner satisfies BOTH rule sets, because the miner always sets
# the expected target. A deviating-target block (crafted, not miner-made)
# is accepted by OLD and rejected by NEW — that consensus tightening is
# unit-tested in test_expected_target_enforcement and cannot be produced
# by either binary's miner, so it is not exercised here.
#
# Digests are read from client/sync-copy storages (unlocked), never from a
# live serve storage (LevelDB would refuse the second opener).
#
# Usage: bash test/cross_version_smoke.sh <old-binary> <new-binary>
set -euo pipefail
OLD_BIN="${1:?usage: cross_version_smoke.sh <old-binary> <new-binary>}"
NEW_BIN="${2:?usage: cross_version_smoke.sh <old-binary> <new-binary>}"
cd "$(dirname "$0")/.."
mkdir -p .tmp
W="$(mktemp -d .tmp/xver.XXXXXX)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
}
trap cleanup EXIT

start() { # bin name port identity
  local bin="$1" name="$2" port="$3" id="$4"
  AURELIA_NODE_IDENTITY_FILE="$W/$id" "$bin" serve "$port" "$W/$name" > "$W/$name.log" 2>&1 &
  PIDS+=($!)
}

digest_of() { # bin storage -> "height=N tip=... digest=..."
  "$1" utxodigest "$2" 2>/dev/null | grep -E '^(height|tip|digest)=' | tr '\n' ' '
}

fail() { echo "XVER FAIL: $1" >&2; exit 1; }

sync_to() { # bin host port storage identity -> syncs into storage (fresh dir)
  AURELIA_NODE_IDENTITY_FILE="$W/$5" "$1" sync "$2" "$3" "$4" > "$W/sync-$5.log" 2>&1
}

# --- 1. OLD chain -> NEW syncs -------------------------------------------------
start "$OLD_BIN" oldchain 18641 idOld
sleep 2
AURELIA_NODE_IDENTITY_FILE="$W/idPushOld" "$OLD_BIN" push 127.0.0.1 18641 3 "$W/oldpush" > "$W/pushold.log" 2>&1
sleep 2
sync_to "$OLD_BIN" 127.0.0.1 18641 "$W/oldcopy" idOldCopy
sync_to "$NEW_BIN" 127.0.0.1 18641 "$W/newfromold" idNewSync
OLD_D="$(digest_of "$OLD_BIN" "$W/oldcopy")"
NEW_D="$(digest_of "$NEW_BIN" "$W/newfromold")"
echo "old chain (old copy): $OLD_D"
echo "old chain (new sync): $NEW_D"
[ "$OLD_D" = "$NEW_D" ] || fail "NEW could not sync OLD-mined chain (direction 1)"

# --- 3. NEW miner extends OLD serve --------------------------------------------
AURELIA_NODE_IDENTITY_FILE="$W/idPushNew" "$NEW_BIN" push 127.0.0.1 18641 2 "$W/newfromold" > "$W/pushnew.log" 2>&1
sleep 2
sync_to "$OLD_BIN" 127.0.0.1 18641 "$W/oldcopy2" idOldCopy2
OLD_D="$(digest_of "$OLD_BIN" "$W/oldcopy2")"
NEW_D="$(digest_of "$NEW_BIN" "$W/newfromold")"
echo "after new push (old copy): $OLD_D"
echo "after new push (new pusher): $NEW_D"
[ "$OLD_D" = "$NEW_D" ] || fail "OLD did not accept NEW-mined extension (direction 3)"
kill "${PIDS[0]}" 2>/dev/null || true
sleep 1

# --- 2+4. NEW chain -> OLD syncs; OLD miner extends NEW serve ------------------
start "$NEW_BIN" newchain 18642 idNew
sleep 2
AURELIA_NODE_IDENTITY_FILE="$W/idPushNew2" "$NEW_BIN" push 127.0.0.1 18642 3 "$W/newpush" > "$W/pushnew2.log" 2>&1
sleep 2
sync_to "$NEW_BIN" 127.0.0.1 18642 "$W/newcopy" idNewCopy
sync_to "$OLD_BIN" 127.0.0.1 18642 "$W/oldfromnew" idOldSync
NEW_D="$(digest_of "$NEW_BIN" "$W/newcopy")"
OLD_D="$(digest_of "$OLD_BIN" "$W/oldfromnew")"
echo "new chain (new copy): $NEW_D"
echo "new chain (old sync): $OLD_D"
[ "$NEW_D" = "$OLD_D" ] || fail "OLD could not sync NEW-mined chain (direction 2)"

AURELIA_NODE_IDENTITY_FILE="$W/idPushOld2" "$OLD_BIN" push 127.0.0.1 18642 2 "$W/oldfromnew" > "$W/pushold2.log" 2>&1
sleep 2
sync_to "$NEW_BIN" 127.0.0.1 18642 "$W/newcopy2" idNewCopy2
NEW_D="$(digest_of "$NEW_BIN" "$W/newcopy2")"
OLD_D="$(digest_of "$OLD_BIN" "$W/oldfromnew")"
echo "after old push (new copy): $NEW_D"
echo "after old push (old pusher): $OLD_D"
[ "$NEW_D" = "$OLD_D" ] || fail "NEW did not accept OLD-mined extension (direction 4)"

echo "XVER PASS: old/new binaries interoperate in both directions (sync + extension)"
