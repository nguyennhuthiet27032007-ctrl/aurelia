#!/usr/bin/env bash
# Back up a node storage directory (F62).
# Usage: scripts/backup_node.sh <storage_dir> <backup_dir> [identity_file]
#
# SAFETY: stop the node cleanly first (SIGINT) - copying a live LevelDB
# directory can capture a torn state; see doc/OPERATIONS.md. The script
# refuses to write into the storage dir itself and refuses an existing
# backup_dir. Sibling files <storage>.peers/.mmr/.smt/.snapshot and the
# identity/trust files (when given) are copied alongside the database,
# because a chain-only copy loses peer book and pinned identities.
set -euo pipefail
SRC="${1:?usage: backup_node.sh <storage_dir> <backup_dir> [identity_file]}"
DST="${2:?usage: backup_node.sh <storage_dir> <backup_dir> [identity_file]}"
IDENTITY="${3:-}"
[ -d "$SRC" ] || { echo "ERROR: storage dir $SRC not found" >&2; exit 1; }
[ ! -e "$DST" ] || { echo "ERROR: backup dir $DST exists - refusing to overwrite" >&2; exit 1; }
case "$DST" in "$SRC"|"$SRC"/*) echo "ERROR: backup dir inside storage dir" >&2; exit 1;; esac
mkdir -p "$DST"
cp -a "$SRC" "$DST/storage"
for suffix in peers mmr smt snapshot; do
  [ -e "$SRC.$suffix" ] && cp -a "$SRC.$suffix" "$DST/storage.$suffix"
done
if [ -n "$IDENTITY" ]; then
  [ -f "$IDENTITY" ] && cp -a "$IDENTITY" "$DST/identity.dat"
  [ -f "$IDENTITY.trust" ] && cp -a "$IDENTITY.trust" "$DST/identity.dat.trust"
fi
chmod -R go-rwx "$DST" 2>/dev/null || true
(cd "$DST" && find . -type f ! -name 'MANIFEST.sha256' -exec sha256sum {} + > MANIFEST.sha256)
echo "backup written: $DST"
echo "manifest: $DST/MANIFEST.sha256"
echo "Record in the runbook: height/tip at backup time (RPC /info before stop)."
