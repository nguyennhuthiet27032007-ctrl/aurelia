#!/usr/bin/env bash
# Back up a node storage directory (F62, hardened F63).
# Usage: scripts/backup_node.sh <storage_dir> <backup_dir> [identity_file]
#
# SAFETY: stop the node cleanly first (SIGINT) - copying a live LevelDB
# directory can capture a torn state; see doc/OPERATIONS.md. The script
# refuses: an existing backup_dir, a backup inside (or containing) the
# storage dir after symlink resolution, and any symlink inside the storage
# tree (a symlinked entry could smuggle data from outside the backup or
# point a later restore outside the target). Sibling files
# <storage>.peers/.mmr/.smt/.snapshot and the identity/trust files (when
# given) are copied alongside the database, because a chain-only copy
# loses peer book and pinned identities.
set -euo pipefail
umask 077
SRC="${1:?usage: backup_node.sh <storage_dir> <backup_dir> [identity_file]}"
DST="${2:?usage: backup_node.sh <storage_dir> <backup_dir> [identity_file]}"
IDENTITY="${3:-}"
[ -d "$SRC" ] || { echo "ERROR: storage dir $SRC not found" >&2; exit 1; }
[ ! -L "$SRC" ] || { echo "ERROR: storage dir $SRC is a symlink - refusing" >&2; exit 1; }
[ ! -e "$DST" ] || { echo "ERROR: backup dir $DST exists - refusing to overwrite" >&2; exit 1; }
if [ -n "$(find "$SRC" -type l -print -quit)" ]; then
  echo "ERROR: storage tree contains a symlink - refusing to follow it into a backup" >&2
  find "$SRC" -type l >&2
  exit 1
fi
# Canonical (symlink-resolved) containment check in both directions.
canon() {
  local p="$1" parent base
  if [ -d "$p" ]; then (cd "$p" && pwd -P); return; fi
  parent=$(dirname "$p"); base=$(basename "$p")
  if [ -d "$parent" ]; then (cd "$parent" && printf '%s/%s\n' "$(pwd -P)" "$base");
  else printf '%s\n' "$p"; fi
}
SRC_C=$(canon "$SRC")
DST_C=$(canon "$DST")
case "$DST_C/" in "$SRC_C"|"$SRC_C"/*)
  echo "ERROR: backup dir resolves inside the storage dir - refusing" >&2; exit 1;; esac
case "$SRC_C/" in "$DST_C"|"$DST_C"/*)
  echo "ERROR: storage dir resolves inside the backup dir - refusing" >&2; exit 1;; esac
for suffix in peers mmr smt snapshot; do
  if [ -L "$SRC.$suffix" ]; then
    echo "ERROR: sibling $SRC.$suffix is a symlink - refusing" >&2; exit 1
  fi
done
if [ -n "$IDENTITY" ] && [ -L "$IDENTITY" ]; then
  echo "ERROR: identity file is a symlink - refusing" >&2; exit 1
fi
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
