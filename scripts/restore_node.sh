#!/usr/bin/env bash
# Restore a node from a backup_node.sh backup (F62, hardened F63).
# Usage: scripts/restore_node.sh <backup_dir> <storage_dir>
#
# SAFETY: refuses to restore into a non-empty directory OR onto any
# pre-existing sibling file (<storage>.peers/.mmr/.smt/.snapshot) -
# operator data is never deleted or overwritten by this script. Refuses
# symlink targets/sources and a target resolving inside the backup.
# Verifies MANIFEST.sha256 when present before copying. Move any existing
# broken directory aside yourself first if you intend to replace it.
set -euo pipefail
SRC="${1:?usage: restore_node.sh <backup_dir> <storage_dir>}"
DST="${2:?usage: restore_node.sh <backup_dir> <storage_dir>}"
[ -d "$SRC/storage" ] || { echo "ERROR: $SRC/storage not found - not a node backup" >&2; exit 1; }
[ ! -L "$SRC" ] && [ ! -L "$SRC/storage" ] || { echo "ERROR: backup source is a symlink - refusing" >&2; exit 1; }
[ ! -L "$DST" ] || { echo "ERROR: target $DST is a symlink - refusing" >&2; exit 1; }
if [ -n "$(find "$SRC" -type l -print -quit)" ]; then
  echo "ERROR: backup tree contains a symlink - refusing to restore through it" >&2
  find "$SRC" -type l >&2
  exit 1
fi
if [ -e "$DST" ] && [ -n "$(ls -A "$DST" 2>/dev/null)" ]; then
  echo "ERROR: target $DST is non-empty - refusing to overwrite operator data." >&2
  echo "Move it aside manually, then re-run." >&2
  exit 1
fi
for suffix in peers mmr smt snapshot; do
  if [ -e "$DST.$suffix" ] || [ -L "$DST.$suffix" ]; then
    echo "ERROR: sibling $DST.$suffix already exists - refusing to overwrite it." >&2
    echo "Move it aside manually, then re-run." >&2
    exit 1
  fi
done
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
  echo "ERROR: target resolves inside the backup dir - refusing" >&2; exit 1;; esac
case "$SRC_C/" in "$DST_C"|"$DST_C"/*)
  echo "ERROR: backup resolves inside the target dir - refusing" >&2; exit 1;; esac
if [ -f "$SRC/MANIFEST.sha256" ]; then
  (cd "$SRC" && sha256sum -c MANIFEST.sha256 >/dev/null) || {
    echo "ERROR: backup manifest verification FAILED - corruption or tampering" >&2; exit 1; }
  echo "manifest verified"
fi
mkdir -p "$DST"
cp -a "$SRC/storage/." "$DST/"
for suffix in peers mmr smt snapshot; do
  [ -e "$SRC/storage.$suffix" ] && cp -a "$SRC/storage.$suffix" "$DST.$suffix"
done
cat <<EOF
Restored to $DST
Next: restore identity/trust files from $SRC if backed up, start the node,
then confirm height/tip match the backup-time values:
  aurelia --network <network> serve <port> $DST
  curl -s http://127.0.0.1:<rpc_port>/info
EOF
