#!/usr/bin/env bash
# Restore a node from a backup_node.sh backup (F62).
# Usage: scripts/restore_node.sh <backup_dir> <storage_dir>
#
# SAFETY: refuses to restore into a non-empty directory (operator data is
# never deleted or overwritten by this script). Verifies MANIFEST.sha256
# when present before copying. Move any existing broken directory aside
# yourself first if you intend to replace it.
set -euo pipefail
SRC="${1:?usage: restore_node.sh <backup_dir> <storage_dir>}"
DST="${2:?usage: restore_node.sh <backup_dir> <storage_dir>}"
[ -d "$SRC/storage" ] || { echo "ERROR: $SRC/storage not found - not a node backup" >&2; exit 1; }
if [ -e "$DST" ] && [ -n "$(ls -A "$DST" 2>/dev/null)" ]; then
  echo "ERROR: target $DST is non-empty - refusing to overwrite operator data." >&2
  echo "Move it aside manually, then re-run." >&2
  exit 1
fi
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
