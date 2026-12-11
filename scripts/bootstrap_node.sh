#!/usr/bin/env bash
# Bootstrap a new node workdir (F62, hardened F63): directory layout +
# seed-node env file copied from ops/seed-node.env.example with owner-only
# permissions from creation (umask 077). Creates NO keys, touches NO
# network, and refuses to overwrite an existing env file - including a
# dangling symlink, which a plain -e test would miss and cp would follow.
# Usage: scripts/bootstrap_node.sh <workdir>
set -euo pipefail
cd "$(dirname "$0")/.."
WORK="${1:?usage: bootstrap_node.sh <workdir>}"
umask 077
mkdir -p "$WORK/data" "$WORK/backups" "$WORK/logs"
ENVF="$WORK/seed-node.env"
if [ -e "$ENVF" ] || [ -L "$ENVF" ]; then
  echo "ERROR: $ENVF exists - refusing to overwrite operator config" >&2
  exit 1
fi
[ -f ops/seed-node.env.example ] || {
  echo "ERROR: ops/seed-node.env.example template missing from this checkout" >&2
  exit 1
}
cp ops/seed-node.env.example "$ENVF"
chmod 600 "$ENVF" 2>/dev/null || true
cat <<EOF
Bootstrapped $WORK
Next steps:
  1. Edit $ENVF (network, identity path, seed peers, RPC token/cert).
     Identity secret is auto-created on first start inside the workdir -
     protect it like a wallet.
  2. Start (example):  aurelia --network testnet serve 19331 $WORK/data
  3. Full runbook: docs/OPERATIONS_RUNBOOK_F62.md
EOF
