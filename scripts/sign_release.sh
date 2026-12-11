#!/usr/bin/env bash
# Sign a release directory's SHA256SUMS.txt with the owner's GPG key.
# Usage: scripts/sign_release.sh <release_dir>
#
# Policy (F62): this script NEVER creates a key. If
# AURELIA_RELEASE_GPG_KEY is unset (or the key is not in the local secret
# keyring) it exits non-zero and the release stays UNSIGNED. No placeholder
# or substitute key is ever used, and no signature is published for a
# release that was not signed by the configured official key.
set -euo pipefail
DIR="${1:?usage: sign_release.sh <release_dir>}"
SUMS="$DIR/SHA256SUMS.txt"
[ -f "$SUMS" ] || { echo "ERROR: $SUMS not found" >&2; exit 1; }
KEY="${AURELIA_RELEASE_GPG_KEY:-}"
if [ -z "$KEY" ]; then
  echo "ERROR: AURELIA_RELEASE_GPG_KEY unset - release remains UNSIGNED." >&2
  echo "Provision the official release key first (see docs/RELEASE_ENGINEERING_F62.md)." >&2
  exit 2
fi
command -v gpg >/dev/null || { echo "ERROR: gpg not found" >&2; exit 1; }
# Require a full 40-hex fingerprint: a short/ambiguous key ID could match a
# different secret key in the keyring than the official release key.
case "$KEY" in
  *[!0-9A-Fa-f]*|'')
    echo "ERROR: AURELIA_RELEASE_GPG_KEY must be a full 40-hex fingerprint" >&2
    exit 2 ;;
esac
[ "${#KEY}" -eq 40 ] || {
  echo "ERROR: AURELIA_RELEASE_GPG_KEY must be a full 40-hex fingerprint (got ${#KEY} chars)" >&2
  exit 2
}
# The fingerprint in the keyring must match exactly, not merely exist.
if ! gpg --list-secret-keys --with-colons --with-fingerprint "$KEY" 2>/dev/null \
     | awk -F: -v k="$KEY" '$1=="fpr" && toupper($10)==toupper(k) {found=1} END {exit !found}'; then
  echo "ERROR: secret key with fingerprint '$KEY' not in local keyring - refusing to sign." >&2
  exit 2
fi
gpg --batch --yes --armor --detach-sign -u "$KEY" -o "$SUMS.asc" "$SUMS"
echo "signed: $SUMS.asc (key $KEY)"
gpg --verify "$SUMS.asc" "$SUMS"
