#!/usr/bin/env bash
# Verify a release directory: SHA256SUMS.txt checksums, plus detached GPG
# signature when SHA256SUMS.txt.asc is present.
# Usage: scripts/verify_release.sh <release_dir> [--strict]
#   --strict  also fail when no signature is present (unsigned release).
# Exit codes: 0 ok (signed, or unsigned without --strict), 1 checksum or
# signature failure, 2 missing inputs.
set -euo pipefail
DIR="${1:?usage: verify_release.sh <release_dir> [--strict]}"
STRICT="${2:-}"
SUMS="$DIR/SHA256SUMS.txt"
[ -f "$SUMS" ] || { echo "ERROR: $SUMS not found" >&2; exit 2; }
(cd "$DIR" && sha256sum -c SHA256SUMS.txt)
if [ -f "$SUMS.asc" ]; then
  command -v gpg >/dev/null || { echo "ERROR: signature present but gpg missing" >&2; exit 1; }
  gpg --verify "$SUMS.asc" "$SUMS"
  echo "verify_release: checksums OK, GPG signature OK"
else
  echo "WARNING: no SHA256SUMS.txt.asc - release is UNSIGNED" >&2
  if [ "$STRICT" = "--strict" ]; then
    echo "verify_release: FAIL (--strict requires a signature)" >&2
    exit 1
  fi
  echo "verify_release: checksums OK (unsigned)"
fi
