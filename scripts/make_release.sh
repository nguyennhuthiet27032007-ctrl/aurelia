#!/usr/bin/env bash
# Builds the release preset into an output directory and writes SHA256SUMS.txt.
# Optional detached GPG signature when AURELIA_RELEASE_GPG_KEY is set.
# Usage: scripts/make_release.sh [output_dir]   (default: dist)
set -euo pipefail
cd "$(dirname "$0")/.."
# Reproducible builds: pin SOURCE_DATE_EPOCH so the PE TimeDateStamp (and
# any __DATE__/__TIME__ expansions) are deterministic. Verified: two
# independent build trees produce a bitwise-identical aurelia.exe when
# this is set (without it, exactly the PE timestamp bytes differ).
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
OUT="${1:-dist}"
cmake --preset windows-clang-release
cmake --build --preset release
mkdir -p "$OUT"
cp build/cmake-release/src/aurelia.exe "$OUT/"
cp src/libsodium/libsodium.dll "$OUT/" 2>/dev/null || true
# Hash every shipped file (binary + its runtime DLL when present) so
# verify_release can detect a swapped/missing DLL, not just a bad exe.
(cd "$OUT" && sha256sum aurelia.exe $([ -f libsodium.dll ] && echo libsodium.dll) > SHA256SUMS.txt)
echo "wrote $OUT/SHA256SUMS.txt"
cat "$OUT/SHA256SUMS.txt"
if [ -n "${AURELIA_RELEASE_GPG_KEY:-}" ]; then
  # Delegate to sign_release.sh so fingerprint/keyring policy lives in one
  # place (full-fingerprint + secret-key checks; see that script).
  bash scripts/sign_release.sh "$OUT"
else
  echo "NOTE: no signing key configured (AURELIA_RELEASE_GPG_KEY unset) — release is unsigned"
fi
