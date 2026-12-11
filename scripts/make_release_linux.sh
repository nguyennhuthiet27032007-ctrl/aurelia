#!/usr/bin/env bash
# Builds the Aurelia Linux release binary into an output directory and
# writes SHA256SUMS.txt. Optional detached GPG signature when
# AURELIA_RELEASE_GPG_KEY is set.
# Usage: scripts/make_release_linux.sh [output_dir]   (default: dist-linux)
#
# Prerequisites (Debian/Ubuntu): clang ninja-build pkg-config libsodium-dev
# libleveldb-dev libsnappy-dev, plus an OpenSSL >= 3.5 prefix for SLH-DSA
# EVP support (point AURELIA_OPENSSL_ROOT at it; the CI workflow builds one
# from source into $HOME/openssl35).
set -euo pipefail
cd "$(dirname "$0")/.."
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
OUT="${1:-dist-linux}"
CMAKE_BIN="${CMAKE:-cmake}"
BUILD_DIR="${BUILD_DIR:-build-release-linux}"
OPENSSL_ROOT="${AURELIA_OPENSSL_ROOT:-$HOME/openssl35}"

"$CMAKE_BIN" -S . -B "$BUILD_DIR" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
    -DAURELIA_OPENSSL_ROOT="$OPENSSL_ROOT" \
    -DAURELIA_LEVELDB_ROOT=/usr \
    -DAURELIA_BUILD_TESTS=OFF
"$CMAKE_BIN" --build "$BUILD_DIR" --target aurelia -j"$(nproc)"
mkdir -p "$OUT"
cp "$BUILD_DIR/src/aurelia" "$OUT/"
(cd "$OUT" && sha256sum aurelia > SHA256SUMS.txt)
echo "wrote $OUT/SHA256SUMS.txt"
cat "$OUT/SHA256SUMS.txt"
if [ -n "${AURELIA_RELEASE_GPG_KEY:-}" ]; then
  # Delegate to sign_release.sh so fingerprint/keyring policy lives in one
  # place (full-fingerprint + secret-key checks; see that script).
  bash scripts/sign_release.sh "$OUT"
else
  echo "NOTE: no signing key configured (AURELIA_RELEASE_GPG_KEY unset) — release is unsigned"
fi
