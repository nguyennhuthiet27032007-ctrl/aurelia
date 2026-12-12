#!/usr/bin/env bash
# Aurelia safe self-upgrade (F85/F86): swap the node binary for a verified
# release binary, with backup + rollback. Storage/data is never touched.
#
# Usage: scripts/self_upgrade.sh <release_dir> <install_dir> --yes
# Requires env AURELIA_SELF_UPGRADE=YES. release_dir must contain the
# candidate binary (aurelia.exe on Windows, aurelia on Linux) and a
# SHA256SUMS.txt covering it (see scripts/make_release.sh). Optional GPG:
# when AURELIA_RELEASE_GPG_KEY is set, a detached signature over
# SHA256SUMS.txt from scripts/sign_release.sh is also required to verify.
set -euo pipefail

REL="${1:-}"
INST="${2:-}"
CONFIRM="${3:-}"
if [ -z "$REL" ] || [ -z "$INST" ]; then
  echo "usage: self_upgrade.sh <release_dir> <install_dir> --yes" >&2
  exit 2
fi
if [ "$CONFIRM" != "--yes" ]; then
  echo "refusing: pass --yes to confirm the upgrade" >&2
  exit 2
fi
if [ "${AURELIA_SELF_UPGRADE:-}" != "YES" ]; then
  echo "refusing: set AURELIA_SELF_UPGRADE=YES to arm self-upgrade" >&2
  exit 2
fi

# Pick the candidate binary name for this platform layout.
BINNAME=""
for n in aurelia.exe aurelia; do
  if [ -f "$REL/$n" ]; then BINNAME="$n"; break; fi
done
if [ -z "$BINNAME" ]; then
  echo "refusing: no aurelia binary found in $REL" >&2
  exit 1
fi
CUR="$INST/$BINNAME"
CAND="$REL/$BINNAME"
SUMS="$REL/SHA256SUMS.txt"
[ -f "$SUMS" ] || { echo "refusing: $SUMS missing" >&2; exit 1; }

echo "verifying checksums in $REL ..."
(cd "$REL" && sha256sum -c SHA256SUMS.txt) || {
  echo "refusing: checksum verification FAILED" >&2
  exit 1
}
if [ -n "${AURELIA_RELEASE_GPG_KEY:-}" ]; then
  SIG="$REL/SHA256SUMS.txt.sig"
  [ -f "$SIG" ] || { echo "refusing: signature file $SIG missing but a signing key is configured" >&2; exit 1; }
  gpg --verify "$SIG" "$SUMS" || { echo "refusing: GPG verification FAILED" >&2; exit 1; }
  echo "gpg signature ok"
fi

new_ver="$("$CAND" version 2>/dev/null | awk '{print $NF}')" || new_ver=""
[ -n "$new_ver" ] || { echo "refusing: candidate binary does not run 'version'" >&2; exit 1; }

had_current=0
cur_ver=""
if [ -f "$CUR" ]; then
  had_current=1
  cur_ver="$("$CUR" version 2>/dev/null | awk '{print $NF}')" || cur_ver=""
  if [ -n "$cur_ver" ] && [ "$cur_ver" != "$new_ver" ]; then
    top="$(printf '%s\n%s\n' "$cur_ver" "$new_ver" | sort -V | tail -1)"
    if [ "$top" != "$new_ver" ]; then
      echo "refusing: downgrade from $cur_ver to $new_ver" >&2
      exit 1
    fi
  fi
fi
echo "upgrading: ${cur_ver:-<fresh install>} -> $new_ver"

rollback() {
  echo "smoke test failed - rolling back" >&2
  if [ "$had_current" = "1" ] && [ -f "$CUR.prev" ]; then
    mv -f "$CUR.prev" "$CUR" || true
  fi
  if [ -f "$INST/libsodium.dll.prev" ]; then
    mv -f "$INST/libsodium.dll.prev" "$INST/libsodium.dll" || true
  fi
  echo "rollback complete" >&2
  exit 1
}

# Backup current binary (and runtime DLL when the release ships one).
if [ "$had_current" = "1" ]; then cp -p "$CUR" "$CUR.prev"; fi
if [ -f "$REL/libsodium.dll" ] && [ -f "$INST/libsodium.dll" ]; then
  cp -p "$INST/libsodium.dll" "$INST/libsodium.dll.prev"
fi

# Atomic swap on the same filesystem (rename within install dir).
cp "$CAND" "$INST/$BINNAME.new"
mv -f "$INST/$BINNAME.new" "$CUR"
if [ -f "$REL/libsodium.dll" ]; then
  cp "$REL/libsodium.dll" "$INST/libsodium.dll.new"
  mv -f "$INST/libsodium.dll.new" "$INST/libsodium.dll"
fi

# Smoke test the swapped binary before declaring success.
if ! "$CUR" version >/dev/null 2>&1 || ! "$CUR" info 1 >/dev/null 2>&1; then
  rollback
fi
rm -f "$CUR.prev" "$INST/libsodium.dll.prev"
echo "upgrade complete: $new_ver (storage/data untouched)"
