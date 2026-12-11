# 15 — Build instructions

Canonical: `README.md`, `CMakePresets.json`, `.github/workflows/ci.yml`,
`docs/RELEASE_ENGINEERING_F62.md` (reproducibility conditions + dependency
manifest in `docs/RELEASE_CANDIDATE_F61.md`).

Windows (preset): `cmake --preset windows-clang-release` then
`cmake --build --preset release` (needs `.deps/` prefixes: static OpenSSL
3.5.4 + LevelDB built locally — provenance must be recorded at handover).
Linux: `bash scripts/make_release_linux.sh dist-linux` (needs clang, ninja,
libsodium-dev, libleveldb-dev, libsnappy-dev, OpenSSL ≥3.5 prefix in
`$HOME/openssl35` or `AURELIA_OPENSSL_ROOT`).

Reproducibility: `SOURCE_DATE_EPOCH=1735689600` pinned by release scripts;
two clean builds compared bitwise in CI (`cmp`) and verified on Windows at
F62 (SHA256 `9ca1df9d…` reproduced independently — see
`docs/RELEASE_CANDIDATE_F62.md`). Releases are UNSIGNED until the owner
provisions the official GPG key (see `docs/OWNER_DECISIONS_F63.md` item 4).
