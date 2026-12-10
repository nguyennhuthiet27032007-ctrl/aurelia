# Aurelia (AUR)

Independent Layer-1 PoW/UTXO blockchain specification and early C++20 implementation.
This repository is **not mainnet-ready**. It implements a verifiable regtest core:
serialization, SHA3-512 PoW checks, UTXO validation, Ed25519-legacy signatures for
regtest, mining, chainstate with simple chainwork reorg, mempool admission, and tests.

Post-quantum signatures (ML-DSA-65 / SLH-DSA) are specified but **not yet integrated**;
no production signature backend exists in this tree yet.

## Status

- Implemented: deterministic serialization, block/transaction merkle rules, SHA3-512
  hashing via libsodium, UTXO set, coinbase maturity, fee accounting, continuous
  integer emission schedule, difficulty retarget (AUR-DIFF-1), simple chainwork reorg,
  CPU miner for regtest, wallet key/address helpers, regtest wallet file store
  (plaintext + Argon2id/XChaCha20-Poly1305 encrypted), `mine`/`wallet send` CLI,
  LevelDB block storage (height + hash index, atomic synchronous batches),
  MVP TCP P2P (`serve`/`push`/`fetch` GET_BLOCK),
  MVP observer HTTP RPC + `/explorer` page, Ed25519 regtest + ML-DSA-65
  (vendored pq-crystals reference) + SLH-DSA (OpenSSL EVP) signatures,
  unit tests, ASan/UBSan run, 200k-case deserialize fuzz smoke test.
- Not implemented yet: RocksDB migration, UTXO undo data/pruning, P2P
  mesh/auth/header-sync, secure password prompt, full explorer, snapshots,
  independent audit.

## Build

Requires CMake >= 3.20 or a C++20 compiler plus vendored libsodium headers/import lib.

```powershell
cmake --preset windows-clang-debug
cmake --build --preset debug
ctest --preset debug
```

Direct MinGW/Clang build used for local verification:

```powershell
$srcs = Get-ChildItem -Recurse src -Filter *.cpp |
  Where-Object { $_.FullName -notlike '*libsodium*' }
clang++ -std=c++20 -O2 -Isrc -Isrc/libsodium/include $srcs `
  src/libsodium/libsodium.dll.a -lws2_32 -o build/aurelia.exe
Copy-Item src/libsodium/libsodium.dll build/libsodium.dll
.\build\aurelia.exe info 2
.\build\aurelia.exe demo 200 2
# Optional local testnet loop (run in two terminals):
#   .\build\aurelia.exe serve 18444 build\node1.aub
#   .\build\aurelia.exe push 127.0.0.1 18444 20 build\node2.aub
#   .\build\aurelia.exe rpc 18555 build\node1.aub   then GET http://127.0.0.1:18555/info
# Regtest wallet flow:
#   .\build\aurelia.exe wallet new build\alice.dat
#   .\build\aurelia.exe mine 105 build\alice.dat build\alice_chain.aub
#   .\build\aurelia.exe wallet new build\bob.dat
#   .\build\aurelia.exe wallet send build\alice.dat <bob_address> 1000 build\alice_chain.aub
```

Unit tests:

```powershell
$srcs = Get-ChildItem -Recurse src -Filter *.cpp |
  Where-Object { $_.FullName -notlike '*libsodium*' -and $_.Name -ne 'main.cpp' }
clang++ -std=c++20 -O0 -g -Isrc -Isrc/libsodium/include $srcs `
  test/test_main.cpp src/libsodium/libsodium.dll.a -lws2_32 -o build/aurelia_test.exe
.\build\aurelia_test.exe
```

Expected: `checks=... failures=0` and `ALL TESTS PASS`.

## Parameters

- Chain IDs: `1` mainnet params, `2` regtest params.
- Total supply: `5,000,000,000,000,000` base units (50,000,000 AUR at 1e-8).
- Emission blocks: `52,596,000`; block interval target `600s`.
- PoW hash: SHA3-512; target is a fixed 64-byte big-endian integer.
- Regtest uses maximum target and permits Ed25519-legacy signatures for testing only.
- Mainnet params disable legacy signatures until an approved PQ backend exists.

## Documentation

See `doc/` for the draft specifications. Treat every document marked **Draft** as
non-normative until reviewed and approved.

## Security

Do not use this code for real value. There has been no independent audit. Report
suspected consensus/crypto issues privately first; see `SECURITY.md`.
