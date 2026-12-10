# Testing

Status: **Draft**

## Current automated checks

- `test/test_main.cpp`: serialization roundtrip/truncation, merkle determinism,
  BigUInt arithmetic, subsidy vectors, PoW target compare, regtest mining,
  mature/immature spends, invalid block cases, signature tamper, mempool conflict,
  chainwork reorg, mainnet legacy rejection.
- `fuzz/fuzz_deserialize_standalone.cpp`: 200,000 deterministic random/mutated
  deserialize iterations for transaction and block parsers.
- Sanitizer build: `-fsanitize=address,undefined`.

## Verified locally

- Unit tests: `checks=1631 failures=0`, `ALL TESTS PASS`.
- ASan/UBSan unit tests pass.
- Fuzz smoke: `fuzz iterations=200000 done` with no sanitizer report.
- CLI demo: `aurelia demo 200 2` and `demo 1000 2` completed on regtest.
- Storage: `test_storage` persists 3 blocks to `build/test_chain_storage.aub`,
  reloads them, and verifies height/tip/UTXO count.
- P2P/RPC manual check: `serve 18444` + `push 127.0.0.1 18444 5` synced 5
  blocks; `rpc 18555` served `/info` and `/blockcount` from the same storage.
  `serve` + `fetch 1 10` downloaded blocks 1-10 from peer storage; `sync`
  downloaded all missing blocks to the peer hello height; two concurrent `push`
  clients synced without races; `headers` fetched 10 headers with PoW/linkage
  checks; `AURELIA_AUTH_KEY` PSK rejected no-key peers and accepted keyed peers.
- Wallet manual check: `wallet new` + `mine 105` funded a regtest wallet;
  `wallet send` alice->bob (1000 units) and bob->alice (500 units) both mined
  successfully at heights 106 and 107.
- Encrypted wallet manual check: `wallet newenc` + `wallet info` with correct
  password succeeded; wrong password rejected; `mine`/`wallet send` with
  encrypted wallet worked at height 106.
- Adversarial pass found and fixed: recursive `Hash256/Hash512` equality,
  coinbase `OutPoint` null index, transaction witness count mismatch,
  unbounded block `tx_count`, address encoding length/parse, multiple coinbase
  transactions, miner fee simulation for chained spends, duplicate inputs in one
  transaction, non-`SIGHASH_ALL` types, non-canonical compactSize, strict null
  outpoint checks, mainnet minimum-target floor, equal-work and deep reorg
  handling, duplicate inputs, bad sighash type, non-canonical compactSize,
  unspendable output scripts, ML-DSA-65 keygen/sign/verify/tamper/seeded-keygen,
  mainnet ML-DSA transaction acceptance, block-storage checksum/truncation recovery,
  encrypted-wallet wrong-password/corrupt-file rejection, and net-protocol
  deserialize fuzz coverage.

## Still required

- Coverage-guided fuzzing (libFuzzer/AFL) on supported platforms.
- ThreadSanitizer once networking/mining threads exist.
- Multi-process P2P sync, partition, eclipse, and malicious-peer tests.
- Database crash/recovery tests after RocksDB integration.
- Independent consensus and crypto audit before any value.
