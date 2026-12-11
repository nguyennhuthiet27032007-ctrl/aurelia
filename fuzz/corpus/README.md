# Fuzz seed corpus (F66)

Regenerate with: `python3 scripts/fuzz_corpus_gen.py [path-to-aurelia-binary]`

- `block_real.bin` — a real mined regtest block fetched via RPC `/blockhex`.
- `wallet_plain_*.txt`, `wallet_encrypted.txt` — **throwaway generated
  wallets with zero value on regtest**, created solely as fuzz seeds.
  They hold no assets and control nothing; do not reuse them as real wallets.
- `auth2_pubkey.bin`, `auth2_sig.bin`, `hello.bin`, `snapshot_manifest.txt`,
  `rpc_head_*.txt` — structured seeds built from the wire/file formats.

Replay: `./aurelia_fuzz_deserialize fuzz/corpus` (standalone driver) or use
as libFuzzer corpus dir in CI (`linux-fuzz-tsan` job). New crash inputs found
by fuzzing must be minimized and added here with a regression test.
