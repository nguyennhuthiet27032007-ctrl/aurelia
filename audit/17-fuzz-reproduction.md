# 17 — Fuzz corpus & reproduction instructions

Harnesses: `fuzz/fuzz_deserialize.cpp` (libFuzzer entry),
`fuzz/fuzz_deserialize_standalone.cpp` (MinGW standalone mutation driver),
`fuzz/fuzz_mutation_driver.cpp`. Coverage: tx (full/no-witness), block,
P2P framing + HELLO, compact block, inventory, blocktx req/resp, SMT
tree+proof deserialize, snapshot manifest parse.

Reproduce/run:
- CI (authoritative): job `linux-fuzz-tsan` in `.github/workflows/ci.yml`
  builds with `-fsanitize=fuzzer,address,undefined`, runs 120s.
- Local standalone (Windows/MinGW): build target `aurelia_fuzz_deserialize`,
  run it — prints iteration count; crashes save nothing automatically, so
  capture the seed/iteration from output when reporting.
- Corpus: CI starts from an empty corpus dir (no checked-in seeds — F64-05
  gap). When you find a crash: save the exact input bytes, note commit +
  harness + sanitizer flags, report per `audit/FINDING_TEMPLATE.md`.

Known un-fuzzed parsers (F64-05): wallet file parser, AUTH2 inline message
parsing, RPC request parsing, accept_block state transition.
