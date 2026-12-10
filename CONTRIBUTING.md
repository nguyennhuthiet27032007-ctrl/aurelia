# Contributing

1. Read `BAN_KE_HOACH.md` and the relevant `doc/*_SPEC.md` / `doc/*.md` draft.
2. Keep consensus changes behind explicit specs, test vectors, and review.
3. Do not add floating point to consensus code.
4. Do not implement cryptographic primitives; use vetted libraries only.
5. Add tests for every consensus or serialization change.
6. Run unit tests, sanitizer build, and fuzz smoke test before submitting.

Build/test commands are in `README.md`.
