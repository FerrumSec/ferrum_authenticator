---
name: otp-rfc-conformance
description: How to test the otp, uri, vault, and import crates for correctness - RFC test vectors, property/round-trip tests, fuzzing, and cross-binding parity between Rust, Swift, and Kotlin. Use when writing or reviewing code generation, otpauth:// parsing, or any import/export parser.
---

# OTP and parser conformance testing

Wrong codes and unsafe parsing are the two failure modes this product cannot ship with (I7, T-07 in
the PRD's threat model). Both are machine-checkable, so prefer a failing test over a review comment.

## Code generation (`otp` crate)

- HOTP: run RFC 4226 Appendix D's test vectors.
- TOTP: run RFC 6238 Appendix B's test vectors, for all three required hashes (SHA-1, SHA-256,
  SHA-512), not just SHA-1.
- Cover the full supported parameter space from the PRD: 6 to 8 digits, periods from 15 to 300
  seconds. A vector suite that only exercises the default (6 digits, 30s, SHA-1) does not prove the
  others work.
- Run the same vectors twice more: once through the generated Swift binding, once through the
  generated Kotlin binding. A core-only green test suite does not prove the UniFFI surface marshals
  types correctly — mismatched integer width or endianness at the FFI boundary is a realistic bug
  class here.
- Targets from the PRD: under 1ms per entry; a 200-entry list must refresh without dropped frames.

## URI and migration parsing (`uri` crate)

- Property/round-trip test: parse an `otpauth://` URI, re-serialize it, and confirm the result is
  semantically equivalent (field values match; cosmetic differences like parameter order are fine).
- Fuzz the parser with a corpus committed to the repository — this is a memory-safe language, but
  logic bugs (wrong digit count accepted, wrong algorithm default, silently truncated secrets) are
  still possible and fuzzing finds malformed-input cases a handwritten test suite misses.
- Google's migration payload (the `otpauth-migration://` batch format) needs its own fixtures,
  separate from single-entry `otpauth://` URIs — it's a different wire format, not a variant.
- Base32 secrets: accept spaces, lower case, and missing padding (FR-AC-2) — test all three as
  separate cases, since each is an independent normalization a naive decoder skips.

## Vault and import parsers (`vault`, `import` crates)

- Golden-file testing for format stability (I9): keep one vault/export file per released version in
  the repo and assert it still opens. This only becomes meaningful after the first release — until
  then, a round-trip test (write, then read back the same structure) is the stand-in.
- Tamper tests on every header field (format, version, cipher, nonce, each slot's fields) — each
  must cause authentication to fail, not a silent fallback.
- Every third-party import format (Aegis, 2FAS, Ente Auth, Proton Authenticator, CXF 1.0, Google
  Authenticator's export batches) needs its own fixture file(s) in the test suite — see
  [[vault-format]] for which formats v1 supports and the exact field mapping to check fixtures
  against.
- Known-answer tests for the crypto primitives themselves (Argon2id, XChaCha20-Poly1305, key
  wrapping) belong here too, alongside the parser tests, since `crypto` and `vault` are exercised
  together on every open/seal/export/import call.

## Why this matters more than usual here

The PRD's release criteria for v1.0 include "each fuzz target has run 24 CPU-hours with no crash"
and "vault files written on iOS open on Android, and the reverse" as hard gates, not aspirations.
Write tests assuming they'll be run that way from the start, rather than retrofitting fuzz targets
and cross-platform fixtures right before release.
