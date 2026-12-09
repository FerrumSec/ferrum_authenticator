# Ferrum Authenticator — Rust core

A Cargo workspace holding every security-relevant line of code for Ferrum Authenticator (see the
repo root `CLAUDE.md` and `docs/Ferrum Authenticator PRD.md`'s "Architecture" section). Two native
shells (`ios/`, `android/`) call into this workspace only through the `ffi` crate's generated
bindings — they never parse untrusted input or run cryptography themselves (invariant I3).

## Crates

| Crate | Responsibility | Status |
| --- | --- | --- |
| `otp` | HOTP (RFC 4226) / TOTP (RFC 6238) generation | Stub — sprint S1 |
| `uri` | `otpauth://` parsing/writing, Google migration payload decoding | Stub — sprint S1 |
| `vault` | Entry model, merge rules, file format, migrations | Stub — sprint S2 |
| `crypto` | Argon2id key derivation, XChaCha20-Poly1305 AEAD, key slots, secret wiping | Stub — sprint S2 |
| `import` | Third-party export format importers (Google Authenticator, Aegis, 2FAS, Ente, Proton, CXF 1.0) | Stub — later sprint |
| `ffi` | The UniFFI interface surface the shells call (crate name `ferrum-ffi`, lib name `ferrum_ffi`) | Live — `ferrum_version()` as of S0 |

## Building and testing

From this directory (`core/`):

```sh
cargo build                       # builds the whole workspace
cargo test                        # runs unit tests, including the ffi crate's
cargo clippy --workspace          # lints; keep this clean, don't suppress warnings
```

## Regenerating the UniFFI bindings

The `ffi` crate uses UniFFI's proc-macro ("library mode") workflow —
`uniffi::setup_scaffolding!()` plus `#[uniffi::export]` — so there is no `.udl` file and no
`build.rs`. Bindings are generated from the already-built library by the `uniffi-bindgen` binary
target in the `ffi` crate.

**Whenever `ffi`'s exported interface changes** (any `#[uniffi::export]`'d function/type, or
anything it exposes), regenerate and commit the output:

```sh
core/generate-bindings.sh
```

This writes:
- Swift bindings to `ios/Generated/` (`ferrum_ffi.swift`, `ferrum_ffiFFI.h`, `ferrum_ffiFFI.modulemap`)
- Kotlin bindings to `android/app/src/main/kotlin/generated/uniffi/ferrum_ffi/ferrum_ffi.kt`

Both are committed to the repo so the iOS and Android projects have something concrete to build
against without every contributor needing a Rust toolchain. Stale generated output is a bug — if
you change `ffi` and don't see the diff in both generated trees, the script didn't run.

Under the hood this is:

```sh
cargo build -p ferrum-ffi
cargo run -p ferrum-ffi --bin uniffi-bindgen -- generate \
    --library target/debug/libferrum_ffi.dylib \
    --language swift \
    --out-dir ../ios/Generated
cargo run -p ferrum-ffi --bin uniffi-bindgen -- generate \
    --library target/debug/libferrum_ffi.dylib \
    --language kotlin \
    --out-dir ../android/app/src/main/kotlin/generated
```

(swap `libferrum_ffi.dylib` for `libferrum_ffi.so` on Linux; the script does this detection for
you.)

## Notes for later sprints

- `ffi`'s `[lib]` section builds `crate-type = ["lib", "staticlib", "cdylib"]`: `lib` (rlib) for
  host-side `cargo test`/other Rust crates, `staticlib` for the iOS link step, `cdylib` for both
  Android's JNI loading and for `uniffi-bindgen`'s own library-mode introspection.
- Keep the `ffi` surface small and typed — see the PRD's interface sketch (`parse_otpauth`,
  `generate`, `open_vault`, `seal_vault`, `export_vault`, `import_file`). Don't leak internal
  `otp`/`uri`/`vault`/`crypto`/`import` types across it without a reason a shell actually has.
- No networking crate may ever land in this workspace's default dependency tree (invariant I1).
  `cargo tree` after any dependency addition and confirm nothing networking-shaped rides along
  transitively. Phase 3+ network code, when it arrives, goes in its own crate behind a build flag.
