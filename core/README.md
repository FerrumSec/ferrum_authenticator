# Ferrum Authenticator — Rust core

A Cargo workspace holding every security-relevant line of code for Ferrum Authenticator (see the
repo root `CLAUDE.md` and `docs/Ferrum Authenticator PRD.md`'s "Architecture" section). Two native
shells (`ios/`, `android/`) call into this workspace only through the `ffi` crate's generated
bindings — they never parse untrusted input or run cryptography themselves (invariant I3).

## Crates

| Crate | Responsibility |
| --- | --- |
| `otp` | HOTP (RFC 4226) / TOTP (RFC 6238) generation, with the RFCs' test vectors |
| `uri` | `otpauth://` parsing and writing (the two round-trip exactly), Base32 secret normalization |
| `crypto` | Argon2id key derivation (over the NFC form of the passphrase), XChaCha20-Poly1305, passphrase key wrapping, key wiping |
| `vault` | The entry and tombstone model, the vault/export file format (`FORMAT.md` at the repo root is its specification), merge rules on import, the limits on imported files |
| `import` | Importers for Google Authenticator migration codes, plain `otpauth://` lists, CXF 1.0, Aegis, 2FAS, Ente Auth and Proton Authenticator; the CXF writer |
| `ffi` | The UniFFI interface surface the shells call (crate name `ferrum-ffi`, lib name `ferrum_ffi`): parsing, code generation, and `VaultHandle` — open, save, import, export |

All six are implemented; none is a stub. `core/fuzz/` holds the fuzz targets (its own workspace, never
part of a shipped build).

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
anything it exposes), regenerate and commit the output. **That includes its doc comments:** the
`///` text on an exported function, method or constructor is part of that item's UniFFI checksum,
which the generated bindings verify when the library loads — rewording one without regenerating
makes both apps fail at start-up (see the note at the top of `ffi/src/vault_handle.rs`).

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

## Linking `ferrum-ffi` into the iOS shell

The committed `ios/Generated/ferrum_ffi.swift` is only the Swift *glue*; it needs the Rust
`staticlib` and the C header/module map from the same `ffi` crate to actually link and import. As
of S0 (simulator-only; this has only been built/verified on an Intel Mac, so the relevant target
triple is the x86_64 simulator one — Apple Silicon hosts would instead need
`aarch64-apple-ios-sim`), the pattern is a **direct static-library link**, not an XCFramework (that
becomes worth the extra packaging once a device-arch slice is also needed — revisit then):

1. Add the Rust target for the simulator architecture once per machine:
   ```sh
   rustup target add x86_64-apple-ios        # Intel host; use aarch64-apple-ios-sim on Apple Silicon
   ```
2. Build `ferrum-ffi`'s `staticlib` for that target from `core/`, in the profile that matches the
   Xcode configuration you are about to build — the Xcode project links a different file for each
   and does not build either one for you:

   | Xcode configuration | Build this first | Xcode links |
   | --- | --- | --- |
   | Debug (run, `xcodebuild build`, `xcodebuild test`) | `cargo build -p ferrum-ffi --target <triple>` | `core/target/<triple>/debug/libferrum_ffi.a` |
   | Release (archive, TestFlight, App Store, Profile) | `cargo build -p ferrum-ffi --release --target <triple>` | `core/target/<triple>/release/libferrum_ffi.a` |

   `<triple>` is `x86_64-apple-ios` for the Simulator on an Intel host and `aarch64-apple-ios` for a
   real device (`rustup target add aarch64-apple-ios` once). So a device archive needs:
   ```sh
   cargo build -p ferrum-ffi --release --target aarch64-apple-ios
   ```
   **A Release or archive build must never link the debug core.** The debug profile runs the export
   key derivation (Argon2id) about 21 times slower and is roughly 200 MB. If the release library has
   not been built, a Release build fails at link time with a missing-file error for
   `…/release/libferrum_ffi.a` — that is the reminder to run the `--release` build above, not a
   reason to point Release back at `debug/`.
3. In the Xcode project (`ios/FerrumAuthenticator/FerrumAuthenticator.xcodeproj`), the app and test
   targets' build settings point at that output directly — no copying, no xcframework:
   - `HEADER_SEARCH_PATHS` / `SWIFT_INCLUDE_PATHS` include `ios/Generated` (so the compiler can see
     `ferrum_ffiFFI.h`).
   - `OTHER_SWIFT_FLAGS` passes `-Xcc -fmodule-map-file=.../ios/Generated/ferrum_ffiFFI.modulemap`
     so Swift's `import ferrum_ffiFFI` (inside the generated `ferrum_ffi.swift`) resolves to a real
     Clang module instead of silently no-oping behind its `#if canImport(ferrum_ffiFFI)` guard.
   - `OTHER_LDFLAGS[sdk=iphonesimulator*]` and `OTHER_LDFLAGS[sdk=iphoneos*]` each name the static
     archive in full — `core/target/x86_64-apple-ios/<profile>/libferrum_ffi.a` and
     `core/target/aarch64-apple-ios/<profile>/libferrum_ffi.a` — where `<profile>` is `debug` in the
     Debug configuration and `release` in the Release configuration. The full path rather than
     `-lferrum_ffi` is deliberate: `cargo` builds a `.dylib` next to the `.a`, and a bare `-l` lets
     the linker pick the dylib, which launches on the Simulator and fails on a real device.
     `LIBRARY_SEARCH_PATHS` follows the same per-configuration, per-SDK split.
   - The generated `ferrum_ffi.swift` itself is added as a source file to the app target (not
     copied into `ios/FerrumAuthenticator/` — it's referenced in place from `ios/Generated/` so
     `core/generate-bindings.sh` stays the single source of truth).
   - The unit test target needs the **same** header/module-map/library settings even though its
     only Swift file does `@testable import FerrumAuthenticator` rather than importing
     `ferrum_ffiFFI` directly: the app module's serialized `.swiftmodule` records
     `ferrum_ffiFFI` as a dependency (ferrum_ffi.swift references it internally), so the test
     target's compile step must be able to resolve it too, or you'll see
     `error: unable to resolve module dependency: 'ferrum_ffiFFI'`.

**When the next sprint adds real functionality to `ffi`:** re-run step 2 (`cargo build -p
ferrum-ffi --target <triple>`, plus the `--release` build before any Release/archive build) after
any change — the `.a` is a build artifact, not committed, so every contributor/CI runner needs to
rebuild it locally before opening the Xcode project. If a
device-arch build is ever needed on this toolchain (`aarch64-apple-ios`) alongside the simulator
one, that's the point to switch to `xcodebuild -create-xcframework` (bundling both arch slices'
`.a` files plus the headers/module map) rather than juggling two sets of
`LIBRARY_SEARCH_PATHS`/`HEADER_SEARCH_PATHS` by build configuration.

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
