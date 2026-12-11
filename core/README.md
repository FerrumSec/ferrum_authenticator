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
| `crypto` | Argon2id key derivation (over the NFC form of the passphrase), XChaCha20-Poly1305, passphrase key wrapping, and `Secret` — the one wrapper every seed, key, passphrase and decrypted payload in the core is held in, overwritten when dropped |
| `vault` | The entry and tombstone model, the vault/export file format (`FORMAT.md` at the repo root is its specification), merge rules on import, the limits on imported files |
| `import` | Importers for Google Authenticator migration codes, plain `otpauth://` lists, CXF 1.0, Aegis, 2FAS, Ente Auth and Proton Authenticator; the CXF writer |
| `ffi` | The UniFFI interface surface the shells call (crate name `ferrum-ffi`, lib name `ferrum_ffi`): parsing, code generation, and `VaultHandle` — open, save, import, export, lock |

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

## Secrets in memory: what is wiped, when, and what cannot be

`VaultHandle::lock()` is what a shell calls the moment the app locks. It overwrites the vault key
and every seed the handle holds and leaves the handle unusable for good: every later call fails
with `FfiVaultError::Locked`, having read and written nothing. A call already running on another
thread either finishes first (it was in the middle of changing or saving the vault; `lock` waits
for it and its result stands) or ends in `Locked` with nothing written or returned (it was still
deriving a key or parsing an import). Dropping the last reference to a handle wipes the same
things, but only `lock` works while a call is still in flight. The details are in
`ffi/src/vault_handle.rs`'s module documentation.

Everything below is held in a type that overwrites itself when dropped — `crypto::VaultKey`,
`crypto::Secret` (`SecretString`, `SecretBytes`), `vault::SecretJson` — so "is it wiped?" is a
question about a field's type. Buffers a secret is built in are reserved at their final size first,
so that none is left behind half-filled by a reallocation.

| What | Wiped when |
| --- | --- |
| The vault key a handle holds | `lock()`; the handle is dropped |
| Every entry's seed in an open vault | `lock()`; the handle is dropped; the entry is deleted (once the save has succeeded) or replaced by an import; any copy made for a save, a merge or a roll-back, when that copy is dropped |
| The key bytes passed to `VaultHandle::new` (the core's copy) | before `new` returns |
| A passphrase (the core's copy) and its NFC-normalized form | before `export_to_passphrase` / `import_ferrumvault` / `passphrase_strength` returns |
| The key derived from a passphrase, and the Argon2id working memory (64 MiB) it was derived in | before the derivation returns, on success and on error |
| What `argon2` and `blake2` keep of the passphrase (initial hash, final block hash, BLAKE2b state and buffered input) | as each goes out of use (those crates' `zeroize` features) |
| What the cipher keeps of a key (its copy of the key, the ChaCha20 state, the one-time Poly1305 key and state) | when each seal or open ends (`chacha20poly1305`'s and `poly1305`'s `zeroize` features) |
| An export's own key | when the export is sealed, or abandoned |
| An imported `.ferrumvault` file's key, and its accounts before they are merged | before `import_ferrumvault` returns, merged or not |
| A decrypted payload; the payload as serialized for sealing | before the open / the save returns |
| The fields of each payload element as read — including the secret of a deleted entry in a file from before 2026-12-11 | as soon as that element has been read |
| A seed decoded to bytes for one code, one link or one draft; the Base32 text normalized on the way | before the call returns |
| The text of a plain-text import (an `otpauth://` list, CXF, Aegis, 2FAS, Proton, Ente, a Google migration link) — the core's copy — and everything parsed or decoded from it | before the import returns |
| A link being parsed (`parse_otpauth`), a typed secret being validated (`validate_manual_entry`), the secret passed to `generate` / `find_duplicate` — the core's copies | before the call returns |
| The lines of a plain-text export while it is assembled; the JSON tree of a CXF export | before the export returns |

**What is not wiped, and why.** None of this is covered by the above, and nothing in the core
claims otherwise:

1. **Whatever is returned to the shell.** A code, an `otpauth://` link for a QR code
   (`entry_otpauth_uri`), a plain-text export (`export_otpauth_list`, `export_cxf`), and the secret
   in a draft (`parse_otpauth`, `validate_manual_entry`) leave the core by design. UniFFI copies
   each into a Swift or Kotlin value and frees the Rust-side buffer without overwriting it; a value
   inside a record is first serialized into a second buffer that is freed the same way. Clearing
   what it was given is the shell's job — and a Swift or Kotlin `String` cannot be overwritten at
   all.
2. **Arguments on their way in.** A `String` argument's buffer is handed to the core as it is, and
   the core wipes it. A record (`FfiEntryDraft`, `FfiCodeParams`) or a byte array (the vault key
   passed to `VaultHandle::new`) is instead read out of a buffer the binding layer made and then
   frees without overwriting. So each `VaultHandle::new` leaves one freed copy of the 32-byte vault
   key, and each `add_entry` / `find_duplicate` / `generate` one freed copy of a seed, that the
   core cannot reach — besides the shell's own copy of each.
3. **HMAC's working state.** Generating a code runs HMAC over the seed in `otp` (`hmac` 0.12,
   `sha1`/`sha2` 0.10), which keep the padded key block and the hash state on the stack and do not
   overwrite them; those versions have no option to. The HMAC output a code is cut from is not
   wiped either.
4. **Copies made inside the libraries the core calls.** `serde_json` unescapes a string written
   with `\u` escapes in a scratch buffer of its own; `url` replaces its buffer with a larger one
   when a link needs percent-encoding added, and makes a decoded copy of a `secret` value that
   contains `%` or `+`; both drop, as it is, whatever they had built when a parse fails half-way.
   The Unicode normalizer keeps the few characters it is composing in a small buffer of its own,
   and `argon2` fills the first blocks of each lane through a 1 KiB temporary on its stack. None
   of these is reachable from the core.
5. **What the compiler and the operating system do.** A key is a 32-byte value that is moved, not
   only stored: copies in registers, in spilled stack slots and in moved-from locations are not
   overwritten. Neither is memory the OS has paged out or a crash dump taken before the wipe.
6. **Names, notes and unknown fields.** An entry's issuer, account and note, and anything in
   `Entry::ext` or `vault::Carried` (fields a later version stored that this one does not
   understand), are not treated as secrets and are freed as they are.
7. **The old file on disk.** A save or a delete replaces the vault file with a new one; the blocks
   of the previous file are released to the file system, not scrubbed.
8. **A handle that is never locked or dropped.** If the shell leaks the handle, or the process is
   killed, nothing is wiped by the core.

What the tests prove is narrower than what the code does: that dropping the wrapper runs the
overwrite (observed with a stand-in type), that the overwrite zeroes a live `String`/`Vec`
allocation across its whole capacity, that the seed-bearing fields *are* that wrapper (checked by
the compiler), that the Argon2id memory is all zero at the moment it is freed, that the fields of
a parsed payload element are each handed to the wipe, and that `lock` drops the vault state. No
test reads freed memory, so none shows what the allocator hands out afterwards, and none can show
that a copy never existed somewhere in the list above.

## What an error or an import report can contain

Nothing the core says is *wrong* with input it could not use repeats that input. A link that fails
to parse may be a pasted secret; a file that fails to import is still a file full of them, and not
always in the fields meant for them. So an error that crosses to a shell — and a skipped record's
reason, and a bad line's reason, which the shells put on screen as they are — holds only:

- text written in the core (in `uri` and `import` the payload types are `&'static str`, or a
  `Reason` that can be made from nothing else, so a piece of the input cannot be put there);
- where the problem is: a line number, a line and column in a JSON file, a record's position, a
  character position in a secret;
- a count, or a number the input gave (digits, a period, a version) up to 100,000 — anything
  larger is reported as "100000 or more", since a long enough run of digits can be a secret;
- the operating system's description of an I/O failure.

Never a parser's own message (`serde_json` describes a value of the wrong type by quoting it), and
never what a link had for a scheme, type or algorithm. The interface's error variants that used to
carry such a value (`WrongScheme`, `UnsupportedType`, `InvalidAlgorithm`, `Invalid…Value`,
`UnsupportedFormat`, `UnsupportedCipher`, `MigrationWrongScheme`, `MigrationInvalidBase64`) keep
their `String` payload, which is now always empty. The records that carry a secret to the shell
(`FfiEntryDraft`, `FfiCodeParams`, `FfiCxfExportResult`) print `<redacted>` for it under `{:?}`.

**One thing from an imported file is said back on purpose: the name of a record that was skipped**,
in that record's context, beside its position — `entry 3 ("GitHub: alice")`. The import report is
how the user sees which accounts did not come over before retiring the other app, and a skipped
record's name is the same kind of data as an imported one's, which the app shows anyway. It is the
record's name field only (Aegis: issuer and name; 2FAS: the service name; CXF: the item title;
Proton: `content.name`), and it appears nowhere but in that record's own context. Because it is put
on screen in a list of rows, `import::name_for_context` makes it one line (every whitespace or
control character is a gap, shown as a single space; the characters that override text direction
are dropped) of at most 80 characters (a longer name is cut between characters and ends in `…`).
Positions count from 1, like the line numbers of a plain list.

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
