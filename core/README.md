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
| `vault` | The entry and tombstone model, the vault/export file format (`FORMAT.md` at the repo root is its specification), merge rules on import — in two steps, `prepare_import` and `PreparedImport::apply`, because an import may have to ask — and the limits on imported files |
| `import` | Importers for Google Authenticator migration codes, plain `otpauth://` lists, CXF 1.0, Aegis, 2FAS, Ente Auth and Proton Authenticator; the CXF writer; and the check every entry of an imported `.ferrumvault` file must pass before it is merged (`FORMAT.md` §6, rules 6 and 7) |
| `ffi` | The UniFFI interface surface the shells call (crate name `ferrum-ffi`, lib name `ferrum_ffi`): parsing, code generation, and `VaultHandle` — open, save, import (and its questions: `resolve_import`, `cancel_import`), export (and what is in its way: `entries_blocking_export`), lock |

All six are implemented; none is a stub. `core/fuzz/` holds the fuzz targets (its own workspace, never
part of a shipped build).

## Building and testing

From this directory (`core/`):

```sh
cargo build                       # builds the whole workspace
cargo test                        # runs unit tests, including the ffi crate's
cargo clippy --workspace          # lints; keep this clean, don't suppress warnings
```

**A build that also builds tests is not the build that ships.** `ffi`'s dev-dependencies switch on
`crypto`'s `test-drop-counter` feature (`crypto::drops`, a per-thread count of the secret texts
dropped, which the tests read). Cargo applies a dev-dependency's features to every unit of a build
that also builds that crate's tests, so `cargo test` and `cargo build --all-targets` build `ffi`'s
library with the counter in it — and write it where a plain build writes it
(`target/<profile>/libferrum_ffi.{a,dylib}`, or under `target/<triple>/` with `--target`). It is a
count and nothing more; it keeps and reads no secret. A build that builds no tests never has it,
and the apps' libraries are built only with the commands this file and the shells' build
documentation give: `cargo build -p ferrum-ffi [--release] --target <triple>` for iOS (below),
`cargo ndk … build -p ferrum-ffi --release` (the Android Gradle task, `android/README.md`), and
`core/generate-bindings.sh` for the host library the bindings are generated from. Don't hand an
app a library that a `cargo test` or an `--all-targets` build left in `target/`: rebuild it with
its own command first. The check, for each shipped triple, is that

```sh
cargo tree -p ferrum-ffi -e features,no-dev -i crypto --target <triple>
```

lists no `crypto feature "test-drop-counter"` (without `no-dev` it does, under
`[dev-dependencies]`). Looking for the counter's symbols with `nm` proves nothing on a linked
release library: the release profile has `strip = true`, so the Android `.so` and a release
`.dylib` have no symbol names to find whether the counter is in them or not. (The iOS release
`.a` is a static archive, which Cargo does not link, and keeps its names — but the `cargo tree`
check is the one that covers every triple.)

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

## An import that has to ask

An import adds what is new and skips what the vault already has. When the file holds something
the vault already has — **the same entry**, under the same `id` and with the same secret, or
**the same account** (secret, issuer and account name) under another `id` — and the two differ,
the core does not choose: it asks. An import changes an entry of the vault in no other way;
nothing is replaced because it was changed later, and `updated_at` decides nothing between the
vault and a file. The entries of one file are never measured against each other, only against
what the vault had before the import.

Whose rule this is, in two parts (`FORMAT.md` §10 has the record). **That the import asks** is
the owner's decision of 2026-12-12: first of an account under another `id` (three decisions),
then of an entry under the same `id` as well (a fourth, the same day). **What "differ" means** —
the import asks only when the file's entry *offers something the vault's has not got* — what
"use the file's" then changes, and how an entry found by its `id` is dealt with (another secret
under a live `id` is another entry; what comes in beside an entry that has its `id` comes in
under a new one) were chosen while those decisions were being implemented, and were accepted by
the owner on 2026-12-13.

**A file that holds one `id` more than once loses no secret by it** (the owner's decision of
2026-12-13; no file this app writes, and no importer, produces one). Entries under one `id` with
the *same secret* are one entry held twice: the newest is considered and the others are counted
as skipped — also where an older copy has other names or settings, which is the one thing such a
file can still hold that an import passes over with nothing but a count. Entries under one `id` with *different secrets* are different accounts, and every one
of them is considered; one keeps the `id` — the vault's own, where the `id` is live there;
otherwise the one with the secret of the file's first entry under that `id` — and the others go
by their account like any other entry and come in, if they do, under new `id`s. (Chosen while
implementing it, and the owner's to revise: which one keeps the `id`, that nothing but the
secret is looked at, and that of copies dated alike the earliest in the file stands.) Until then
only the newest entry under an `id` was considered at all.

New `id`s are counted on from the first entry that needs one, not drawn at random. *Whether* an
entry gets a new `id` never depends on an answer; *which* one it gets can (`KeepBoth` on an entry
found by its `id` takes one, and moves every later one on). Two phones that import one file and
answer differently can end up with one account under two `id`s. Nothing goes by an `id` across
devices today; a sync that does will have to deal with it (`FORMAT.md` §10, 2026-12-13).

Every `import_*` method of `VaultHandle` ends in one of two ways:

| The result's `outcome` | What has happened | What the shell does |
| --- | --- | --- |
| `Imported { report }` | The import is merged and — if it changed anything in the vault — read back and saved. | Shows `report` (added / updated / skipped). |
| `NeedsChoices { import_id, conflicts, rest }` | **Nothing.** The vault in memory and the file are as they were; the import waits in the handle. | Shows `conflicts` — one row each, with `on_phone`, `in_file`, `differs`, `file_note` — then calls `resolve_import(import_id, choices)` with one choice for each, or `cancel_import(import_id)`. |

`rest` is a forecast for the entries that are not asked about, in a type of its own
(`FfiImportForecast`): there is no report to show for an import that has not happened. It has two
numbers, to add and to skip — nothing in the vault is updated without an answer. The rows an
import has always returned — bad lines, records it could not use — come back from the first call
either way.

**One comparison decides all of it**: `vault::offered_by_the_file(in_the_vault, in_the_file)`, the
settings the file's entry has that the vault's lacks. It is one-way — a counter in the file that is
*behind* the phone's is not a difference, and neither is a note, an issuer or an account name the
file does not have — so that an account used and annotated on the phone is not asked about when
the file it came from is imported again. (The names can only differ between two copies of one
entry; two entries of one account have the same names by definition.) Nothing else is compared
and nothing else is ever taken: not a star, a place in the list, a date or an unknown field. An entry of the file that offers nothing is skipped; a phone entry the file holds
the version of is the file's own, and is not what the file's other entries are asked about; what a
question shows (`differs`) is that list; and `UseFile` sets exactly that list on the phone's entry.
Nothing in the core or in a shell may compare the two sides a second way.

`resolve_import` does everything in one save, all or nothing, and uses the import up whether that
save succeeds, fails, or is broken off by a panic (a guard ends the import when the work is left,
however it is left — and the ending itself leaves no import waiting however *its* wipe is left;
below). **An import that leaves the vault exactly as it was writes nothing** (since
2026-12-13) — a backup imported straight back, a question answered `KeepPhone` with nothing else
in the file: the merged vault is compared with the vault, field for field, and the file is
replaced only if they differ. It is reported, and ended, as any other. (So such an import no
longer carries to the file what opening the vault changed in memory only — expired tombstones
dropped, a repeated `id` settled; those wait for the next change, as they do when nothing is
imported — and it cannot fail for the disk.) Of the three choices, `UseFile` **edits** the phone's entry: it takes what
`differs` names and is otherwise itself — its `id`, its secret, favourite mark, place in the
list, `created_at` and unknown fields stay, and so do its names and its note where the file has
none and its counter where the file's is not ahead. (Chosen for a second entry of the file
against the same phone entry, it adds that one instead, as `KeepBoth` does.) `KeepBoth` adds the
file's entry whole — under a new `id` where its own is live on the phone, as it always is
between two copies of one entry, or is another entry's in the file. No answer, and no import, takes a secret out of the vault: an
entry of the file with a live `id` and *another* secret is another entry, and never touches the
one that has that `id`.

The import that waits is ended — and its copy of the file's seeds overwritten —
by `resolve_import`, by `cancel_import`, by the start of another import, by **any call that changes
the vault** (add, edit, delete, reorder, favourite, an HOTP code), and by `lock`. A call that
changes the vault ends it before it checks its arguments, so one that is then refused has ended it
too (`add_entry` checked its draft first until 2026-12-13, and a refused draft left the import
waiting). Reading the vault does not end it. That is held by construction and by a test: reading
goes through `unlocked`, which gives a shared reference a mutating method cannot be written
against, and changing goes through `unlocked_to_change`, which ends a waiting import before it
hands the vault out (the third way in, `unlocked_with_its_waiting_import`, is for `resolve_import`
and `cancel_import` alone); and a test drives every exported method there is against a waiting
import — a method added to the handle later fails it until it has been classified as reading or
changing.

**However an ending is left, no import is waiting afterwards** (since 2026-12-13). Each ending wipes
the import where it is and then lets go of it; in every ending but `lock` the letting go came
second, after the wipe, and a panic inside the wipe skipped it. The handle's mutex is recovered
from its poisoning, so the import stayed waiting, wiped as far as the wipe had got, under the
number the shell still had: a review answered it after a broken-off cancel, and the seed the wipe
had reached was saved empty — an account listed in the file that can show no code — while a seed it
had not reached was still in memory after the "cancel". (No panic is known in a wipe.) Now
`VaultState::discard_waiting_import`, which every ending but `lock` goes through, lets go of the
import by a guard, as `lock` empties the handle by one: the wipe is still made in place first; on
an unwind, what it had not reached is overwritten as the import is dropped. Tests in
`ffi/src/vault_handle.rs` break the wipe off in every ending at the two points a test build can
reach — before the import's first seed is overwritten and after its last — and replay the
review's calls (an import that asks, a cancel broken off in its wipe, an answer to it) at both.
The review broke the wipe off between those two, after the first seed; that point is inside
`vault`'s wipe, which has no test hook, and was replayed once, by hand, in a scratch copy of the
core (the old order saved the account with an empty secret; this one answers `NoImportWaiting`
and writes nothing).

An `import_*` call that asks puts the import in the handle to wait as its last step, once everything
it returns has been made, so no call broken off leaves an import waiting under a number the shell
was never given. (Held by construction only, and no test can break a call off after that step:
nothing after it can panic in practice — the result is put together from values already made,
locals are dropped, and UniFFI lowers the result, which for lists bounded by the import limits
(5,000 entries, 8 MiB) cannot reach the lengths at which its conversion panics.)

`resolve_import` uses an import up from the statement after the two checks that it is the import
named and that there is one answer for each question; the answers are read only after that (until
a later review on 2026-12-13 they were read first, and a panic there would have left the import
waiting). A test breaks the call off as an answer is read, and checks that a wrong `import_id` or
a wrong number of answers is not read at all and leaves the import waiting.

**What ties an answer to its questions, and what does not.** `resolve_import` applies the choices
to the import waiting under the `import_id` it is given, and to no other; and that import is
still waiting only if nothing has changed the vault since its questions were made (above). That
is the guarantee, and it is the handle's: `vault::PreparedImport::apply` checks only the number
of live entries, the number of tombstones and the `id` at each position the import names — an
entry edited where it stands would pass. What the core cannot check is that the choices were
made looking at those questions; it sees a number and a count. Within one run of the app no
`import_id` is used twice. Each run starts counting at a random point among 2⁶² (from the
operating system's random source, through `crypto`) — it used to start at 1 in every run, so a
shell that had kept a list of questions across the death of its process would have had its
answers applied to the first import to wait in the next run, if that had as many questions. A
number from another run now names an import only by a coincidence of, at most, one in 2⁶² for
each import the run has asked about. **A shell still must not keep an `import_id` across a
run**, and sends it back only with the answers to the conflicts it came with.

A `.ferrumvault` import returns the entries it left out (`FORMAT.md` §6, rules 6 and 7) as rows —
`skipped`, with `total` — like the third-party imports; they are not in the report's `skipped`,
which counts entries the import read and did not bring in: ones the vault already has, and an
older copy of an entry a file holds twice — the same `id` and the same secret (never another
secret: those are other accounts, and come in; no file this app writes has an `id` twice).

## How a change reaches the vault, and what a call that is broken off leaves

The vault file is the only copy, so **the vault in memory must never hold more than the file
does** — an account that is listed, and shows codes, and is not in the file is gone at the next
unlock. That has to survive a call ending by a panic: UniFFI catches a panic at the boundary, the
shell says one fixed sentence and stays open with the vault unlocked, the handle's mutex is
recovered, and the next call uses what is in memory.

So no call changes the vault where it is. Every method that changes it (`add_entry`,
`update_entry`, `set_favorite`, `reorder`, `delete_entry`, `generate_hotp_code`, and the two ends
of an import) makes the change to a **copy** of the vault; the copy is sealed, read back and
written to a temporary file that is renamed over the vault file; and only then does it take the
vault's place in memory (`committed::Committed::save`, the one place that happens). A refusal, a
save that fails, or a panic at any point up to the rename leaves the vault in memory exactly as
it was before the call — it was never touched, so there is nothing to undo — and the file byte
for byte as it was, with no temporary file beside it. The types hold this: the handle's contents
are private to that module, which gives out a shared reference and has that one function to
replace them. (Until 2026-12-13 the six changing methods changed the vault in place and undid it
only if the save returned an error; a panic inside the save left the change in memory.)

- **Cost.** One more copy of the whole vault — every seed — per change, for as long as the save
  takes. A save already held more for part of that time (while it seals, a copy of each entry the
  payload is serialized from and the serialized payload; while it checks, the vault as read
  back); reordering held one more as its undo. All are in the wiping types, exist only while
  the handle's mutex is held (a `lock()` never finds one), and are overwritten as they are
  dropped, by a return or by an unwind. **What each change lets go of is counted by a test**
  (`crypto::drops`: a per-thread count of the `SecretString`s dropped — every secret text, which
  is every seed but also each passphrase, link, imported file's text, seed normalized on the way
  to its bytes and link parameter being parsed — not counting one whose value `release` handed
  out; compiled in only by a build that also builds tests, "Building and testing" above):
  besides what its save lets go of, every change drops exactly one whole vault — the vault as it
  was if it was saved, the copy if it was not. A vault kept alive by mistake (a `forget` where the
  drop is) is invisible to every other test, `freed_blocks.rs` included: it frees no block. The
  same count pins what the plain-list import lets go of (the file's text and every entry read from
  it, however the import ends but by waiting) — and with it the path every importer shares,
  `merge_import` and `import_or_ask` — and what ending a waiting import lets go of. What each
  other importer's own parsing lets go of, and `import_ferrumvault`'s decryption, are not counted.
- **What remains.** The other direction: a call broken off *after* the rename and *before* the
  swap in memory would leave the file ahead — the change in the file, not in memory, the shell
  told it failed. Nothing is done in between that can fail or unwind (the rename returns, the
  lock that serializes file replacements is let go, the temporary file's name is freed); the old
  vault is dropped, the sealed bytes freed and the directory flushed only after the swap. A test makes a break there, which only a test build can, and
  pins what it would mean: memory as before the call, the file complete with the change, and the
  next save in that session writing what memory holds.
- **Not undone by a broken-off call:** an import that was waiting is ended by any call that
  changes the vault, before that call does anything else (`unlocked_to_change`), and stays ended —
  also when that ending is itself broken off (above, "However an ending is left").

## Secrets in memory: what is wiped, when, and what cannot be

`VaultHandle::lock()` is what a shell calls the moment the app locks. It overwrites the vault key
and every seed the handle holds — the vault's, and those of an import that is waiting for the
user's choices — **where they are, in the handle, by an explicit call, before anything is moved or
dropped** — and then leaves the handle unusable for good: every later call
fails with `FfiVaultError::Locked`, having read and written nothing. A call already running on another
thread either finishes first (it was in the middle of changing or saving the vault; `lock` waits
for it and its result stands) or ends in `Locked` with nothing written or returned (it was still
deriving a key or parsing an import). Dropping the last reference to a handle wipes the same
things, but only `lock` works while a call is still in flight. The details are in
`ffi/src/vault_handle.rs`'s module documentation.

**However `lock` is left, the handle is empty** (since 2026-12-13). The wipe comes first and the
emptying second; had the wipe been broken off by a panic in between, the handle used to be left
holding a vault whose key was zero, and — the mutex being recovered from its poisoning — the next
call found it: the first save replaced the vault file with one sealed under the all-zero key,
which the real key cannot open. (No panic is known in a wipe; found by review.) A guard now
empties the handle when `lock` is left, by its end or by an unwind. On the unwind, what the wipe
had not reached is overwritten as the state is dropped, and every later call answers `Locked`.
The wipe itself is still made where the vault is, before anything is moved. (Every other way a
waiting import ends had the same order until a later review the same day, and has the same kind
of guard now: "However an ending is left", above.) `lock` itself has no error type: a panic in it
ends the app in the Swift binding (`try!`) and is UniFFI's internal exception in the Kotlin one;
either way the handle is locked.

Everything below is held in a type that overwrites itself when dropped — `crypto::VaultKey`,
`crypto::DerivedKey`, `crypto::Secret` (`SecretString`, `SecretBytes`), `vault::SecretJson` — so
"is it wiped?" is a question about a field's type. Buffers a secret is built in are reserved at
their final size first, so that none is left behind half-filled by a reallocation.

**A secret has one address.** A wipe overwrites one place; a secret that was *copied* on the way
there is still in the place it was copied from. In Rust a move is a copy, and the compiler makes
one whenever a value passes through an `Option`, a `Result`, a return or a struct. So no key type
in the core holds its bytes inline: `VaultKey` and `DerivedKey` are each a pointer to one heap
allocation of 32 bytes, filled where it is (the random generator and Argon2id write straight into
it), never reallocated, and overwritten there. Moving a key moves the pointer. Seeds have always
been held that way (a `String` or `Vec`). This is not a matter of style: until 2026-12-11
`VaultKey` was a 32-byte array, `lock()` was "take the vault out of the handle and drop it", and
the key stayed in the handle after every lock — the take moved it, and the wipe hit the copy. The
rule for new code is the one in `crypto`'s module documentation: nothing secret is ever an inline
array, integer or struct field that can be moved.

| What | Wiped when |
| --- | --- |
| The vault key a handle holds | `lock()`; the handle is dropped |
| Every entry's seed in an open vault | `lock()`; the handle is dropped; the entry is deleted (once the save has succeeded); any copy made for a save or a merge, when that copy is dropped. **Every change is made to a copy of the whole vault** (below): the vault as it was is dropped once the changed one has been saved and has taken its place, and the changed one is dropped if its save fails or is broken off. (No import replaces an entry or its seed.) |
| The key bytes passed to `VaultHandle::new` (the core's copy) | before `new` returns |
| A passphrase (the core's copy) and its NFC-normalized form | before `export_to_passphrase` / `import_ferrumvault` / `passphrase_strength` returns |
| The key derived from a passphrase, and the Argon2id working memory (64 MiB) it was derived in | before the derivation returns, on success and on error |
| What `argon2` and `blake2` keep of the passphrase (initial hash, final block hash, BLAKE2b state and buffered input) | as each goes out of use (those crates' `zeroize` features) |
| What the cipher keeps of a key (its copy of the key, the ChaCha20 state, the one-time Poly1305 key and state) | when each seal or open ends (`chacha20poly1305`'s and `poly1305`'s `zeroize` features) |
| An export's own key, and the passphrase-derived key that wraps it (kept until the export has been read back) | when the export is sealed, or abandoned |
| An imported `.ferrumvault` file's key | before `import_ferrumvault` returns |
| An import's accounts — every entry read from the file, of any format — when the import is carried out by the call that started it, or fails | before that `import_*` call returns |
| The same, when the import has to ask: every entry of the file, held in the handle beside the vault (`WaitingImport`, in `VaultState`) | overwritten in place by `lock()`; by `resolve_import` (whether its save succeeds, fails, or panics); by `cancel_import`; when another import starts; when any call that changes the vault is made; and when the handle is dropped. If one of those wipes is broken off by a panic, the import is dropped all the same, and what the wipe had not reached is overwritten as it goes |
| A decrypted payload; the payload as serialized for sealing | before the open / the save returns |
| The fields of each payload element as read — including the secret of a deleted entry in a file from before 2026-12-11 | as soon as that element has been read |
| A seed decoded to bytes for one code, one link or one draft; the Base32 text normalized on the way | before the call returns |
| The text of a plain-text import (an `otpauth://` list, CXF, Aegis, 2FAS, Proton, Ente, a Google migration link) — the core's copy — and everything parsed or decoded from it | before the import returns |
| A link being parsed (`parse_otpauth`), a typed secret being validated (`validate_manual_entry`), the secret passed to `generate` / `find_duplicate` — the core's copies | before the call returns |
| **Every** query parameter of a link while it is parsed — name and value, not only `secret`: a seed written as `Secret=` or `secert=` is, to the parser, just another parameter | as each is consumed, or when parsing ends, however it ends; the ones a draft keeps (`uri::EntryDraft::extra_params`) when the draft is dropped. The issuer and the account name are the exception: they are names, and are shown |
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
5. **The cipher's own copy of a key, and what the compiler does with it.** The core's key types
   are never copied by a move (above). The one inline copy of a key the core causes to exist is
   the AEAD library's: each seal and each open builds a cipher object that holds the key by value,
   on the stack of that one call. The library overwrites it when the call ends; but its
   constructor *returns* that object, and whether the compiler builds it in place or copies it
   out of a temporary is not something Rust lets the core decide. `VaultKey::from_bytes` — used by
   tests and fuzz targets, not by any path a shell can reach — likewise takes an array by value
   and overwrites its own copy; the caller's array is the caller's. Beyond those: key and seed
   bytes pass through registers while they are being used, and nothing overwrites a register;
   and neither memory the OS has paged out nor a crash dump taken before the wipe is reachable.
   **And one thing the cipher does not wipe:** XChaCha20 first derives a subkey for the one nonce
   in hand (HChaCha20 of the key and the first 16 bytes of the nonce), and the `chacha20` crate
   keeps it in a local variable it never overwrites. After every `crypto::seal` and `crypto::open`
   returns, that 32-byte subkey is on the dead part of the calling thread's stack until something
   else is written there — a lock does not reach it. It is not the key, and the key cannot be
   recovered from it; with the nonce, which is in the file, it decrypts that one sealed payload —
   after a save, the vault file now on disk. Found by review (2026-12-11) with a scan of the dead
   stack; closing it needs a change in that crate, or a scrub of the stack below the call, which
   Rust has no sound way to write.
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
the compiler), that a key's 32 bytes stay at one address however its owner is moved — through a
struct, an `Option`, a `Result`, a `Box`, a `Mutex` — and are zero at that address when it is
dropped, that the Argon2id memory is all zero at the moment it is freed, that the fields of a
parsed payload element are each handed to the wipe, and — for `lock` — that the key and every
seed are zero **in the handle's still-live state**, at the addresses they had before the lock,
at the moment `lock` has wiped it and before it lets go of it (a hook `lock` calls there; the
test fails if `lock` goes back to dropping a moved-out copy) — and the same for the seeds of an
import that is waiting, at a lock and at every other way such an import ends.

One test looks from the other side: `ffi/tests/freed_blocks.rs` runs on an allocator that searches
**every heap block as it is given back** for the seeds and the key the test uses, and walks an
import that asks through every way it can end — resolved with each of the three choices, resolved
with a save that fails, answered wrongly and left waiting, cancelled, displaced by a change or by
another import, locked, dropped — and through a backup that asks about one entry by its `id` and
another by its account, and through every kind of change to the vault (each made to a copy of
the whole vault, one of the two dropped by every call) and one whose save fails, requiring that
no block is freed still holding one. (A panic cannot be
made from outside the crate; that an import is wiped in place when its answer panics, and that a
change broken off leaves the vault's seeds where they were, are seen by tests inside it.) That catches a copy nobody meant to make (an outgrown buffer, a clone
dropped as it was), which a test of the intended wipe cannot. It sees the heap only, a seed only
when it is whole, and only what the core itself frees — **not a block that is never freed**. That
one is the drop count's (`crypto::drops`, in builds that also build tests): tests inside `ffi`
count the secret texts each kind of change lets go of — saved, failed, broken off at each point of
its save — and each way an import ends — carried out and saved, failed, with nothing to write,
locked once it has read its file, refused, answered — so that a vault or a file's entries kept
alive by mistake, every seed in them, fail a test; and the tests of an import whose wipe is broken
off count the import's seeds being let go of. No test reads memory after it has been
freed, so none shows what the allocator hands out afterwards, and none can show that a copy never
existed somewhere in the list above.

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
on screen in a list of rows, between quotation marks, `import::name_for_context` makes it safe for
exactly that: **one line** (every whitespace or control character is a gap, shown as a single
space — and so are the characters that are drawn as nothing without being spaces, the Hangul
fillers and the blank Braille pattern); **nothing invisible** (every format character is dropped:
the bidirectional overrides and marks, the zero-width space, the word joiner, the byte-order mark,
the soft hyphen, the tag characters — only the two joiners real names need, ZWJ and ZWNJ, are kept,
and only directly after a visible character); **no quotation mark of its own** (`"` and its
look-alikes become `'`, so a name cannot close the quotation it is shown in and carry on as the
rest of the row); **combining marks only on something** (at most four on one character, none at
the start or after a space); and **at most 80 characters** (a longer name is cut between
characters and ends in `…`). Letters, digits, symbols, emoji and other punctuation are left as
they are. Positions count from 1, like the line numbers of a plain list.

A `.ferrumvault` import skips entries too (one no code could come from, one with a text over its
limit, or one carrying more than 64 KiB of unknown fields — `FORMAT.md` §6), and
`import::check_ferrumvault_entries` reports each the same way; `import_ferrumvault` returns those
rows (`FfiFerrumVaultImportResult::skipped`).

**A question of an import holds no seed — and is still not something to log.** An
`FfiImportConflict` holds the phone entry's `id`, the issuer and account name of the *file's*
entry, how each side makes its codes (type, algorithm, digits, period, counter — numbers and
enums), what the file's entry offers (`differs`), and the file's note — only where the note is on
offer, so a shell cannot show a note that would not be taken. **The names and the note are the
user's own data, and a note is where people keep recovery codes: they are for the screen that
asks, and never for a log, a crash report or an analytics event, in a debug build or a release
one.** They are raw fields the shell renders as text, not a sentence built in the core, so they
are not put through `name_for_context`: a shell must show each as text in a place of its own, and
must not splice them into a sentence.

Between two entries of one account the file's names are the phone's too. Between two copies of
one entry they can differ; `differs` then names `Issuer` or `Account`, and the phone's own names
— like its note — are on the entry `list_entries` returns under `entry_id`, not in the question.
So a list of questions is never larger than the file that raised them. (`in_file` carries every
setting of the file's entry, offered or not: a counter that is behind is there as it is, and is
not in `differs`. A shell shows the rows `differs` names and compares nothing itself.) The two
errors of the second call hold no text of the file or the vault: `NoImportWaiting` holds nothing,
and `WrongNumberOfChoices { expected, got }` the import's number of questions and the number of
choices that came.

## Notes for later sprints

- `ffi`'s `[lib]` section builds `crate-type = ["lib", "staticlib", "cdylib"]`: `lib` (rlib) for
  host-side `cargo test`/other Rust crates, `staticlib` for the iOS link step, `cdylib` for both
  Android's JNI loading and for `uniffi-bindgen`'s own library-mode introspection.
- Keep the `ffi` surface small and typed — see the PRD's interface sketch (`parse_otpauth`,
  `generate`, `open_vault`, `seal_vault`, `export_vault`, `import_file`). Don't leak internal
  `otp`/`uri`/`vault`/`crypto`/`import` types across it without a reason a shell actually has.
- `VaultHandle::entries_blocking_export` names the accounts that make `export_to_passphrase`
  refuse a vault (a text over its limit, a secret over its limit, more than 64 KiB of unknown
  fields), each with every reason — from the same per-entry test the refusal uses
  (`vault::Entry::export_blocks`), so the two cannot disagree.
- No networking crate may ever land in this workspace's default dependency tree (invariant I1).
  `cargo tree` after any dependency addition and confirm nothing networking-shaped rides along
  transitively. Phase 3+ network code, when it arrives, goes in its own crate behind a build flag.
