# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Current state

Sprints S0–S6 are done and the app is feature-complete on both platforms. Still open: S7's
fuzz gate (24 CPU-hours **per target**, on the final code, with the Mac to itself — see the
`fuzz-gate-machine-contention` memory) and S8 (release). A whole-app code and security review on
2026-12-11 found the app **not yet store-ready**; `docs/FIXPLAN.md` tracks what it found and
everything since. Round 1, the release blockers, was fixed the same day. A second whole-app
review found no new blocker and could not defeat any round-1 fix. That evening the owner's
decisions were built — an unopenable vault says so and can be erased, the format's last
pre-release decisions, Android `targetSdk` 36, and an explicit `lock()` in the core that both
shells call — and a third review (one reviewer per layer, with a second pass over the fixes)
went through all of it; its findings are in that file too. On 2026-12-12 and -13 two more
things were built: length limits on an entry's four text fields at every way in, and — by the
owner's decisions of 2026-12-12 — **an import that asks which to keep** when an account in the
file is already on the phone and the two differ (`FORMAT.md` §6 and two §10 entries; one new
screen, design `s10`, on both platforms; the core, each shell and the fixes were each reviewed).
**Both phones carry that code since 2026-12-13** (`39f0360`; the owner confirmed both work,
the device checklists in the fix plan are not done). Later on 2026-12-13 the owner took
fourteen more decisions ("Decisions taken by the owner on 2026-12-13" in the fix plan) and
they were built, reviewed, committed and pushed, **not on a phone** (`3459713` core, `dd948fb`
iOS, `18a04cc` Android, then a reviewed follow-up `91207e8` core, `b6ee7fe` Android, `a0b9684`
iOS): a core crash outside an import is said in one sentence and the app stays open (the core
makes every change to a copy, saved before it replaces the vault in memory, and lets a waiting
import go however its wipe is left); a backup file holding one `id` twice brings both accounts
in when their secrets differ; the reminder remembers imports; links wait through an import on
both platforms; "No accounts yet" only when the latest read said so; on iOS the pasted list is
the app's own text view, cleared on every wipe. Suites on that code: core 560, Android 605
(emulator), iOS 870 on the Simulator (the owner's run). The phones' libraries must be rebuilt
from `91207e8` or later before any install, and the fuzz gate must run on the final code. The iPhone's round-1 checks are confirmed; the Samsung's are not all, the later changes
have device checks of their own, and **Android 11, the minimum supported version, has never
been run** (emulator testing is on Android 16 only, by the owner's decision). A long list of
deferred items is still open, and so are a few decisions that are the owner's (marked
"(decision)" there). Read the fix plan before starting any fix work, and tick items off there
as they land. The repo has:

- `core/` — the Cargo workspace: the `otp`, `uri`, `vault`, `crypto`, `import` crates and the `ffi`
  crate (UniFFI, proc-macro "library mode", no `.udl`). Build: `cd core && cargo build`. Test:
  `cargo test --workspace`. Lint: `cargo clippy --workspace --all-targets`. Regenerate bindings:
  `core/generate-bindings.sh` — a change to the exported surface, **including an exported doc
  comment** (it is part of UniFFI's checksum), must land together with regenerated bindings and
  shells that compile against them, and anything installed on a phone must take its bindings and
  its native library from the same core commit. See `core/README.md`, including the iOS linking recipe (direct
  static-lib link, not an XCFramework yet). Fuzz targets live in `core/fuzz/`; on this machine build
  them with `--sanitizer none` (see the `asan-macos-fuzz-crash` memory).
- `ios/FerrumAuthenticator/` — the SwiftUI app and its XCTest target. The Debug configuration links
  `core/target/<triple>/debug/libferrum_ffi.a` and the **Release configuration links
  `…/release/`**, so an archive needs `cargo build -p ferrum-ffi --release --target <triple>`
  first — never point Release back at the debug library. `xcodebuild build`/`test` work from a
  plain Terminal; **running `xcodebuild test` through Claude Code's own Bash-tool sandbox hangs on
  this machine** (a sandbox limitation, confirmed root-caused — see the
  `xcodebuild-test-sandbox-limitation` memory) — ask the user to run it themselves rather than
  retrying it here.
- `android/` — the Compose app (`minSdk` 30) and its instrumented tests, run against a real emulator
  (AVD `ferrum_api36`, API 36, `google_apis/x86_64`; the older API 34 AVD `ferrum_test` was
  deleted on 2026-12-11 to free disk space). `core/ffi` cross-compiles via `cargo-ndk` as a
  Gradle task, **in release profile** (`./gradlew build` reproduces the `.so` from Rust source). See
  `android/README.md`. **Never run a `connected…AndroidTest` Gradle task, or any instrumented
  test, with a real phone attached** — it uninstalls the app and deletes that phone's vault; pin
  the run to the emulator's serial.
- `docs/stores/` — **git-ignored, so on this Mac only**: the App Store and Play Store images, the
  reviewer kit (demo-account QR codes and review notes) and the scripts that generate both.
  `docs/STORES.md` is the listing text.
- `docs/Ferrum Authenticator PRD.md`, a screens reference image, `docs/SPRINTPLAN.md`,
  `docs/FIXPLAN.md`, `FORMAT.md` (the vault file format), the subagents/skills below, and `assets/`
  — graphics exported from the project's Quar Animator design file, the real UI source of truth;
  see `assets/README.md` and `quar-design-source` before building any screen.

A Simulator or emulator pass does not verify lock, privacy-cover, biometric or camera behaviour —
those need the real iPhone and the real Samsung (see the `test-devices` memory) before a fix is
called done.

**No CI pipeline, by explicit user decision** — not GitHub Actions, not any other provider. The
invariant-gates checks are run manually, every time, by whichever agent makes a change and again by
`security-invariant-reviewer`; see `invariant-gates` and the `no-ci-pipeline` memory. Don't propose
setting one up.

Toolchain on this machine (all installed outside Homebrew where Homebrew's own Xcode-version gate or
arm64-only formulae got in the way — see the `dev-toolchain-intel-mac` memory for exact paths): Xcode
26.6, Temurin JDK 17.0.21.1, Gradle 9.9.3 (bootstrap only — projects use their own wrapper), Android
SDK + NDK r27c + `cargo-ndk`.

## Agents, skills, and the sprint plan

- **`docs/SPRINTPLAN.md`** breaks phase 1 into its nine sprints (S0–S8), each with the PRD
  requirements it covers, which agents/skills apply, and a ready-to-paste kickoff prompt. Start
  here for "what do I work on next."
- **`docs/FIXPLAN.md`** is the open-defect list from the 2026-12-11 review, in rounds. Its line
  references are as of the commit it names and drift — re-locate each item in the current code.
  Items marked "(decision)" need the user's call first; items marked "(device)" need a check on
  real hardware first.
- **Agents** (`.claude/agents/`): `rust-core-engineer` (the `otp`/`uri`/`vault`/`crypto`/`import`/
  `ffi` crates), `ios-shell-engineer` (Swift/SwiftUI shell), `android-shell-engineer` (Kotlin/
  Compose shell), `security-invariant-reviewer` (read-only review against the invariants below —
  run it after any change to the core, the vault format, or shell lock/clipboard/screenshot code).
- **Skills** (`.claude/skills/`): `invariant-gates` (the nine I1–I9 gates and how to check each),
  `vault-format` (entry model, file layout, merge rules, format mappings), `otp-rfc-conformance`
  (RFC vector testing, fuzzing, and cross-binding parity expectations), `ios-platform-security` and
  `android-platform-security` (the concrete Keychain/Secure Enclave, Android Keystore,
  `BiometricPrompt`/`LAContext`, `FLAG_SECURE`, clipboard, and camera APIs behind each shell's lock
  and privacy requirements), `quar-design-source` (the UI is designed in a Quar Animator project,
  not invented in Swift/Kotlin — read it for layout/copy, and pull graphics from `assets/`, which is
  exported from it, rather than hand-drawing icons or the logo mark).
Read `docs/Ferrum Authenticator PRD.md` in full before planning or implementing any feature —
summaries below are orientation, not a substitute.

## What Ferrum Authenticator is

A free, offline-first TOTP/HOTP authenticator for iOS and Android built on a shared Rust core, with
no account and no network connection in v1. Later phases (not in scope now) add Ferrum ID sync, push
approval, and passkeys. v1 must work entirely in airplane mode and the Android build ships without
the `INTERNET` permission.

## Planned architecture

One Rust core holds every security-relevant line of code; two thin native shells draw screens and
talk to platform key stores. Shells never parse untrusted input or run cryptography.

| Layer | Built with | Owns |
| --- | --- | --- |
| Core | Rust: `otp`, `uri`, `vault`, `crypto`, `import` crates | Code generation, `otpauth://` parsing, vault format + encryption, importers, export |
| Bindings | UniFFI (via an `ffi` crate), generating Swift and Kotlin | The typed API the shells call |
| iOS shell | Swift 6, SwiftUI | Screens, navigation, QR scanning, app lock, Keychain/Secure Enclave, clipboard, accessibility |
| Android shell | Kotlin, Jetpack Compose | Same, with Android Keystore/StrongBox |

Core crates and their responsibilities:
- `otp` — HOTP/TOTP generation (RFC 4226, RFC 6238)
- `uri` — `otpauth://` parsing/writing, Google migration payload decoding
- `vault` — entry model, merge rules, file format, migrations
- `crypto` — key derivation (Argon2id), authenticated encryption (XChaCha20-Poly1305), key slots, secret wiping
- `import` — third-party export formats (Google Authenticator, Aegis, 2FAS, Ente, Proton, CXF 1.0)
- `ffi` — the UniFFI interface surface

Core functions are synchronous and side-effect free; shells run key derivation off the main thread.
Network code (phase 3+) must live in a separate crate behind a build flag so the offline build never
links it.

## Hard constraints (do not casually relax these)

These come from the PRD's invariants (I1–I9). The PRD frames them as CI gates; the project has since
decided against any CI pipeline, so they're enforced by manually running the checks in the
`invariant-gates` skill, every time, not by automation. Any change that would violate one needs an
explicit decision, not a quiet workaround:

- **No network in v1.** No networking crate in the core's dependency tree, no `INTERNET` permission
  on Android, no networking API use in Swift sources.
- **Crypto and parsing live only in Rust.** Shells must not parse untrusted input or implement
  cryptography themselves — they pass bytes/strings to the core and render what comes back.
- **Only reviewed primitives, fixed parameters.** Argon2id (64 MiB, 3 passes, 4 lanes per RFC 9106),
  XChaCha20-Poly1305. No custom crypto schemes.
- **The vault key is hardware-backed** (Secure Enclave / Android Keystore+StrongBox) and released
  only after user authentication; both core and shell wipe it on lock. Locking goes through one
  place per shell (`VaultSession.lock()` on iOS, `AppViewModel.lockVault()` on Android), which
  calls the core's `VaultHandle.lock()`; don't add a second way for the vault to stop being open,
  and check any result awaited from the vault against the session it started in before using it. It is never written into an
  export, not even wrapped: every `.ferrumvault` export is sealed under its own fresh random key
  (decided 2026-12-11, `FORMAT.md` §10).
- **No telemetry, no third-party SDKs, no analytics/crash SDKs, no ads.**
- **Seeds never ride OS backups** (excluded from iCloud/Google backup) — export is the only way to
  move a vault between devices.
- **Vault/export file format is versioned and forward-compatible**: files from every released
  version must stay readable (I9). An unknown `version` is rejected; unknown fields elsewhere are
  preserved on round-trip, not dropped. That rule is about Ferrum's own format only: fields this
  app doesn't recognise in a **third-party import** (CXF, Aegis, 2FAS, Proton, …) are dropped, never
  kept in `Entry::ext` (decided 2026-12-11) — a kept key named like one of Ferrum's own entry
  fields made the saved vault impossible to reopen.
- **The "this vault can't be opened — erase?" verdict needs positive evidence, read at that
  moment.** A key store or file that failed to answer is "unknown", never "absent"; unknown
  means "try again"; and the eraser takes its own fresh reading instead of trusting the screen.
- **A save must never be able to destroy the vault.** There are no OS backups by design, so the
  vault file is the only copy: writes are atomic (temp file, fsync, rename) and the core reads back
  what it sealed before it writes. Don't replace either with something simpler.
- **Seeds cross the shell/core boundary only** on add, import, export, or show-as-QR — never
  through logs, and the clipboard/share-sheet are touched only by those explicit flows.
- **An import that is waiting for the user's choices holds the file's seeds in the core.** Every
  way out of the choices screen — an answer, Back, being covered by another screen, a lock, the
  screen never having appeared — must end it there (`resolve_import` or `cancel_import`); both
  shell reviews of 2026-12-12/13 found paths that did not. Never keep an import id or the list
  of questions across a restart (no saved instance state, no state restoration), never log a
  question's names or notes, and title a question with the phone's entry, not the file's names.

## Vault file format

One file shape serves the on-device vault, the export file, and (later) the sync blob. What differs
is which key encrypts the payload and how that key is protected: the on-device file uses the
hardware-backed vault key and carries no key slots; an export uses a random key generated for that
one export, wrapped under the user's passphrase in a `passphrase` slot. See the PRD's "Data model
and vault format" section for the full JSON layout and the `Entry` field table. `FORMAT.md` at the
repo root is the frozen, authoritative byte-level spec, published alongside the source — read it
before changing anything about the format. A change to it needs an explicit decision from the user
and gets a dated entry in its "recorded decisions" section (§10), never a silent edit.

**The merge rules on import are `FORMAT.md` §6, not the PRD's list**, which still says "the newer
`updated_at` wins" and is out of date on this point (owner's decisions of 2026-12-11 and
2026-12-12). In short: an import adds and restores and never deletes; it never changes an account
the vault already has except by the user's answer; and when the file's copy of such an account —
found by its `id`, or by secret + issuer + account — offers something the vault's has not got, the
import stops and the app asks which to keep (keep the phone's / use the file's / keep both) before
anything is written. Timestamps decide nothing between a vault and a file. Entries from another
app's file always get new `id`s. A file that holds one `id` twice: with different secrets both
come in, the one after under a new `id`; with the same secret the newer copy stands (owner,
2026-12-13).

## Scope discipline

v1 (phase 1) is fully specified in the PRD's "Functional requirements for v1" (38 requirements,
P0/P1/P2) and explicitly excludes: Ferrum ID sign-in/sync, push approval, passkeys, password
storage, desktop/browser/watch/widget apps, non-RFC code schemes, and any analytics. Do not pull
forward phase 2–5 work (transfer, Ferrum ID sync, push approval, passkeys) without the user
explicitly asking for it — the PRD's phase gates are deliberate.

The PRD's decision table (D1–D8: name, platforms, stack, OS minimums, licence, price, OS backups,
network) was confirmed final on 2026-12-10 — all eight read as settled decisions now, not working
assumptions. If a future task seems to depend on reopening one of them, treat that as a deliberate
re-decision, not a default, and confirm with the user before changing it. One has been re-decided
that way since: on 2026-12-11 the user raised D4's Android minimum from Android 9 (API 28) to
**Android 11 (API 30)**, because the app lock's biometric-or-passcode prompt cannot work below API
30; iOS 17 is unchanged.
