# Ferrum Authenticator

A free, offline-first TOTP/HOTP authenticator for iOS and Android. One Rust core holds every
security-relevant line of code; two thin native shells (SwiftUI, Jetpack Compose) draw screens and
talk to the platform's key store. v1 needs no account, opens no network connection, and the Android
build ships without the `INTERNET` permission.

See `docs/Ferrum Authenticator PRD.md` for the full product spec — this file is orientation, not a
substitute for it.

Licensed under MIT (see `LICENSE`). All of the PRD's "decisions to confirm" (D1–D8) are now
settled: name "Ferrum Authenticator" (D1), iOS + Android together (D2), Rust core with SwiftUI/
Kotlin-Compose shells over UniFFI (D3), iOS 17 / Android 9 (API 28) minimums (D4), MIT licence
(D5), free with no ads or in-app purchases (D6), seeds never ride OS backups (D7), no network in
v1 (D8).

## Status

Sprints S0–S6 are done; S7 ("Quality") is in progress. The app currently has, on both platforms:
onboarding, add account (QR scan or manual entry, with duplicate detection), a code list with
search and drag-to-reorder and a labelled next-code preview in a TOTP period's last five seconds,
entry detail (edit/favourite/delete/show-as-QR), app lock with biometric + passcode fallback,
encrypted export/import (`.ferrumvault`), plaintext export, import from Google Authenticator,
Aegis, 2FAS, Ente Auth, Proton Authenticator, and CXF 1.0, a VoiceOver/TalkBack accessibility pass,
and an About/offline-explanation settings section. A 24-hour fuzz run across every untrusted-input
parser is part of S7's release gate. See `docs/SPRINTPLAN.md` for exactly what each sprint covers
and what's still ahead (closing out S7 — including HOTP's counter-advance path, found missing by a
completeness audit and being fixed now — then S8's release hardening).

The Android app's package is `com.ferrumsec.authenticator`; the iOS bundle identifier is
`com.funwayhq.FerrumAuthenticator`.

## Architecture

| Layer | Built with | Owns |
| --- | --- | --- |
| Core | Rust (`otp`, `uri`, `vault`, `crypto`, `import` crates) | Code generation, `otpauth://` parsing, vault format + encryption, importers, export |
| Bindings | UniFFI (via the `ffi` crate), generating Swift and Kotlin | The typed API the shells call |
| iOS shell | Swift 6, SwiftUI | Screens, navigation, QR scanning, app lock, Keychain/Secure Enclave, clipboard, accessibility |
| Android shell | Kotlin, Jetpack Compose | Same, with Android Keystore/StrongBox |

Core functions are synchronous and side-effect free. Shells never parse untrusted input or
implement cryptography — they pass bytes/strings to the core and render what comes back
(invariant I3; see "Security" below).

## Repository layout

```
core/     Rust workspace: otp, uri, vault, crypto, import, ffi — see core/README.md
ios/      SwiftUI shell (FerrumAuthenticator.xcodeproj) — see core/README.md's iOS-linking section
android/  Jetpack Compose shell (Gradle project) — see android/README.md
assets/   Graphics exported from the Quar Animator design file (the UI source of truth) — see assets/README.md
docs/     PRD, sprint plan, screens reference
FORMAT.md Frozen vault/export file format spec (entry model, merge rules, JSON layout)
CLAUDE.md Guidance for AI agents working in this repo — also a decent map of the hard constraints
CONTRIBUTING.md     How to propose a change, build/test requirements, PR expectations
CODE_OF_CONDUCT.md   Community standards for this project
SECURITY.md          How to report a vulnerability privately
LICENSE              MIT
```

## Building and testing

### Core (Rust)

```sh
cd core
cargo build
cargo test --workspace
cargo clippy --workspace --all-targets
core/generate-bindings.sh   # regenerate Swift + Kotlin bindings after any ffi change
```

### iOS

Open `ios/FerrumAuthenticator/FerrumAuthenticator.xcodeproj` in Xcode, or:

```sh
cd ios/FerrumAuthenticator
cargo build -p ferrum-ffi --target x86_64-apple-ios   # from core/, first — see core/README.md
xcodebuild -scheme FerrumAuthenticator -destination 'id=<simulator-udid>' build
xcodebuild -scheme FerrumAuthenticator -destination 'id=<simulator-udid>' test
```

`xcodebuild test` has an intermittent sandbox limitation in some automated environments on this
project's dev machine — if it hangs, run it from a plain Terminal instead.

### Android

```sh
export JAVA_HOME="$(/usr/libexec/java_home)"   # or your platform's JDK 17
export ANDROID_HOME=/path/to/android-sdk
cd android
./gradlew assembleDebug               # cross-compiles the Rust core via cargo-ndk first
./gradlew connectedDebugAndroidTest   # needs a running device/emulator
```

## Security

The PRD defines nine load-bearing invariants (I1–I9) — no networking in v1, crypto/parsing only in
Rust, only reviewed primitives (Argon2id, XChaCha20-Poly1305) with fixed parameters, a
hardware-backed vault key released only after authentication, no telemetry or third-party SDKs,
seeds excluded from OS backups, a versioned forward-compatible file format, and seeds crossing the
shell/core boundary only on add/import/export/show-as-QR. There is no CI pipeline for this project
by deliberate decision; these are checked manually every sprint (see `CLAUDE.md` and the
`invariant-gates` skill for the exact checks).

Found a vulnerability? See `SECURITY.md` — please don't open a public issue for it.

## Contributing

Contributions are welcome. See `CONTRIBUTING.md` for what to read first, how to build and test
each part, and what a pull request needs before review. This project follows the
`CODE_OF_CONDUCT.md` in this repository.

## License

MIT — see `LICENSE`.
