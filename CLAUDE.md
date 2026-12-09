# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Current state

This repository is pre-implementation (no Rust workspace, no iOS/Android projects, no CI yet, so
there are no build/lint/test commands to run): it contains the product requirements document
(`docs/Ferrum Authenticator PRD.md`), a screens reference image, a sprint plan (`docs/SPRINTPLAN.md`),
a set of subagents/skills (below), and `assets/` — graphics (icons, the animated logo mark, the app
icon) exported from the project's Quar Animator design file, which is the real UI source of truth;
see `assets/README.md` and the `quar-design-source` skill before building any screen.

When the first code lands (per `docs/SPRINTPLAN.md`, starting with S0 "Foundations"), update this
file with the actual workspace layout and commands (`cargo test`, `cargo deny`, UniFFI binding
generation, Xcode/Gradle build invocations, etc.).

Until then, treat the PRD as the source of truth for scope, architecture, and acceptance criteria.

## Agents, skills, and the sprint plan

- **`docs/SPRINTPLAN.md`** breaks phase 1 into its nine sprints (S0–S8), each with the PRD
  requirements it covers, which agents/skills apply, and a ready-to-paste kickoff prompt. Start
  here for "what do I work on next."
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

These come from the PRD's invariants (I1–I9) and are meant to be CI-gated once code exists. Any
change that would violate one needs an explicit decision, not a quiet workaround:

- **No network in v1.** No networking crate in the core's dependency tree, no `INTERNET` permission
  on Android, no networking API use in Swift sources.
- **Crypto and parsing live only in Rust.** Shells must not parse untrusted input or implement
  cryptography themselves — they pass bytes/strings to the core and render what comes back.
- **Only reviewed primitives, fixed parameters.** Argon2id (64 MiB, 3 passes, 4 lanes per RFC 9106),
  XChaCha20-Poly1305. No custom crypto schemes.
- **The vault key is hardware-backed** (Secure Enclave / Android Keystore+StrongBox) and released
  only after user authentication; both core and shell wipe it on lock.
- **No telemetry, no third-party SDKs, no analytics/crash SDKs, no ads.**
- **Seeds never ride OS backups** (excluded from iCloud/Google backup) — export is the only way to
  move a vault between devices.
- **Vault/export file format is versioned and forward-compatible**: files from every released
  version must stay readable (I9). An unknown `version` is rejected; unknown fields elsewhere are
  preserved on round-trip, not dropped.
- **Seeds cross the shell/core boundary only** on add, import, export, or show-as-QR — never
  through logs, and the clipboard/share-sheet are touched only by those explicit flows.

## Vault file format

One format serves the on-device vault, the export file, and (later) the sync blob — only how the
vault key is protected differs. See the PRD's "Data model and vault format" section for the full
JSON layout, the `Entry` field table, and merge rules on import (match by `id`, newer `updated_at`
wins, tombstones, new IDs for externally-imported entries). `FORMAT.md` is meant to be frozen in
sprint S2 and published alongside the source — check for it once it exists before changing the
format.

## Scope discipline

v1 (phase 1) is fully specified in the PRD's "Functional requirements for v1" (38 requirements,
P0/P1/P2) and explicitly excludes: Ferrum ID sign-in/sync, push approval, passkeys, password
storage, desktop/browser/watch/widget apps, non-RFC code schemes, and any analytics. Do not pull
forward phase 2–5 work (transfer, Ferrum ID sync, push approval, passkeys) without the user
explicitly asking for it — the PRD's phase gates are deliberate.

Decisions marked "to confirm" in the PRD's decision table (name, license, OS minimums, etc.) are
working assumptions, not settled — flag it if a task depends on one that looks contested rather than
silently picking a side.
