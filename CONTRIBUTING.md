# Contributing to Ferrum Authenticator

Thanks for your interest. This project is pre-v1.0 and under active, sprint-based development
(see `docs/SPRINTPLAN.md` for what's done and what's next) — expect things to move, and please
open an issue to discuss a non-trivial change before sending a pull request for it.

## Before you start

Read, in this order:
1. `docs/Ferrum Authenticator PRD.md` — the full product spec and the nine security invariants
   (I1–I9) every change must respect.
2. `CLAUDE.md` — architecture, hard constraints, and scope discipline (also written for AI coding
   agents, but equally the house rules for human contributors).
3. `FORMAT.md` — the frozen vault/export file format, if you're touching `core/vault`, `core/crypto`,
   `core/import`, or anything that reads/writes a `.ferrumvault` file.
4. `docs/SPRINTPLAN.md` — current sprint status, so you don't duplicate in-flight work.

## The one rule that matters most

**Crypto and parsing live only in Rust (`core/`).** The iOS and Android shells never implement
cryptography and never parse untrusted input (a scanned QR code, an imported file, a pasted URI)
themselves — they call into `core` through the generated UniFFI bindings and render whatever comes
back. A pull request that parses an `otpauth://` URI, decodes Base32, or touches encryption in
Swift or Kotlin will be asked to move that logic into `core` instead, however small.

The other eight invariants (no networking in v1, only reviewed primitives with fixed parameters,
hardware-backed key release, no telemetry, seeds excluded from OS backups, a versioned
forward-compatible file format, seeds crossing the shell/core boundary only through a few named
calls) are in the PRD's invariants section — read it before touching anything security-relevant.

## Building and testing

See the root `README.md`'s "Building and testing" section for the three parts (`core/`, `ios/`,
`android/`). In short:

```sh
cd core && cargo build && cargo test --workspace && cargo clippy --workspace --all-targets
```

for the Rust core, then the platform-specific `xcodebuild`/`./gradlew` commands in the README for
whichever shell you're changing.

**There is no CI pipeline for this project, by deliberate decision** — not GitHub Actions, not any
other provider. Every pull request is expected to come with the above checks already run locally
and passing; say so in the PR description. If you're touching the Rust core, the vault/export file
format, or either shell's lock/clipboard/screenshot handling, also walk through the invariant
checks the PRD's threat-model section describes before opening the PR.

## Tests are not optional

Every change needs real, passing tests in the same pull request — not a follow-up, not a TODO. For
the Rust core this usually means a unit or fixture-based test in the relevant crate; for either
shell, a unit test (pure logic) or an instrumented/XCTest test that exercises the real generated
binding, not a mock of it. A PR that adds behavior with no test for it will be asked to add one
before review continues.

## Commit messages and pull requests

- Explain *why*, not just *what* — a one-line "fix bug" is not enough context for a security-
  sensitive codebase.
- Keep a pull request to one logical change. A core change and the shell UI that depends on it can
  be separate PRs, landed in that order.
- If your change intentionally relaxes or reinterprets one of the nine invariants, say so
  explicitly in the PR description — don't leave a reviewer to discover it.

## Reporting a security issue

Don't open a public issue for a vulnerability — see `SECURITY.md`.

## Code of conduct

This project follows the `CODE_OF_CONDUCT.md` in this repository.
