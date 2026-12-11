# Security Policy

Ferrum Authenticator holds other people's two-factor-authentication seeds. We take reports about
it seriously and will respond as quickly as we can.

## Reporting a vulnerability

**Please do not open a public GitHub issue for a security vulnerability.**

Use GitHub's private vulnerability reporting instead: go to this repository's **Security** tab →
**Report a vulnerability**, or use this direct link:

`https://github.com/FerrumSec/ferrum_authenticator/security/advisories/new`

This opens a private draft advisory visible only to the maintainers until a fix is ready, so a
report never discloses an exploitable issue before it's fixed.

Please include, as far as you can:
- What invariant or behavior is violated (see `docs/Ferrum Authenticator PRD.md`'s invariants
  I1–I9 and threat-model section if it's relevant — a report that cites which one is violated is
  easier to triage).
- Steps to reproduce, or a proof-of-concept file/QR code/export (redacted of any real seed, if
  it came from a real account).
- The affected platform (iOS, Android, or the shared Rust core) and version/commit.
- What you think the impact is — does it leak a seed, bypass app lock, corrupt the vault file,
  defeat the encrypted export, etc.

## Scope

In scope: anything in this repository — the Rust core (`core/`), the iOS shell (`ios/`), the
Android shell (`android/`), and the vault/export file format (`FORMAT.md`).

Out of scope right now: the project has no server, no account system, and no network connection in
v1 by design — there is no backend to report against. If you find a way to make this app connect
to a network at all in v1, that itself is a vulnerability per invariant I1 and should be reported
the same way.

## Supported versions

This project is pre-1.0 and under active development; there is no formal long-term-support window
yet. Report against the latest commit on `main` unless you have a specific reason to report
against an older tagged release.

## What to expect

We'll acknowledge a new report, then keep you updated as we investigate and fix it. We ask that
you give us a reasonable amount of time to ship a fix before any public disclosure, and we're
happy to credit you in the fix's release notes if you'd like.
