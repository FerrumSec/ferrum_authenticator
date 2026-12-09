---
name: invariant-gates
description: The nine load-bearing security invariants (I1-I9) from the Ferrum Authenticator PRD and how to check each one. Use before writing or reviewing any code that touches the core crates, the vault format, the FFI boundary, or either shell's lock/clipboard/screenshot handling.
---

# Invariant gates

Ferrum Authenticator's PRD defines nine invariants that its own text frames as CI gates. The project
has since decided against that: no GitHub Actions, no other CI provider, no pipeline at all — this
was an explicit user decision, not a gap waiting to be filled in. The checks in this skill are run
manually instead, every time they apply, by whichever agent is making the change and again
independently by `security-invariant-reviewer` before a sprint is considered closed. Manual-and-run
every time is the permanent enforcement mechanism for this project, not a stand-in for automation
that's coming later — don't propose setting up CI as a way to "finish" this. A change that weakens
one of these invariants needs an explicit, stated decision from the user — never a silent workaround.

| # | Invariant | How to check it |
| --- | --- | --- |
| I1 | No network in the offline build | `grep` the merged Android manifest for `INTERNET`; check the core's `Cargo.lock` / dependency tree for any networking crate (`reqwest`, `hyper`, `tokio` with net features, `ureq`, etc.); check Swift sources for `URLSession`, `Network.framework`, or similar |
| I2 | Seeds leave the device only through a user-started export | Every place a `secret` or decrypted vault payload is handled must trace to the export or show-QR flow; it must never reach a log call, the clipboard, or a share sheet outside those two flows |
| I3 | Parsing and cryptography happen only in Rust | Swift and Kotlin shell code must not import a crypto library or hand-roll a parser for `otpauth://`, CXF, or vault bytes — those calls go through the UniFFI `ffi` crate. The only exception is the shells' own platform key-store wrapper (Keychain/Secure Enclave, Android Keystore/StrongBox) |
| I4 | Only reviewed primitives, fixed parameters | Crypto crates come from an allow-list (`cargo deny`, once configured); parameters are pinned by known-answer tests (Argon2id at 64 MiB / 3 passes / 4 lanes per RFC 9106; XChaCha20-Poly1305) |
| I5 | The vault key is hardware-backed and needs user authentication | Verify the key is created with a hardware-backed, authentication-required attribute on both platforms (Secure Enclave access control on iOS, Keystore `setUserAuthenticationRequired`/StrongBox on Android) |
| I6 | No telemetry, no third-party SDKs | Check Gradle and Swift Package dependencies against an allow-list; no analytics, crash-reporting, or ad SDK symbols anywhere in the build |
| I7 | Every code shown is correct | RFC 4226 (HOTP) and RFC 6238 (TOTP) test vectors pass natively in Rust and through both UniFFI bindings — see [[otp-rfc-conformance]] |
| I8 | Locked means nothing is visible | App-switcher snapshot is blank; Android sets `FLAG_SECURE` on every screen showing codes or secrets; resuming from background re-locks per the configured idle timeout |
| I9 | Old files stay readable | A vault or export file written by any released version must still open in every later version — golden fixture files per release, format version is checked on read, unknown fields are preserved (not dropped) on round-trip |

## When this applies

- Any PR or change touching `otp`, `uri`, `vault`, `crypto`, `import`, or `ffi` crates.
- Any change to the vault/export file format — cross-check against [[vault-format]] for I9.
- Any shell code that touches the clipboard, screenshots, the app switcher, biometric prompts, or
  the key store — I2, I3, I5, I8.
- Any dependency addition on either platform or in the Rust workspace — I1, I4, I6.

## How to use this during review

Walk the diff against the table above, invariant by invariant, not file by file — a single file
(e.g. the `ffi` crate) can touch I2, I3, I4, and I7 at once. Name the specific invariant ID in any
finding so it's traceable back to this table and to the PRD's threat list (T-01 through T-13),
which gives the residual risk each invariant doesn't fully close.
