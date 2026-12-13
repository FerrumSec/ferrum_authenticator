# Ferrum Authenticator PRD

Dec 9, 2026 · @Dimitry

## Summary and working decisions

Ferrum Authenticator is a free, offline TOTP authenticator for iOS and Android, built on a shared Rust core. Version 1 needs no account and opens no network connection. Later phases connect it to Ferrum ID for encrypted sync, push approval and passkeys.

- **Product:** a client-side vault for the one-time-code seeds of any site that supports authenticator apps.
- **v1 scope:** add accounts by QR code or manual entry, show codes, app lock, encrypted export and import, importers for other authenticator apps.
- **Not in v1:** accounts, sync, push approval, passkeys, desktop apps, browser extensions.
- **Why Ferrum builds it:** it puts Ferrum on every customer's phone and becomes the approval device for Ferrum ID in later phases.
- **Effort:** nine one-week sprints for one developer to a store-ready v1.0. This is a rough estimate.

### Decisions (confirmed 2026-12-10)

Every row below was a working assumption this document was written on; all eight are now confirmed as final, not placeholders. Changing one after this point is a deliberate re-decision, not a default.

| # | Decision | Confirmed decision | Main alternative (not taken) | Sections affected |
| --- | --- | --- | --- | --- |
| D1 | Name | Ferrum Authenticator | Ferrum Auth, Ferrum Key | Release |
| D2 | Platforms in v1 | iOS and Android together | One platform first | Roadmap |
| D3 | Stack | Rust core, SwiftUI and Kotlin/Compose shells, UniFFI bindings | One cross-platform shell over the same core | Architecture, Roadmap |
| D4 | Minimum OS | iOS 17 and Android 11 (API 30) — re-decided 2026-12-11; was Android 9 (API 28) | Lower minimums for reach; a second, biometric-only key design for Android 9–10 | Platform |
| D5 | Licence | Whole app open source, MIT | Apache-2.0, open core only, or GPL-3.0 | Release |
| D6 | Price | Free, no ads, no in-app purchases | Paid app | Release |
| D7 | OS backups | Seeds never ride iCloud or Google backups; export is the only way out | Let seeds follow OS device transfer | Security, UX |
| D8 | Network in v1 | None; the Android build ships without the INTERNET permission | Allow network for crash reports | Security, Privacy |

## Problem and opportunity

Ferrum ID is the front door to the Ferrum Suite, but Ferrum has no presence on the device people authenticate with. An authenticator closes that gap in stages: first as a useful standalone app, later as the second factor and approval device for the suite.

**The user problem.** People are told to turn on two-factor authentication and must pick an app they cannot inspect. Two failures are common: losing every code with a lost phone, and handing seeds to a vendor cloud that can read them.

**The Ferrum problem.** Ferrum ID guards tools that hold sensitive security data. A first-party authenticator gives it a second factor Ferrum controls end to end, and later a trusted device for approving high-risk actions.

**The opportunity.**

- **Trust asset:** an open, offline, Rust-core authenticator is a small, auditable proof of how Ferrum builds security software.
- **Distribution:** a free utility can reach people before they buy a Ferrum tool. This is a hypothesis to test.
- **Platform:** phases 3 and 4 make the app the place where Ferrum ID sync, sign-in approval and step-up approval happen.

**The constraint.** Good free authenticators already exist, several of them open source with encrypted sync. Version 1 will not win on features. It earns its place by being verifiably offline, small enough to audit, and the base for the Ferrum ID phases.

## Goals, non-goals and principles

Version 1 succeeds if a person can move all their codes into the app, trust that nothing leaves the phone, and get the codes out again on a new phone.

### Goals for v1

1. Generate correct TOTP and HOTP codes for any standard `otpauth://` enrolment.
2. Work with no account, no server and no network connection.
3. Protect seeds at rest with hardware-backed keys and an app lock.
4. Make backup hard to forget: encrypted export, reminders, and import on a new phone.
5. Make switching easy: import from Google Authenticator and the main open-source apps.
6. Ship the same behaviour on iOS and Android from one Rust core.

### Non-goals for v1

- Ferrum ID sign-in, sync or any cloud feature.
- Push approval, passkeys or password storage.
- Desktop apps, browser extensions, watch apps and widgets.
- Vendor-specific code schemes outside RFC 4226 and RFC 6238.
- Root or jailbreak detection that blocks use.
- Analytics, crash SDKs or advertising of any kind.

### Product principles

| Principle | What it means in practice |
| --- | --- |
| Local first | Every v1 feature works in airplane mode. Network features arrive later, optional and off by default. |
| Verifiable, not promised | Claims can be checked: open source, no INTERNET permission on Android, a published file format, public test vectors. |
| One core | Cryptography, parsing and the vault live in Rust. The shells draw screens and call the platform key stores. |
| Boring cryptography | Standard primitives with fixed, published parameters. No custom schemes. |
| The user owns the exit | Export is always available, documented and readable by other tools. |
| Small surface | Nothing ships in v1 unless it serves adding, reading, protecting or moving codes. |

## Users and use cases

The first users are people who already care where their seeds live. The widest later audience is Ferrum Suite customers. All four personas are hypotheses until tested with real users.

| Persona | Situation | What they need from v1 |
| --- | --- | --- |
| Privacy-minded individual | Avoids vendor clouds and reads permissions before installing | Offline operation they can verify; a backup they control |
| Switcher | Has dozens of accounts in another authenticator | Bulk import and confidence that nothing was lost |
| Ferrum Suite customer | Uses Ferrum tools through Ferrum ID | One trusted app now; Ferrum ID approval later |
| Employee at an assessed organisation | Told to enable two-factor authentication after a security assessment | The shortest path from QR code to working code |

### Core user stories

| ID | As a | I want to | So that |
| --- | --- | --- | --- |
| US-1 | New user | Add my first account by scanning a QR code | I have a working code in under a minute |
| US-2 | User | See and copy the current code quickly | I can sign in before it expires |
| US-3 | User | Lock the app behind my face, fingerprint or device passcode | Someone holding my unlocked phone cannot read codes |
| US-4 | User | Export everything to one encrypted file | A lost phone does not lock me out |
| US-5 | User with a new phone | Import that file | All my codes are back |
| US-6 | Switcher | Import from my old authenticator in bulk | I do not re-enrol every account |
| US-7 | Careful user | Confirm the app cannot reach the network | I do not have to trust a promise |
| US-8 | User with many accounts | Find one account fast | A long list stays usable |
| US-9 | User | Rename, reorder and delete entries safely | The list stays clean without accidents |

## Competitive landscape

Six of the seven apps below work without an account, and five are open source. Ferrum cannot win v1 on features; it can be the one that is provably offline on both platforms.

| App | Platforms | Account for basic use | Backup, sync and export | Source code |
| --- | --- | --- | --- | --- |
| [Google Authenticator](https://www.macrumors.com/2023/04/27/google-authenticator-cloud-sync-no-e2e) | iOS, Android | No; a Google Account only for sync | Cloud sync added April 2023 without end-to-end encryption; Google said it planned to add it later | Closed |
| [Authy](https://www.macrumors.com/2024/02/15/authy-desktop-apps-end-of-life-march-2024/) | iOS, Android; desktop apps ended 19 March 2024 | Yes | No export feature as of February 2024 | Closed |
| [2FAS](https://2fas.com/auth) | iOS, Android, browser extension | No | 2FAS export files, iCloud or Google Drive | Open |
| [Aegis](https://raw.githubusercontent.com/beemdevelopment/Aegis/master/README.md) | Android | No | Automatic backups to a location the user picks; plaintext or encrypted export | Open, GPL-3.0 |
| [Ente Auth](https://www.helpnetsecurity.com/2026/04/16/product-showcase-ente-auth-authenticator-app/) | Mobile and desktop | No | End-to-end encrypted backup and sync with an account | Open |
| [Proton Authenticator](https://proton.me/authenticator) | iPhone, iPad, Apple Watch, Mac, Android, Windows, Linux | No | End-to-end encrypted sync with a Proton Account; local or cloud backup; imports from six apps | Open |
| [Bitwarden Authenticator](https://bitwarden.com/en-gb/help/bitwarden-authenticator/) | iOS 15+, Android 9+ | No | Local by default; export file; optional sync with a Bitwarden vault | Open |

The Authy account requirement and the closed or open status of Google Authenticator, Authy and Bitwarden Authenticator are general knowledge, not taken from the linked pages. Re-check them before quoting this table outside the team.

### What this means for Ferrum

- **Table stakes:** no account, offline codes, encrypted export and importers. v1 must match all four.
- **The gap v1 can own:** provable offline operation on iOS and Android from one small Rust core. Aegis is the closest in spirit and is Android only.
- **Not a v1 fight:** encrypted sync. Proton and Ente already do it. Ferrum's sync waits for phase 3 and is tied to Ferrum ID.
- **Reference for phases 4 and 5:** [Microsoft Authenticator](https://learn.microsoft.com/en-us/entra/identity/authentication/passkey-authenticator-faq) keeps passkeys device-bound in the Secure Enclave or Android Keystore and does not sync them.
- **Portability is standardising:** the FIDO Alliance's [Credential Exchange Format 1.0](https://fidoalliance.org/specs/cx/cxf-v1.0-ps-20250814.html) defines a TOTP credential type, and iOS 26 added a [system API](https://developer.apple.com/documentation/authenticationservices/ascredentialexportmanager.md) for moving credentials between apps. That API requires a credential provider extension, so v1 reads CXF files and the system exchange waits for phase 2.

## Scope by phase

The product ships in five phases, and only phase 1 is committed. Each later phase starts when the gate before it is met.

&#91;embedded content: product roadmap · 5 phases, 4 gates\]

Phase 1 is the whole of v1 and needs nothing from Ferrum ID. Phases 3 and 4 need new Ferrum ID endpoints, described under Ferrum ID integration. Phase 5 is a decision to take once phase 4 shows real use.

## Functional requirements for v1

v1 has 38 requirements: 25 are P0 and block the release, 10 are P1 and ship if the sprint plan holds, 3 are P2 and move to phase 2 first.

### Accounts

| ID | Requirement | Priority | Acceptance |
| --- | --- | --- | --- |
| FR-AC-1 | Add an account by scanning a QR code with the camera | P0 | A valid `otpauth://` code becomes a saved entry in two taps after the scan; an unreadable or foreign QR shows a specific error and saves nothing |
| FR-AC-2 | Add an account by typing issuer, account name and Base32 secret | P0 | Spaces, lower case and missing padding are accepted; an invalid secret is rejected inline before saving |
| FR-AC-3 | Support TOTP with SHA-1, SHA-256 and SHA-512, 6 to 8 digits, and periods from 15 to 300 seconds | P0 | RFC 6238 Appendix B vectors pass for all three hashes |
| FR-AC-4 | Support HOTP with a persisted counter | P1 | RFC 4226 Appendix D vectors pass; the counter survives an app kill straight after a code is shown |
| FR-AC-5 | Show issuer, account and parameters for confirmation before saving a scanned entry | P0 | Nothing is written until the user confirms |
| FR-AC-6 | Detect duplicates | P1 | Scanning an entry whose secret, issuer and account already exist offers Keep both or Cancel |
| FR-AC-7 | Open `otpauth://` links from other apps | P2 | The link opens the same confirmation screen as a scan |

### Codes

| ID | Requirement | Priority | Acceptance |
| --- | --- | --- | --- |
| FR-CD-1 | List every account with issuer, account name, current code and time left | P0 | Codes are grouped for reading (123 456); no stale code stays visible for more than 200 ms after a period boundary |
| FR-CD-2 | Copy a code with one tap | P0 | The clipboard entry is flagged sensitive where the OS supports it and expires after 60 seconds where the OS allows |
| FR-CD-3 | Option to hide codes until tapped | P1 | With the option on, no code is rendered until the user taps its row |
| FR-CD-4 | Show the next code in the last five seconds of a period | P2 | The next code appears beside the current one and is labelled |
| FR-CD-5 | Explain rejected codes | P1 | Help text tells the user to turn on automatic date and time; the app never asks the network for the time |

### Organisation

| ID | Requirement | Priority | Acceptance |
| --- | --- | --- | --- |
| FR-OR-1 | Search by issuer or account name | P0 | Results filter as the user types, with 200 entries loaded |
| FR-OR-2 | Reorder entries by drag and pin favourites to the top | P1 | Order survives a restart and an export followed by an import |
| FR-OR-3 | Edit issuer, account name and note, never the secret | P0 | An edit updates the entry's timestamp and leaves its code unchanged |
| FR-OR-4 | Delete an entry behind a warning and re-authentication | P0 | The warning states that deleting can lock the user out of that account |
| FR-OR-5 | Show one entry as a QR code to move it to another app | P2 | Requires re-authentication; the screen cannot be captured on Android |

### App lock

| ID | Requirement | Priority | Acceptance |
| --- | --- | --- | --- |
| FR-LK-1 | Lock the app with biometrics, falling back to the device passcode | P0 | Set up during onboarding; no code is visible before authentication |
| FR-LK-2 | Auto-lock on leaving the app or after a chosen idle time | P0 | Choices are immediately, 1 minute and 5 minutes; the default is immediately |
| FR-LK-3 | Hide content in the app switcher and block screenshots on Android | P0 | The switcher shows a blank card; Android sets `FLAG_SECURE` on every screen that shows codes or secrets |
| FR-LK-4 | Invalidate biometric unlock when the enrolled biometrics change | P1 | After a new fingerprint or face is enrolled, the app demands the device passcode once |
| FR-LK-5 | Re-authenticate for export, QR display and delete | P0 | Each action prompts even when the app is already unlocked |
| FR-LK-6 | Require a device passcode | P0 | On a device with no passcode the app stores nothing and explains how to set one |

### Export and import

| ID | Requirement | Priority | Acceptance |
| --- | --- | --- | --- |
| FR-EX-1 | Export all entries to one encrypted `.ferrumvault` file | P0 | Passphrase entered twice, at least 12 characters, strength shown; the file goes to the system share sheet or file picker and the app uploads nothing |
| FR-EX-2 | Remind the user to back up | P0 | A dismissible banner appears when entries have changed since the last export and returns after 30 days |
| FR-EX-3 | Plaintext export as an `otpauth://` list or a CXF file | P1 | Requires re-authentication and an explicit warning that the file is unprotected |
| FR-IM-1 | Import a `.ferrumvault` file | P0 | A wrong passphrase fails without changing the vault; an account the phone already has is changed only by the user's answer — where the file's copy differs, the app asks which to keep before anything is written; the user sees counts of added, updated and skipped |
| FR-IM-2 | Import Google Authenticator's export QR codes | P0 | Multi-code batches are supported and progress is shown as n of m |
| FR-IM-3 | Import a plain `otpauth://` list | P0 | One URI per line; bad lines are listed and good lines are imported |
| FR-IM-4 | Import a CXF 1.0 JSON file | P1 | TOTP credentials are imported; other credential types and unknown algorithms are skipped and counted |
| FR-IM-5 | Import exports from Aegis, 2FAS, Ente Auth and Proton Authenticator | P1 | Plaintext exports first, encrypted ones where the format is documented; every format has fixture files in the test suite |

### Onboarding, settings and accessibility

| ID | Requirement | Priority | Acceptance |
| --- | --- | --- | --- |
| FR-ON-1 | Three-step onboarding: offline promise, app lock, backup | P0 | Ends on the empty code list with one Add button; only the app lock step cannot be skipped |
| FR-ST-1 | Settings for lock timing, hidden codes, clipboard expiry and appearance | P0 | Each setting takes effect without a restart |
| FR-ST-2 | About screen with version, licences, source link and build hash | P0 | The build hash matches the tagged commit |
| FR-ST-3 | A page that explains why the app is offline | P1 | Describes the missing network permission on Android and how to check it |
| FR-AX-1 | Full VoiceOver and TalkBack support | P0 | Codes are read digit by digit; time left is available as text, not colour or motion alone |
| FR-AX-2 | Respect system text size, contrast and reduced motion | P0 | No clipped text on the code list at the largest accessibility size |
| FR-LO-1 | English at launch with all strings externalised | P0 | No user-visible string lives in code; a right-to-left layout does not break the code list |

## UX: screens and key flows

The app has nine screens, and the code list is the only one most people see after setup.

| Screen | Purpose | Key elements |
| --- | --- | --- |
| Onboarding | Set expectations in three steps | Offline promise, app lock setup, backup explanation |
| Lock | Gate everything | Biometric prompt with passcode fallback |
| Code list (home) | Read and copy codes | Search field, entries with code and time left, Add button, backup banner |
| Add account | Choose how to add | Scan QR, enter manually, import |
| Confirm entry | Check before saving | Issuer, account, parameters, Save |
| Entry detail | Edit or remove one entry | Rename, note, favourite, show QR, delete |
| Import | Bring entries in | Source picker, file or camera, result counts |
| Export | Take entries out | Passphrase twice, strength, destination |
| Settings and About | Control behaviour and verify the build | Lock timing, hidden codes, clipboard expiry, offline page, licences, build hash |

### First run

1. A welcome card states the offline promise in one sentence.
2. The user sets up the app lock. A device with no passcode gets instructions instead.
3. A card explains that export is the only backup and that Ferrum cannot recover lost codes.
4. The empty code list shows one Add button and an Import link.

### Add by QR code

1. Add, then Scan. The first time, the app explains why it needs the camera before the system prompt appears.
2. The app decodes the QR code on the device and opens Confirm entry.
3. Save returns to the code list with the new entry highlighted and its code visible.
4. If no export has been made yet, the backup banner appears.

### Export and restore on a new phone

1. Settings, then Export. The user re-authenticates.
2. The user enters a passphrase twice and picks where the file goes.
3. On the new phone: install, finish onboarding, then Add, Import and choose the file.
4. The user enters the passphrase and sees how many entries were added.
5. The code list on the new phone matches the old one, order included.

### Interaction rules

- One primary action per screen.
- Destructive and exporting actions always re-authenticate and always say what can go wrong.
- Errors name the cause and the next step. They never show raw parser output.
- Time left is shown as a number as well as a ring.
- The app follows the system light and dark appearance and each platform's native navigation.

High-fidelity mock-ups of the nine screens are not part of this document. They are kept in the Quar Animator project [Ferrum Suite - vector logo set](https://animator.quar.pro/editor?project=proj_1793800895281_tx8ys8), on its App screens page: one 390×844 artboard per screen.

## Architecture

One Rust core holds every security-relevant line of code, and two thin native shells draw the screens and talk to the platform key stores.

&#91;embedded content: app architecture · 2 shells, bindings, 5 core crates\]

The shells never parse untrusted input or run cryptography. They pass bytes and strings down and render what comes back.

### Stack by layer

The app has three layers: a Rust core, generated bindings, and one native shell per platform.

| Layer | Built with | Owns |
| --- | --- | --- |
| Core | Rust: the `otp`, `uri`, `vault`, `crypto` and `import` crates | Code generation, `otpauth://` parsing, the vault format and its encryption, importers and export |
| Bindings | [UniFFI](https://raw.githubusercontent.com/mozilla/uniffi-rs/main/README.md) through the `ffi` crate, generating Swift and Kotlin | The typed API the shells call |
| iOS shell | Swift 6, SwiftUI | Screens and navigation, QR scanning, app lock, Keychain with Secure Enclave, clipboard, accessibility |
| Android shell | Kotlin, Jetpack Compose | The same on Android, with Android Keystore and StrongBox where present |

UniFFI already carries Rust components in Firefox's mobile and desktop browsers.

### Core crates

| Crate | Responsibility |
| --- | --- |
| `otp` | HOTP and TOTP generation |
| `uri` | `otpauth://` parsing and writing; decoding of Google's migration payload |
| `vault` | Entry model, merge rules, file format and migrations |
| `crypto` | Key derivation, authenticated encryption, key slots, wiping of secrets |
| `import` | Third-party export formats and the CXF mapping |
| `ffi` | The UniFFI interface: a small, typed API |

### Interface sketch

```rust
fn parse_otpauth(uri: String) -> Result<EntryDraft, ParseError>;
fn generate(entry: &Entry, unix_time: u64) -> Code; // digits + valid_until
fn open_vault(bytes: Vec<u8>, key: VaultKey) -> Result<Vault, VaultError>;
fn seal_vault(vault: &Vault, key: VaultKey) -> Vec<u8>;
fn export_vault(vault: &Vault, passphrase: String) -> Vec<u8>;
fn import_file(bytes: Vec<u8>, passphrase: Option<String>) -> Result<ImportReport, ImportError>;
```

### Design decisions

- **Storage:** one encrypted vault file in app-private storage. Its 256-bit vault key is random, lives in the platform key store, and is released only after user authentication.
- **Key handling:** the shell fetches the vault key for an unlocked session and hands it to the core in memory. Both sides wipe it on lock.
- **QR decoding:** iOS uses the system's on-device detector. Android uses CameraX with an open-source decoder. Google ML Kit and Play services scanners are excluded because they are closed SDKs.
- **Bindings:** [UniFFI](https://raw.githubusercontent.com/mozilla/uniffi-rs/main/README.md) describes itself as ready for production but far from a 1.0 release, so its version is pinned and bindings are regenerated in CI.
- **Concurrency:** core functions are synchronous and free of side effects. The shells run key derivation off the main thread.
- **Later phases:** network code, when it arrives, lives in a separate crate behind a build flag, so the offline build never links it.

### UI technology

Both shells are built with the platform's own UI toolkit: SwiftUI on iOS and Jetpack Compose on Android. No screen is drawn from Rust.

- **Platform APIs:** biometric prompts, hardware-backed keys and the camera are native APIs on both platforms, as are push approval and passkeys in later phases. A Rust UI would still need native glue for each.
- **Accessibility:** the platform toolkits give screen-reader and text-size support through their standard controls.
- **Cost and boundary:** nine screens make two shells cheap, and the security boundary does not move. The shells hold codes in view state, never seeds.

Three Rust options were reviewed on 9 December 2026.

| Option | How it puts UI on a phone | Why it is not the v1 choice |
| --- | --- | --- |
| [Dioxus](https://dioxuslabs.com/learn/0.7/guides/platforms/mobile/) | Renders in the platform WebView; a WGPU renderer is experimental | Runs the UI inside a browser engine, at odds with a small, auditable surface |
| [Slint](https://docs.slint.dev/latest/docs/slint/guide/platforms/mobile/ios/) | Draws its own controls through the Skia renderer; iOS support began as a [tech preview in June 2025](https://slint.dev/blog/slint-1.12-released) | Controls are not the system's, and screen-reader support on phones is unverified |
| [Crux](https://redbadger.github.io/crux) | Not a UI toolkit: a Rust core with SwiftUI and Compose shells, joined by message passing over FFI | The same split as this design; with nine screens, direct UniFFI calls are enough |

If a desktop app or a single UI codebase becomes a goal, Slint is the first candidate to trial, because it needs no WebView.

## Data model and vault format

One format serves three jobs: the vault at rest, the export file and the future sync blob. The file's shape is the same in all three; what differs is the key that encrypts the payload and how that key is protected.

### Entry

| Field | Type | Notes |
| --- | --- | --- |
| `id` | UUID | Stable across devices; the merge key |
| `type` | `totp` or `hotp` | Selects time-based or counter-based codes |
| `issuer`, `account` | Text | Shown in the list; editable |
| `secret` | Base32 text | Never editable, never logged |
| `algorithm` | `SHA1`, `SHA256` or `SHA512` | Default `SHA1` |
| `digits` | 6 to 8 | Default 6 |
| `period` | Seconds | TOTP only; default 30 |
| `counter` | Integer | HOTP only |
| `note`, `favorite`, `sort` | Text, flag, number | Organisation only |
| `created_at`, `updated_at` | Unix seconds | `updated_at` records the last change; between a vault and an imported file it decides nothing (see Merge rules on import) |
| `deleted_at` | Unix seconds | Tombstone, kept 90 days for future sync |
| `ext` | Map | Unknown fields are preserved on a round trip |

### File layout

This layout is a proposal. The byte-level specification, `FORMAT.md`, is frozen in sprint 2 and published with the source.

```json
{
  "format": "ferrum-vault",
  "version": 1,
  "vault_id": "<uuid>",
  "slots": [
    { "type": "passphrase", "kdf": "argon2id", "m_kib": 65536, "t": 3, "p": 4,
      "salt": "<16 bytes>", "wrapped_key": "<bytes>" }
  ],
  "cipher": "xchacha20-poly1305",
  "nonce": "<24 bytes>",
  "payload": "<ciphertext of the entries document>"
}
```

- The payload is one JSON document, `{ "schema": 1, "entries": [...] }`, encrypted with a random 256-bit key: the vault key for the vault at rest, a separate key for each export.
- At rest the slot list is empty: the vault key lives in the platform key store, not in the file.
- An export's payload is encrypted under a random key generated for that export alone, and the export adds one `passphrase` slot that wraps that key. The device's vault key is never written into an export. (A writer-side decision of 2026-12-11, recorded in `FORMAT.md`; the file's shape and its readers are unchanged, and earlier exports still open.) Phase 3 adds `recovery` and per-device slots without touching the payload.
- Header fields are authenticated together with the payload, so slots and parameters cannot be swapped unnoticed.
- Argon2id runs at 64 MiB, 3 passes and 4 lanes, the memory-constrained profile in RFC 9106. The parameters are stored in the file so they can rise later.
- Every write uses a fresh nonce, and every export a fresh salt.
- Readers reject an unknown `version` and ignore unknown fields elsewhere.

### Merge rules on import

`FORMAT.md` §6 is the authoritative statement of these rules; this is its summary. The list was rewritten on 2026-12-13, by the owner's decision, to say what the format and the code do. It used to say that "the entry with the newer `updated_at` wins" and that "a tombstone newer than its matching entry deletes it"; the owner's decisions of 2026-12-11 (an import restores and never deletes), 2026-12-12 (an import asks which to keep) and 2026-12-13 (one `id` twice in a file) replaced both, and each is recorded in `FORMAT.md` §10.

1. An import adds and restores. It never deletes or hides an account the vault has, and it changes one only through the user's answer.
2. An entry of the file is the vault's own account when it has the same `id` and the same secret, or the same secret, issuer and account. If the file's copy offers nothing the vault's has not got, it is skipped. If it offers something — another name, a note, another setting, a counter that is ahead — the import stops and the app asks which to keep: the phone's, the file's, or both. Nothing is written until every question is answered. Between a vault and a file, `updated_at` decides nothing.
3. An entry of the file under the `id` of a vault entry but with another secret is another account. It never replaces the vault's entry, and if it comes in, it comes in under a new ID. The same holds inside one file: two entries under one `id` with different secrets are two accounts, and both are considered.
4. A deletion marker in the file deletes nothing. An account deleted on this phone that the file still holds is brought back.
5. Entries imported from other apps get new IDs.
6. The result screen reports how many entries were added, updated and skipped. "Updated" counts only the accounts for which the user chose the file's version.

### Mapping to other formats

| Ferrum field | `otpauth://` URI | CXF 1.0 `totp` credential |
| --- | --- | --- |
| `issuer` | `issuer` parameter and label prefix | `issuer` |
| `account` | Label | `username` |
| `secret` | `secret` | `secret`, Base32 |
| `algorithm` | `algorithm` | `algorithm`, lower case |
| `digits` | `digits` | `digits` |
| `period` | `period` | `period` |

[CXF 1.0](https://fidoalliance.org/specs/cx/cxf-v1.0-ps-20250814.html) lists no HOTP credential type in the part of the specification reviewed, so HOTP entries are left out of CXF exports and counted in the export report.

## Security and threat model

The app's one job is to keep seeds secret while keeping them usable. Every rule below either protects a seed or proves that a claim holds.

### Assets

| Asset | Where it lives | Protected by |
| --- | --- | --- |
| Seeds | Encrypted vault file; memory while unlocked | Vault key, app lock, wiping on lock |
| Vault key | Platform key store | A hardware-backed key that needs user authentication |
| Export file | Wherever the user puts it | Passphrase through Argon2id; authenticated encryption |
| Export passphrase | The user's memory or password manager | Never stored by the app |

### Invariants and their gates

Nine invariants are load-bearing. Each has an automated gate that blocks a merge or a release.

| # | Invariant | Gate |
| --- | --- | --- |
| I1 | No network in the offline build | CI fails if the merged Android manifest holds `INTERNET`, if the core's dependency tree contains a networking crate, or if Swift sources use a networking API |
| I2 | Seeds leave the device only through a user-started export | Tests assert that no seed reaches logs, the clipboard or the share sheet outside the export and show-QR flows |
| I3 | Parsing and cryptography happen only in Rust | A lint forbids crypto and parser imports in the shells, outside the key-store wrapper |
| I4 | Only reviewed primitives with fixed parameters | `cargo deny` allow-list of crypto crates; parameters asserted by known-answer tests |
| I5 | The vault key is hardware-backed and needs user authentication | Instrumented tests assert the key's attributes on both platforms |
| I6 | No telemetry and no third-party SDKs | Dependency allow-lists for Gradle and Swift packages; a binary scan for known SDK symbols |
| I7 | Every code shown is correct | RFC 4226 and RFC 6238 vectors run on every commit, natively and through the bindings |
| I8 | Locked means nothing is visible | UI tests check the switcher snapshot, `FLAG_SECURE` and the lock screen on resume |
| I9 | Old files stay readable | Golden vault and export files from every released version are opened in CI |

### Threats and mitigations

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T-01 | Lost or stolen locked phone | Vault key bound to hardware and user authentication; auto-lock | Depends on the strength of the device passcode |
| T-02 | Phone snatched while unlocked | Lock on resume; re-authentication for export, QR and delete; optional hidden codes | Codes are visible if the app is open at that moment |
| T-03 | Another app on the device | App-private storage; no exported components beyond the `otpauth://` handler; Android backups disabled | A compromised OS defeats the sandbox |
| T-04 | Rooted or jailbroken device, forensic extraction | Hardware-backed, non-exportable key | Code execution on an unlocked device can read memory; v1 has no blocking detection |
| T-05 | Shoulder surfing and screen capture | `FLAG_SECURE` on Android; capture overlay on iOS; hide-until-tap | iOS cannot block screenshots outright |
| T-06 | Clipboard snooping | Sensitive flag, expiry, local-only pasteboard on iOS | A foreground app can read the code inside the expiry window |
| T-07 | Malicious QR code or import file | All parsing in memory-safe Rust; size and count limits; fuzzing; confirmation before save | Logic bugs remain possible |
| T-08 | Stolen export file | Argon2id and authenticated encryption; 12-character minimum | A weak passphrase can still be guessed offline |
| T-09 | Silent cloud copies through OS backup | Vault excluded from iCloud and Google backups; the key never leaves the device | Users who expect OS transfer must export instead |
| T-10 | Dependency or build compromise | Few dependencies; `cargo audit`, `cargo deny` and `cargo vet`; pinned versions; signed tags; reproducible Android build | Outsiders cannot reproduce iOS builds bit for bit |
| T-11 | Phishing: the user types a code into a fake site | Out of scope for TOTP and stated plainly in the app | Solved only by passkeys in phase 5 |
| T-12 | Phone lost with no backup | Onboarding card, backup banner, export reminders | The most likely failure in practice |
| T-13 | Compromised developer or store account | Hardware-key two-factor on Apple, Google and source-host accounts; a written release checklist | One maintainer is a single point of failure |

### Handling rules

- Seeds cross the binding boundary only when an entry is added, imported, exported or shown as a QR code.
- The core generates codes. The shells hold codes in view state, never seeds.
- The core wipes seeds and key material on lock.
- Nothing sensitive is logged in any build, and release builds strip logging.

### Review and disclosure

- **v1:** an internal review against the OWASP Mobile Application Security Verification Standard, recorded in the repository.
- **Before phase 3:** an independent audit of the core and the sync design. The firm and the budget are open.
- **From v1:** a `SECURITY.md` with a contact address and a 90-day disclosure policy.

## Privacy and compliance

Version 1 collects no data, because it has no way to send any. The store paperwork still has to say so correctly.

| Topic | Position | Action |
| --- | --- | --- |
| Personal data | None collected and none transmitted; Ferrum processes nothing | Publish a short privacy policy that says exactly this |
| App Store privacy label | Data Not Collected | Declare in App Store Connect |
| Google Play Data safety | No data collected or shared | Declare in Play Console |
| Camera | Used only to read QR codes; frames are never stored or sent | Purpose string on iOS; runtime permission on Android |
| Required-reason APIs | Any listed API used by the app or a dependency needs an approved reason, an [Apple requirement](https://developer.apple.com/support/upcoming-requirements/) since 1 May 2024 | Ship a privacy manifest |
| Encryption export | The app contains standard encryption | Answer the export-compliance questions and confirm the classification before the first submission |
| Age rating | No restricted content | Answer Apple's updated age-rating questions |
| Licences | Rust crates and platform libraries carry their own licences | Generate the notices screen in CI from the dependency lists |

**Support boundary.** Ferrum holds no data, so it cannot recover lost codes or reset a forgotten export passphrase. The app, the store listing and the support page all say so.

**What changes in phase 3.** Sync makes Ferrum a holder of ciphertext, account identifiers and timestamps. That needs a fuller privacy policy, a deletion path and data-processing terms for business customers.

## Platform and non-functional requirements

v1 targets iOS 17 and Android 11 or later, built to the store rules in force today.

| Item | iOS | Android |
| --- | --- | --- |
| Minimum OS | iOS 17 | Android 11 (API 30) |
| Store build rule | Xcode 26 with the iOS 26 SDK, [required since 28 April 2026](https://developer.apple.com/support/upcoming-requirements/) | Target API 36 (Android 16), [required for new apps since 31 August 2026](https://support.google.com/googleplay/android-developer/answer/11926878?hl=en) |
| Language and UI | Swift 6, SwiftUI | Kotlin, Jetpack Compose |
| Key store | Keychain with Secure Enclave | Android Keystore, StrongBox where present |
| Permissions | Camera | Camera only; no `INTERNET` |
| Form factors | iPhone only in 1.0; an iPad layout comes later (re-decided 2026-12-11 — none was designed or tested). Not offered on Mac or Vision Pro | Phones, tablets and foldables |
| Distribution | App Store | Google Play, plus a signed APK and F-Droid for the offline build |

**Why these minimums.** iOS 17 is the first version that lets third-party apps provide passkeys, which phase 5 needs. Android 11 (API 30) is the first version on which one Keystore key can be authorised per use by either a strong biometric or the device credential, which the app lock's passcode fallback (FR-LK-1) and its `BiometricPrompt` crypto binding both depend on. Android 9 was the original floor (StrongBox and the system biometric prompt arrived there), but on Android 9–10 the `androidx.biometric` prompt rejects that combination outright, so the app could not be set up or unlocked there at all; supporting those versions would have needed a second, biometric-only key design. D4 was re-decided on 2026-12-11 to raise the floor instead.

**Yearly upkeep.** Both stores raise their build rules every year. Plan one maintenance release each spring for Apple and one each summer for Google.

### Non-functional targets

| Area | Target |
| --- | --- |
| Start-up | Codes visible within 1 second of a successful unlock on a mid-range phone |
| Code generation | Under 1 ms per entry; a 200-entry list refreshes without dropped frames |
| Export and import | 200 entries in under 3 seconds, key derivation included |
| Size | Under 15 MB to download on each platform |
| Stability | 99.8% crash-free sessions, read from the store consoles only |
| Offline | Every v1 feature passes its tests in airplane mode |
| Accessibility | WCAG 2.2 AA contrast, full screen-reader support, largest system text size |
| Battery | No background work and no timers while locked |
| Compatibility | Vault files written by any released version open in every later one |

These targets are proposals to confirm on real devices in sprint 7.

## Ferrum ID integration in later phases

Nothing in v1 touches Ferrum ID. Phases 3 and 4 need the additions below, listed now so that the v1 vault format and the app's structure leave room for them.

### Phase 3: encrypted sync

| Addition to Ferrum ID | Detail |
| --- | --- |
| OIDC client | The app registers as a public client and signs in through the system browser with authorisation code and PKCE |
| Scope | A new scope, for example `authenticator.vault`, that grants access to the caller's own vault only |
| `GET /vault` | Returns the ciphertext and its version |
| `PUT /vault` | Stores a new ciphertext; `If-Match` on the version rejects stale writes |
| `GET` and `DELETE /devices` | Lists and revokes signed-in devices |
| Limits | A size cap per vault, rate limits per account, deletion together with the account |

Rules for the client:

- The blob is the v1 export format with a `passphrase` or `recovery` slot. Ferrum ID never receives a key.
- A Ferrum ID login alone must never decrypt the vault.
- Sync is opt-in and off by default. The offline build never contains it.
- Ferrum ID needs printed recovery codes, so that a lost phone cannot lock a user out of the account that holds their backup.

### Phase 4: push approval and step-up

| Piece | Detail |
| --- | --- |
| Device registration | The app creates a P-256 key in the Secure Enclave or StrongBox and registers the public key with Ferrum ID |
| Approval request | Ferrum ID creates a challenge with its context: tool, action, place and time |
| Delivery | A push wakes the app, which fetches the challenge over its own authenticated channel |
| Approval | Number matching, a biometric check, then a signature by the device key |
| Token claims | `amr` and `acr` tell each Ferrum tool how the user was authenticated |
| Step-up | A tool can demand a fresh approval for a high-risk action |
| Protocol | OpenID Connect CIBA describes this decoupled flow and is the candidate standard |

Open design points for phase 4:

- **Push transport on Android.** Firebase conflicts with the rule against third-party SDKs. UnifiedPush or polling are the candidates for the F-Droid build.
- **Two builds.** An offline build with no network code linked, and a connected build.
- **Nexus signals.** Denied approvals and new-device enrolments are natural `identity` signals. If adopted, Ferrum ID emits them as RawFindings; the app does not.

### Billing

Sync and approval are account features. Whether they are free or tied to a paid Ferrum plan through Paddle is open. The stores' in-app purchase rules must be checked before any paid feature is offered inside the app.

## Testing and quality

Correct codes and safe parsing are tested by machine on every commit. Everything a person touches is tested on real devices before each release.

| Layer | What is tested | How |
| --- | --- | --- |
| Algorithms | HOTP and TOTP for SHA-1, SHA-256 and SHA-512 | RFC 4226 Appendix D and RFC 6238 Appendix B vectors, natively and through both bindings |
| Cryptography | Argon2id, XChaCha20-Poly1305, key wrapping | Known-answer tests; tamper tests on every header field |
| Parsers | `otpauth://`, Google's migration payload, the vault file, each import format | Property tests for round trips; fuzzing with a corpus kept in the repository |
| Format stability | Files from every released version | Golden files opened in CI |
| Cross-platform | Same input, same output on iOS and Android | One fixture set run through both shells |
| UI flows | First run, add, copy, lock, export, import, delete | XCUITest and Compose UI tests |
| Offline | The whole regression suite | Run with networking disabled on the test devices |
| Accessibility | Screen reader, text size, contrast | Platform accessibility audits and a manual pass |
| Interoperability | Enrolment against real services | A manual checklist of ten widely used services before each release |
| Security | The nine invariants and the threat list | CI gates; an OWASP MASVS self-assessment per release |

**Device matrix.** The minimum and the latest OS on each platform, one small and one large screen, one Android device with StrongBox and one without.

### Release criteria for v1.0

- [ ] All P0 requirements pass their acceptance tests on the minimum and the latest OS of each platform.
- [ ] Every invariant gate is green.
- [ ] Each fuzz target has run 24 CPU-hours with no crash.
- [ ] Vault files written on iOS open on Android, and the reverse.
- [ ] The MASVS self-assessment is complete and recorded.
- [ ] No open defect can show a wrong code, lose an entry or leak a seed.

## Release, distribution and business model

v1 is free, open source and ad-free. It ships through both stores, plus an offline build outside them.

| Topic | Plan |
| --- | --- |
| Price | Free, with no ads, no in-app purchases and no account |
| Source | The whole app is public under MIT (D5) |
| Channels | App Store and Google Play; a signed APK on the release page and an F-Droid listing for the offline build |
| Beta | TestFlight and a Play closed track for two sprints before v1.0 |
| Listing | Name, subtitle, screenshots and a privacy policy page; the listing states plainly that lost codes cannot be recovered |
| App icon | A mark in the style of the Ferrum Suite logo set |
| Updates | Signed tags, release notes in the repository, and a maintenance release for each store's yearly build rule |
| Support | In-app help, a public issue tracker and one support address |

**Why free and open.** Every open-source rival in the competitive table is free. An authenticator from a security vendor is judged on whether its claims can be checked. Charging for v1 or closing its source would remove the two reasons to choose it.

**Where revenue comes from.** Not from v1. Phases 1 and 2 pay back in trust and reach. Revenue is direct only if phase 3 sync or phase 4 approval becomes part of a paid Ferrum plan.

### Launch checklist

- [ ] Decide D1 and check the name against existing trademarks and store listings.
- [ ] Create the store records and reserve the bundle and package identifiers.
- [ ] Write the privacy policy and the support page.
- [ ] Prepare the icon and screenshots for both stores.
- [ ] Complete the export-compliance, privacy-label and data-safety forms.
- [ ] Publish the repository with `FORMAT.md`, `SECURITY.md` and the reproducible-build notes.

## Success metrics, roadmap and milestones

v1.0 is planned as nine one-week sprints for one developer, and its success is measured without telemetry.

### Sprint plan for phase 1

| Sprint | Focus | Exit criterion |
| --- | --- | --- |
| S0 | Foundations | Workspace, CI with the invariant gates, one UniFFI call working on both platforms |
| S1 | Codes and URIs | `otp` and `uri` crates pass the RFC vectors and property tests |
| S2 | Vault and storage | Vault file round trip; hardware-backed key on both platforms; `FORMAT.md` frozen |
| S3 | Shell MVP | Add by QR or by hand, code list, copy; working codes on real devices |
| S4 | Lock and hardening | App lock, auto-lock, switcher privacy, clipboard handling, re-authentication |
| S5 | Export and import | `.ferrumvault` export and import, backup banner, Google Authenticator import |
| S6 | Importers and organisation | CXF and third-party imports; search, reorder, edit, delete |
| S7 | Quality | Fuzzing run, accessibility pass, device matrix, MASVS self-assessment; beta opens |
| S8 | Release | Store listings, policy pages, reproducible-build notes; v1.0 submitted |

Each sprint maps to one entry in a `SPRINTPLAN.md` for the Claude Code workflow. The estimate is rough and should be corrected after S2, when the riskiest parts are done.

### Later phases

| Phase | Starts when | Rough size of the app work |
| --- | --- | --- |
| 2 Transfer | v1.0 is in both stores and the core review is done | 3 to 4 weeks |
| 3 Ferrum ID sync | The phase 2 gate is met and the Ferrum ID vault endpoints are specified | 2 to 3 weeks, plus Ferrum ID work and the external audit |
| 4 Push approval | The audit has passed and the approval flow is threat-reviewed | 3 to 5 weeks, plus Ferrum ID work |
| 5 Passkeys | A decision is taken after phase 4 | 1 to 2 months |

### Success metrics

| Metric | Target for v1.0 | Source |
| --- | --- | --- |
| Wrong-code defects in production | 0 | Issue tracker |
| RFC vectors and invariant gates | All green on every release | CI |
| Crash-free sessions | 99.8% | Store consoles |
| Time to first code for a new user | Under 60 seconds in five hallway tests | Usability sessions |
| Import success on supported formats | Every fixture file | Test suite |
| Store rating | 4.5 or higher after 50 ratings | Store consoles |
| Lost-code support requests | Counted from day one; target set after beta | Support inbox |
| Installs | Target set after beta | Store consoles |

## Risks and open questions

The largest risk is not technical. v1 enters a market of good free apps, so its value depends on the Ferrum ID phases actually shipping.

| # | Risk | Likelihood | Impact | Response |
| --- | --- | --- | --- | --- |
| R1 | v1 adds little over existing open-source apps | High | Medium | Keep v1 small; position it on verifiable offline use; treat phases 3 and 4 as the real product |
| R2 | Users lose their seeds because v1 has no sync | Medium | High | Onboarding card, backup banner and reminders; QR transfer first in phase 2 |
| R3 | A security flaw in a security vendor's authenticator | Low | High | Rust core, fuzzing, invariant gates, disclosure policy; external audit before sync |
| R4 | One developer across many Ferrum products | High | Medium | Frozen v1 scope and phase gates; no phase starts early |
| R5 | Yearly store rule changes break the build | Certain | Low | One maintenance release per store per year is in the plan |
| R6 | Store review friction over encryption forms and privacy labels | Medium | Low | Launch checklist; submit a beta early |
| R7 | Phase 4 needs network and push, against the offline and no-SDK rules | Certain | Medium | Two builds; UnifiedPush or polling; decide at the phase 4 gate |
| R8 | The vault format is frozen with a mistake in it | Low | High | Versioned format, preserved unknown fields, a `FORMAT.md` review in S2, golden files |
| R9 | iOS cannot prove the absence of network use | Certain | Low | Open source, a lint gate and third-party review |
| R10 | The name Ferrum Authenticator conflicts with an existing mark | Not yet checked | Medium | Trademark and store search before the listing |

The likelihood and impact ratings are first estimates.

### Open questions

- [ ] Which second factors does Ferrum ID support today, and should it accept TOTP when v1 ships?
- [ ] What does Ferrum ID run on, and how much work are the phase 3 endpoints?
- [ ] Is sync free or part of a paid Ferrum plan?
- [ ] Which firm audits the core before phase 3, and on what budget?
- [ ] Which languages follow English?
- [ ] Does the offline build stay available once a connected build exists?
- [ ] Should a device with no passcode be refused (FR-LK-6) or only warned?
- [ ] Is HOTP worth keeping in v1, given that CXF may not carry it?
- [ ] Is the animated mark on Onboarding and Lock shipped as a Lottie export from Quar, or drawn natively in each shell? The export has not been run; Quar reports layers with effects as unsupported in Lottie, and the mark's glows are effects.

## References and glossary

### Sources opened for this document

- [Apple: upcoming App Store requirements](https://developer.apple.com/support/upcoming-requirements/)
- [Google Play: target API level requirements](https://support.google.com/googleplay/android-developer/answer/11926878?hl=en)
- [FIDO Alliance: Credential Exchange Format 1.0](https://fidoalliance.org/specs/cx/cxf-v1.0-ps-20250814.html), first 100,000 characters only
- [Apple: ASCredentialExportManager](https://developer.apple.com/documentation/authenticationservices/ascredentialexportmanager.md)
- [Mozilla: UniFFI README](https://raw.githubusercontent.com/mozilla/uniffi-rs/main/README.md)
- [Microsoft: passkeys in Authenticator FAQ](https://learn.microsoft.com/en-us/entra/identity/authentication/passkey-authenticator-faq)
- [Proton Authenticator](https://proton.me/authenticator)
- [Bitwarden Authenticator help](https://bitwarden.com/en-gb/help/bitwarden-authenticator/)
- [2FAS Auth](https://2fas.com/auth)
- [Aegis README](https://raw.githubusercontent.com/beemdevelopment/Aegis/master/README.md)
- [Help Net Security on Ente Auth](https://www.helpnetsecurity.com/2026/04/16/product-showcase-ente-auth-authenticator-app/)
- [MacRumors on Google Authenticator sync](https://www.macrumors.com/2023/04/27/google-authenticator-cloud-sync-no-e2e)
- [MacRumors on Authy's desktop apps](https://www.macrumors.com/2024/02/15/authy-desktop-apps-end-of-life-march-2024/)
- [Dioxus: mobile guide](https://dioxuslabs.com/learn/0.7/guides/platforms/mobile/)
- [Slint: iOS guide](https://docs.slint.dev/latest/docs/slint/guide/platforms/mobile/ios/)
- [Slint 1.12 release post](https://slint.dev/blog/slint-1.12-released)
- [Red Badger: Crux overview](https://redbadger.github.io/crux)

### Standards the design relies on

These are cited from general knowledge. Only the CXF specification was opened.

| Standard | Used for |
| --- | --- |
| RFC 4226 | HOTP |
| RFC 6238 | TOTP |
| RFC 4648 | Base32 secrets |
| Key URI format, `otpauth://` | Enrolment QR codes |
| RFC 9106 | Argon2id parameters |
| XChaCha20-Poly1305, the extended-nonce variant of RFC 8439 | Vault and export encryption |
| RFC 7636 | PKCE for the phase 3 sign-in |
| OpenID Connect CIBA | Decoupled approval in phase 4 |
| FIDO CXF 1.0 | Import and export |
| OWASP MASVS | Security self-assessment |

### Glossary

| Term | Meaning |
| --- | --- |
| Seed | The shared secret an account's codes are derived from |
| TOTP, HOTP | Time-based and counter-based one-time codes |
| Vault | The encrypted set of entries on the device |
| Vault key | The random 256-bit key that encrypts the vault |
| Slot | A wrapped copy of the key that encrypts a file's payload, for one way of unlocking it |
| KDF | Key derivation function; here Argon2id |
| AEAD | Authenticated encryption with associated data |
| CXF | Credential Exchange Format |
| PKCE | Proof Key for Code Exchange, used by public OIDC clients |
| CIBA | Client-Initiated Backchannel Authentication |
| StrongBox, Secure Enclave | Hardware key stores on Android and Apple devices |
