# Fix plan

Tracks the work that came out of the whole-app code and security review of 2026-12-11 (Rust core,
iOS shell, Android shell, at commit `abbe846`). Round 1 is the set of release blockers, fixed the
same day; everything under **Deferred** is waiting for a later round.

File and line references under Deferred are as the review found them at `abbe846` and have
drifted now that round 1 has landed — re-locate each item in the current code before starting on
it. Items marked
**(decision)** need the owner's call before any code is written; items marked **(device)** were
reasoned from platform behaviour and should be confirmed on real hardware first.

## Round 1 — release blockers (fixed 2026-12-11; confirmation on the phones still open)

Everything below is in the commits of 2026-12-11 that follow `abbe846`.

Core
- [x] Third-party imports can no longer make the vault unopenable: importers stop keeping unknown
      third-party fields (owner's call, 2026-12-11: don't keep them), `vault` never serializes an
      `ext` key that collides with a real entry field, and `ffi` re-opens what it sealed before
      writing.
- [x] Vault saves are atomic (temp file, fsync, rename).
- [x] Each `.ferrumvault` export is sealed under a fresh random key instead of the device's vault
      key (owner's decision, 2026-12-11); `FORMAT.md` updated to match.
- [x] New fuzz target covering import → merge → seal → reopen (`import_roundtrip`; a two-minute
      run, 3.9 million inputs, found nothing — the 24-hour gate is still to run, see below).

iOS
- [x] Auto-lock no longer fires on the app's own Face ID / passcode / camera-permission prompts.
- [x] The 1- and 5-minute auto-lock is elapsed-time based, not an in-process timer.
- [x] The app-switcher privacy cover sits above sheets and alerts.
- [x] `PrivacyInfo.xcprivacy` added.
- [x] Release configurations link the release build of the Rust core.
- [x] Found on the way: a sheet still up two seconds after a lock was asked to go away and the
      cover was lowered in the same instant, while UIKit takes up to half a second to remove it.
      The cover now hides it at once and waits for the removal.

Android
- [x] Locked-ness is derived state, so the Lock screen can't be skipped after process death; a
      pending `otpauth://` link is held until unlock and consumed once.
- [x] QR scanning reaches Confirm entry (main-thread navigation, row-stride-aware decoding, Google
      import off the analyzer thread).
- [x] `minSdk` raised to 30 (owner's decision, 2026-12-11; PRD D4 updated).
- [x] Auto-lock is suspended, with a five-minute bound, while one of the app's own file pickers is
      open; idle time is measured with `elapsedRealtime`.
- [x] A failed backup write is no longer recorded as a successful backup.
- [x] The Rust core is built with `--release`.
- [x] From the security review of the above: the picker exemption could be set after the app had
      already left the foreground (an export finishing as Home was pressed left the vault open);
      a picker result arriving after the lock was still acted on; an export over an existing,
      longer file kept the old tail (no truncation on Android 10+); a crafted launch Intent could
      steer where each session opened.
- [x] Reported by the owner on the Samsung: a blank screen after deleting an account (the screen
      asked to go back twice and the second pop removed the code list — present before round 1);
      dark text on the dark-green result card in the light theme (hard-coded dark colours in five
      places, and every icon drawn in the dark theme's green); no viewfinder card or corner marks
      on the Google Authenticator import's scanner (both scanners now draw one shared viewfinder).

How it was checked: `cargo test --workspace` (236) and clippy; the iOS suite on the iOS 26.5
Simulator (253 tests, 0 failures); the Android instrumented suite on the `ferrum_test` AVD
against the release core (249 tests); two passes of `security-invariant-reviewer` — nothing
open from the first; the one blocking finding of the second is among the fixes above, which have
tests but have not themselves been re-reviewed.

### Still to confirm on the phones

A Simulator or emulator pass does not count for lock, cover, biometric or camera behaviour.

iPhone 13 Pro (auto-lock at "Immediately" unless stated) — **all confirmed by the owner on
2026-12-11**, on the Release build with the last cover change
- [x] Delete an account, Show QR code and Export backup each complete after Face ID instead of
      landing on the Lock screen. (Export confirmed working by the owner on 2026-12-11.)
- [x] Start a Delete, and with the Face ID prompt up go to the Home screen and back: locked, and
      nothing deleted.
- [x] Control Centre and the app switcher still lock the app. Hold Control Centre open for ten
      seconds with your face in view and note anything odd on return.
- [x] Set 1 minute, lock the phone for two minutes, return: cover, then Lock screen, never codes.
- [x] Set 5 minutes, open Show QR code, go to the app switcher: the card shows the cover.
- [x] Open Show QR code, go Home, return: Lock screen with no glimpse of the QR sheet.
      (Confirmed by the owner on the build before the last cover change.)
- [x] Is a save (favourite toggle, reorder) free of a visible hitch?

Samsung Galaxy A51
- [ ] Unlock, Home, force-stop, reopen: Lock screen, never an empty code list. With "Don't keep
      activities" on as well.
- [ ] Unlock, open Settings, Home, reopen, five times: the fingerprint prompt appears by itself
      each time; afterwards you are on the code list, not Settings.
- [x] Delete an account: back on the code list, no blank screen. (Confirmed by the owner,
      2026-12-11.)
- [ ] An `otpauth://` link opened with the app closed: Lock screen first, Confirm entry after.
- [ ] Scan a real QR code (three times, including Back from Confirm entry), a non-`otpauth` QR,
      and a Google Authenticator export with two or more codes.
- [ ] Import a `.ferrumvault` file after waiting ten seconds in the picker. (Confirmed working by
      the owner on 2026-12-11.) Export to local storage, and to Google Drive — the export now
      reads the file back, and a provider that cannot return it yet would report a failure.
- [ ] Two plain-text exports over the same file, the second after deleting an account: the file
      holds only the second list.
- [ ] Tap Export, press Home during the spinner, return: locked.
- [ ] Leave a picker open for more than five minutes: locked on return.
- [ ] The light theme: the import result cards, the onboarding chip, every icon.
- [ ] The Google Authenticator import's scanner shows the viewfinder card and corner marks, and
      the marks can be seen over the camera image in the light theme (they are the dark-green
      accent there, as on iOS).

## Second review — 2026-12-11, at `a5cf0e3`

The whole-app review was repeated on the code after round 1: one reviewer each for the core, the
iOS shell and the Android shell, each doing a fresh pass, then trying to defeat round 1's fixes,
then comparing with this file. The core reviewer ran the tests (236 pass, clippy clean) and
reproduced its findings against the real crates; the shell reviewers read the code and inspected
build products. Nothing was run on a phone, Simulator or emulator.

**Result.** No new blocker, and no round-1 fix could be defeated. Every item under Deferred is
still true except where amended below. What stands between the app and a store release now:

1. The phone checks listed above — the iPhone's are done; the Samsung's are still open.
2. The fuzz gate, per target, on the final code.
3. Android: `targetSdk` 36, and with it 16 KB page support — CameraX's
   `libimage_processing_util_jni.so` (both ABIs) and JNA's x86_64 `libjnidispatch.so` are
   4 KB-aligned in the release APK (checked with `llvm-readelf`).
4. Android: the Keystore dead end (see "A missing or invalidated Keystore key…" under Deferred).
   The reviewer rates it release-blocking: removing and re-adding the screen lock, or a
   phone-to-phone transfer, leaves an app that can never be opened or reset from inside.
5. The `otpauth://` writer (amended under "Correctness bugs") and the missing input bounds
   (amended under "Security gaps").
6. Decisions the first release freezes: what `FORMAT.md` promises about unknown fields, what a
   tombstone carries, how an export passphrase becomes bytes (new, below), whether pre-release
   vaults are disposable, and the golden at-rest fixture.
7. iOS decisions: iPad (the PRD says "iPhone, with an iPad layout"), availability on Mac and
   Vision Pro, the export-compliance key.

### Decisions taken by the owner after the second review (2026-12-11)

Fix now, in progress:
- The Android Keystore dead end, **and the same on iOS**: an explicit "this vault can no longer
  be opened — erase and start over, then import your backup" path on both platforms.
- The `otpauth://` writer. A link that names `secret`, `issuer`, `algorithm`, `digits`, `period`
  or `counter` twice is **rejected**.
- Input limits for imported files: at most **8 MiB**, at most **5,000 accounts**, Argon2id
  memory at most **256 MiB** and at most **10 passes** (lanes at most 16). The writer is
  unchanged.
- Android `targetSdk` 36 with 16 KB pages. Downloads from Google and Maven Central approved,
  including an Android 16 emulator image to check edge-to-edge and back.

Decided, to be implemented:
- **Unknown fields are kept at every level** of a vault file — the code is brought up to what
  `FORMAT.md` already promises.
- **A deleted account's marker keeps only its id and deletion time**, not its seed, and an
  explicit import of a backup that still has the account **brings it back**.
- **Export passphrases are normalised to NFC** before key derivation; to be written into
  `FORMAT.md` §4a.
- **Pre-release vaults and backups are disposable**: the test phones are erased before 1.0; no
  migration code.
- **iPhone only for 1.0**; not offered on Mac or Vision Pro.
- **The grace behind the app's own prompt or picker is 2 minutes** on both platforms (was 5).
- **Android release ships 64-bit ARM only**; x86_64 stays for debug builds.
- **Every export asks for authentication again**, on both platforms.
- **Export compliance is declared in the app**: `ITSAppUsesNonExemptEncryption` = NO (the
  owner's declaration).
- A held `otpauth://` link **stays held** across a lock.
- The design's demo accounts are **renamed** (done: Demo Cloud, Demo Shop, Demo Mail, Demo Bank;
  Quar version 56; the store images are regenerated).
- The fuzz gate starts **when the owner says** the Mac can be left alone for a day.

### After the fixes of 2026-12-11 (evening)

Core `6c7c7d7` and `13577f5`, iOS `8beeab7`; the Android half and a third core batch (wipe on
lock) are still in progress. New things these changes brought to light:

- [ ] A vault with more than 5,000 live accounts, or one that would seal to more than 8 MiB,
      can no longer be exported as `.ferrumvault` (the writer refuses what its own reader would
      refuse). Nothing stops a vault growing that large, and the shells show their generic
      "contents don't look right" text for it.
- [ ] The shells' own passphrase pre-checks count differently from the core: iOS counts
      grapheme clusters, Android UTF-16 units, the core NFC code points. The core is the
      enforced floor; the shells should ask `passphraseStrength` instead of counting.
- [ ] A link with a percent-encoded `Issuer%3Aaccount` label and no `issuer` parameter now
      imports as account "Issuer:account" with no issuer, and a label written as
      `Issuer:%20account` keeps its leading space — the price of an exact round trip. Parameter
      names are case-sensitive: `Digits=8` is ignored. No real-world QR corpus was checked.
- [ ] A plain list with CR-only line endings is now one bad line with a fixed reason instead of
      one mangled account; the accounts in it are still not imported.
- [ ] iOS: a set-up phone whose vault file is gone but whose keys still work unlocks into an
      empty list without a word; a corrupt (not key-rejected) vault file is "try again" for
      ever, by design, because a later build might read it. The new Lock-screen and onboarding
      layouts were assembled from existing elements — there is no design for them in the Quar
      file — and have not been seen by a designer.
- [ ] iOS **(device)**: after re-enrolling Face ID the app must show "enrolled Face ID changed",
      not the erase screen. If iOS reports the wrapping key as missing after a mere
      re-enrolment, the new permanent-failure screen would appear wrongly.

### New findings

Core
- [x] *(fixed, `6c7c7d7`)* **`VaultHandle::new` treats "cannot stat the file" as "no vault yet"**
      (`core/ffi/src/vault_handle.rs:420`, `path.exists()`), so any metadata error opens an empty
      vault and the next save replaces the real one, atomically and verified. Low likelihood (no
      realistic trigger identified), total loss. Treat only "not found" as a fresh vault.
- [ ] **Two live handles on one path lose each other's saves** (`vault_handle.rs:226-232,
      339-346`): an import still running on the handle from before a lock writes its result
      over what the handle opened by the next unlock has since saved, or the reverse, with no
      error. Reproduced. The realistic window is a lock and unlock during an in-flight import,
      which Android can do (imports run off the main thread). One live state per path, or refuse
      a stale write.
- [ ] A `.ferrumvault` import merges entries without validating them (`core/vault/src/lib.rs:
      146-187`, `vault_handle.rs:861-866`): `digits: 0`, `period: 0` or `u64::MAX`, an empty or
      non-Base32 secret all import as "added", then fail forever; `next_code` overflows on the
      huge period (`:745`). `add_entry` trusts its draft the same way.
- [ ] A plain list with CR-only line endings imports one account — with one line's secret and
      another's issuer — and silently drops the rest (`import/src/plain_list.rs:51`,
      `uri/src/lib.rs:165`). Same for the Ente importer.
- [x] *(fixed with the tombstone decision, `13577f5`)* A backup taken before a delete cannot bring the deleted entry back: the import reports
      "skipped" and shows nothing, because the local tombstone is newer. Part of the tombstone
      decision.
- [ ] `has_changed_since` misses entries gained through a `.ferrumvault` import (they keep their
      old `updated_at`), so no backup reminder is raised (`vault_handle.rs:1044-1047`).
- [ ] Duplicate detection compares raw strings: an empty issuer and no issuer differ, and a
      non-canonical secret string does not match its canonical form (`vault/src/lib.rs:529-531`).
- [ ] The HOTP counter wraps at `u64::MAX` (`otp/src/lib.rs:169`) and an id-matched import with
      a newer timestamp can move it backwards (`vault/src/lib.rs:588-590`).
- [x] *(done, `13577f5`; `FORMAT.md` §4a)* **(decided: NFC)** The export passphrase's byte encoding is neither specified nor normalised
      (`crypto/src/lib.rs:201`; `FORMAT.md` §4a): a passphrase with an accented character typed
      composed on one platform and decomposed on the other fails as a wrong passphrase. Decide
      (raw UTF-8 as typed, or NFC) and write it into §4a before the first release.
- [ ] Fuzzing never reaches a decrypted payload (`fuzz_targets/vault_open.rs` uses a fixed key,
      so every input stops at the AEAD) and the `core/fuzz` corpus is git-ignored although the
      PRD asks for one in the repository. Add a target that seals fuzzer bytes as the payload.
- [ ] Release builds of the core are not run with `--locked`. (The stale `core/README.md` and
      `FORMAT.md` cross-references noted with it are fixed, `13577f5`.)

iOS
- [ ] **(device)** The passphrase fields invite Password AutoFill (`textContentType(.password)` /
      `.newPassword`, `Import/FerrumVaultImportView.swift:68`, `Export/ExportView.swift:192,
      236`). Its Face ID prompt is not one the app counts as its own, so under "Immediately"
      filling the passphrase may lock the vault mid-import. Check on the phone; if so drop the
      content types or defer the lock while such a field has focus.
- [ ] **(device)** `.fileExporter` has to write the document somewhere before the picker can
      offer it. For the plain-text export that would be every seed in clear text in the app's
      `tmp/`, left behind if the sheet is cancelled or the app is killed
      (`Export/PlainTextExportView.swift:111`, `Export/FerrumVaultDocument.swift` — whose comment
      says there is no temporary file). List `tmp/` on the phone during and after an export;
      whatever it shows, empty `tmp/` at launch and on lock.
- [ ] The Lock screen says "Unlock with Face ID" and shows the Face ID glyph on every device
      (`Lock/LockScreenView.swift:74, 147`), including Touch ID and passcode-only ones. Settings
      already reads the biometry type correctly.
- [x] *(done, `8beeab7`)* **(decided: treat as a first run; in progress)** After an iCloud restore to a new phone the onboarding flag comes along but
      the vault and its key do not: onboarding is skipped, the first unlock reports a changed
      Face ID enrolment, and "Continue" opens an empty code list with no word that codes do not
      transfer (`RootView.swift:30-31`, `VaultKeyStore.swift:257-259, 340-355`).
- [ ] With no device passcode the Lock screen hides both buttons and never retries, so after
      setting a passcode the user is stuck until the app is force-quit
      (`Lock/LockScreenView.swift:70, 110-117`).
- [ ] The other branch of the Control Centre item under Deferred: if iOS refuses the automatic
      prompt because the app is inactive, every return under "Immediately" shows "Authentication
      was cancelled" and needs a tap.
- [x] *(fixed, `8beeab7`: every export authenticates)* Re-authentication for export happens once, when the screen opens; after that "Export
      encrypted file" can be tapped any number of times, including by whoever picks up the
      phone inside a 1- or 5-minute auto-lock window (`Export/ExportView.swift:75, 285-308`).
- [ ] Error wording: cancelling Face ID on Delete, Show QR or Export says "Ferrum couldn't open
      your vault (Authentication canceled.)" (`Vault/VaultSession.swift:77-98, 116-121`); a save
      that fails says a file could not be *read* (`Vault/VaultFileErrorMessage.swift:63-70`).
- [ ] A malformed `otpauth://` link opened while the code list is showing produces its alert
      only at the next unlock (`CodeList/CodeListView.swift:182-205`).
- [ ] The Google Authenticator import marks a code as processed before its import succeeds, so
      a failed one cannot be retried on that screen (`Import/GoogleMigrationImportView.swift:
      194-198`).
- [x] *(done, `8beeab7`)* **(decided: switch both off)** The app will be offered on Apple-silicon Macs and Vision Pro unless
      `SUPPORTS_MAC_DESIGNED_FOR_IPHONE_IPAD` / `SUPPORTS_XR_DESIGNED_FOR_IPHONE_IPAD` are
      switched off; lock, cover and capture behaviour there is unreviewed.
- [ ] Smaller: the plain-list editor does not turn autocorrection off; the export passphrase
      fields are not cleared after a successful export; the licences screen lists direct crates
      only and shows no licence texts; a Release build links whatever core library is on disk,
      with no freshness check; `QRScannerView.swift:68-70` is the build's one compiler warning;
      `ASSETCATALOG_COMPILER_APPICON_NAME` is set twice per configuration.

Android
- [ ] **A real vault error crashes the app** on two paths that have no `catch`: saving a
      reorder (`ui/CodeListScreen.kt:266-274`) and the plain-list import
      (`ui/ImportPlainListScreen.kt:63-73`). A failed `addEntry` on Confirm entry is swallowed
      with no message, so Save appears to do nothing (`ui/FerrumApp.kt:351-358`).
- [ ] If the Activity is re-created while the save picker is open (rotate, fold, dark mode), the
      result finds nothing to write: no message, a 0-byte file where the user tapped Save, and
      the old holder's bytes — every seed, for the plain-text export — are never wiped
      (`ui/ExportScreen.kt:140`, `ui/PlaintextExportScreen.kt:130`). A late result dropped after
      a lock leaves the 0-byte file too. Imports lose their pending state the same way.
- [ ] A code can stay on screen up to a second after it expires: the ticker free-runs at one
      second instead of the 200 ms the PRD asks for (`TickerLoop.kt:23-27`).
- [ ] The export's write, flush and read-back run on the main thread (`ui/ExportScreen.kt:155`,
      `ui/PlaintextExportScreen.kt:147`); a slow provider can stall the app.
- [ ] No back camera crashes the scanner (`ui/ScanQrScreen.kt`, `bindToLifecycle` with the
      default back camera, unguarded); three `startActivity` calls have no guard for a missing
      handler; "Allow in Settings" only re-requests the permission, which does nothing once the
      denial is permanent.
- [ ] Build: `core/Cargo.toml` (which holds the release profile) is not an input of the
      cargo-ndk task, so a profile-only change leaves the old library packaged; no Gradle
      dependency verification or wrapper checksum; no release signing config. **(Decided: release ships
      64-bit ARM only; no 32-bit ARM build.)**
- [ ] Confirm entry still navigates twice on Save or Cancel (`ui/FerrumApp.kt:329-334`); it
      ends on the code list either way.
- [ ] The Lock screen tells a user with no screen lock to set one and come back, which cannot
      work once a vault exists (`ui/LockScreen.kt:136-137`) — part of the Keystore dead end.

## Deferred

### Android `targetSdk` 36 — its own change

- [ ] Raise `compileSdk`/`targetSdk` from 34 to 36. Google Play has required API 36 for new apps
      since 31 August 2026 (PRD, "Platform and non-functional requirements"), so this blocks Play
      submission. It needs the API 36 SDK platform installed, an Android Gradle Plugin version that
      supports it, and a UI regression pass on a real device — edge-to-edge layout and back
      navigation both change behaviour at the newer target. Kept separate from round 1 so a
      toolchain upgrade isn't mixed into the lock and data-safety fixes.

### Security gaps — next batch

Core
- [ ] *(core done `6c7c7d7`, iOS shell done `8beeab7`, Android shell in review)* **No input bounds** (the PRD's T-07 mitigation lists "size and count limits"). Argon2id
      memory/iteration/lane counts are read from an import file's slot with no ceiling or floor
      (`core/vault/src/lib.rs:200`): a huge `m_kib` exhausts memory until the OS kills the app,
      a huge `t` never finishes. Measured in the second review: a 419-byte file made the
      passphrase path fill 1.07 GB (`m_kib = 1048576`) and 2.15 GB (`2097152`), and `t = 300`
      ran 12.7 s, against 155 ms and 68 MB at the standard parameters; a slot with `m_kib = 8,
      t = 1, p = 1` is accepted too. No entry-count cap: a 20,000-line list imports in 3.1 s
      under the handle lock (quadratic). Nothing caps file size or entry count either — iOS reads the whole picked file
      with `Data(contentsOf:)` (`Import/FerrumVaultImportView.swift:139`, `CxfImportView.swift:150`,
      `ThirdPartyImportView.swift:236, 383`), Android with `readBytes()`/`readText()`
      (`ui/ImportScreen.kt:121, 154`, `ui/ImportOtherAppsScreen.kt:102`).
- [ ] **Seeds are not wiped on lock**, contrary to the PRD ("The core wipes seeds and key
      material on lock"). Only `crypto::VaultKey`/`DerivedKey` zeroize. Not wiped: `Entry.secret`
      strings, decrypted payload buffers in `vault`, decoded secret bytes in
      `core/ffi/src/codegen.rs:120`, the key copies made at the FFI boundary
      (`core/ffi/src/vault_handle.rs:269-274`), export passphrases. Shell side: iOS keeps an
      unused second copy of the key for the whole session (`VaultKeyStore.swift:292`) and doesn't
      wipe on the unlock-failure path (`Vault/VaultSession.swift:151-163`); Android generates the
      vault key before the prompt (`VaultKeyManager.kt:61-64`). Also: `argon2` is built without
      its `zeroize` feature, and the core has no explicit lock/wipe call — wiping the key relies
      on the last reference to the handle being dropped.
- [x] *(done, `13577f5`)* **Deleted accounts keep their seed forever (decided: wipe the seed; an import restores).** Tombstones retain `secret`, are
      never purged (the 90-day window is documented but nothing enforces it), ride every encrypted
      export (`vault_handle.rs:688`), and are matched by duplicate detection
      (`core/vault/src/lib.rs:509`, `vault_handle.rs:532`) — so an account the user deleted can't
      be restored by a third-party import, and re-scanning its QR warns about an entry they can't
      see. Needs a decision on what a tombstone should carry and whether exports include them.
- [x] *(done, `13577f5`)* **`FORMAT.md` promises more than the code does (decided: make the code keep them).** Unknown top-level fields,
      unknown payload-level fields and unknown slot types are dropped when the app opens and
      re-saves a vault (`core/vault/src/lib.rs:309, 355, 373`); only entry-level unknown fields
      survive. Unknown top-level fields are also outside the authenticated header, and the
      payload's `schema` number is never checked. Either carry them through or narrow the spec —
      before the first release freezes it for real.
- [ ] **Raw parser text reaches the screen.** Import result rows show the core's error strings
      verbatim (`core/import/src/plain_list.rs:89-92`, `core/uri/src/lib.rs:90-116`; iOS
      `Import/ImportSummaryText.swift:42-44, 75-77`; Android `ImportResultFormatting.kt:26, 34`),
      and a pasted line shaped `SECRET:label` is echoed back as the "scheme". Replace with
      structured reason codes mapped to fixed strings. Same class: eleven iOS `catch` fallbacks
      show `error.localizedDescription`, which for a Rust panic is the panic message.
- [ ] **Build and supply chain.** No `cargo deny` config, so the I4 crate allow-list isn't
      enforced; `uniffi`'s `cli` feature and the `uniffi-bindgen` binary live in the shipped crate
      and pull the bindgen toolchain (including an unmaintained `basic-toml`) into its dependency
      tree; the release profile has no overflow checks or LTO; `crypto::
      wrap_key_with_passphrase_params` is a public weak-parameter escape hatch used only by tests.
- [ ] **Exports get no read-back check.** The on-device file is re-opened before it is written
      (round 1), but `export_to_passphrase` hands back whatever `seal_vault_for_export` produced.
      Re-open the sealed bytes with the export key inside that function (no key derivation needed)
      so a future seal-path bug can't yield a backup that only fails when it is restored.
- [x] *(fixed, `13577f5`)* **The open path still forwards the parser's text for a decrypted payload**
      (`core/vault/src/lib.rs`, `Malformed("payload is not valid JSON: {e}")`): a wrongly typed
      field is quoted with its value. Both shells map it to a fixed string today; drop `{e}` at
      that one site anyway.
- [x] **Pre-release vaults keep any third-party fields they already hold (decided: they are
      disposable — erase the test phones before 1.0; no code).** Round 1
      stops importers adding them, but a dev-device vault that imported from Aegis/2FAS/CXF/Proton
      earlier still carries those keys in `ext`, indistinguishable from a future Ferrum field of
      the same name. Since nothing has been released: are pre-release vaults disposable (recreate
      before 1.0), or should the first release strip unknown `ext` keys once?
- [ ] **Confirm ownership of `ferrum-authenticator.app`**, which the CXF export names as its
      exporter domain (`core/import/src/cxf.rs:286`); otherwise use a FerrumSec domain. Crate
      metadata also says `MIT OR Apache-2.0` while the repo and store listing say MIT.

iOS
- [ ] Export and `.ferrumvault` import run Argon2id and whole-file reads on the main actor
      (`Export/ExportView.swift:292-307`, `Import/FerrumVaultImportView.swift:139-140`) — the UI
      freezes, the spinner never renders, and a resign-active during the stall can't raise the
      privacy cover.
- [ ] A lock that lands during an in-flight unlock isn't sticky: nothing after the `await` in
      `VaultSession.unlock` (`Vault/VaultSession.swift:148-164`) checks whether `lock()` ran.
- [x] *(done, `8beeab7`)* **(decided: 2 minutes)** Round 1 excuses a resign-active caused by the app's own prompt for up to 300
      seconds while the prompt is on screen (`AutoLockController.maximumPromptSuppression`). A
      phone put down with the passcode sheet up stays unlocked behind it for that long unless the
      device locks or the app is backgrounded. Shorten to 60–120 s?
- [ ] **(device)** The Lock screen starts its unlock as soon as it appears, even while the app is
      inactive (`Lock/LockScreenView.swift:110-117`). Under "Immediately", holding Control Centre
      or the app switcher open may unlock, re-lock five seconds later and repeat (nothing is
      visible — the cover is up). Start the automatic unlock only once the app is active.
- [ ] **(device)** A save now costs two flushes to stable storage (round 1's atomic write): 42 ms
      per save measured on the development Mac, 40 ms of it the flushes, the same in a debug and a
      release core. Both shells save on the calling thread, which for a favourite toggle, a
      reorder or an HOTP tap is the main thread. Measure a save on the iPhone and the Samsung; if
      it shows as a hitch, move saves off the main thread rather than weakening the write.
- [ ] A Release build for the **Simulator** fails to link on this Intel Mac unless
      `ONLY_ACTIVE_ARCH=YES` is passed: Release builds the arm64 simulator slice too and there is
      no `aarch64-apple-ios-sim` core library. Device Release builds are unaffected.
- [ ] **(device)** After a biometric enrolment change the wrapping key is never re-created, so
      unlock probably demands the passcode every time, not once
      (`VaultKeyStore.swift:286-290, 357-360`). Also: inconsistent-key-state detection is one-shot
      (`:264-270, 367-372`), after which the user only ever sees "authentication cancelled".
- [ ] Third-party keyboards are allowed on the seed-entry fields
      (`AddAccount/ManualEntryView.swift:41-45`, `Import/PlainListImportView.swift:50-57`).
- [ ] Seed-bearing buffers kept longer than needed: every raw migration payload for the life of
      the screen (`Import/GoogleMigrationImportView.swift:48, 198`), the plaintext export until
      the save sheet completes (`Export/PlainTextExportView.swift:86, 236-258`), and a pending
      deep-link draft across a lock (`DeepLink/DeepLinkCoordinator.swift:44`).
- [ ] The vault directory gets only the default file-protection class
      (`Vault/VaultPaths.swift:56-58`); `.complete` costs nothing here.
- [ ] Submission paperwork: dangling `NextCodePreview` build-file references remain in
      `project.pbxproj`. (`ITSAppUsesNonExemptEncryption` = NO is now in `Info.plist`, `8beeab7`
      — the owner's declaration.)

Android
- [ ] **A missing or invalidated Keystore key gives a permanent "Unlock failed" with no way out**
      (`VaultKeyStore.kt:550-555`, `ui/LockScreen.kt:93-94`): a fresh key is silently generated
      when the alias is gone, and removing then re-adding the screen lock invalidates the key for
      good. With no `dataExtractionRules`/`fullBackupContent` (`AndroidManifest.xml:26`), a
      device-to-device transfer can copy the ciphertext and wrapped blob to a phone that can never
      open them. Needs backup rules that exclude everything, detection of "blob without matching
      key", and an explicit reset-and-import path. iOS has no recovery path for an unreadable
      vault either. *(iOS half done, `8beeab7`: a vault that can no longer be opened says so and
      can be erased, and a restored iPhone starts as a first run. Android half: committed by the
      engineer as `b930551`, in review. Both still need the phone checks.)*
- [ ] A copied code is not cleared from the clipboard once the user leaves the app on Android 10+
      (`ClipboardHelper.kt:49-61` reads the clipboard to compare first, and the platform returns
      null to an unfocused app). Matters most for HOTP codes.
- [ ] The secret field and the pasted-list field use an ordinary learning keyboard
      (`ui/ManualEntryScreen.kt:117-121`, `ui/ImportPlainListScreen.kt:104-117`).
- [ ] With a 1- or 5-minute setting the open vault stays in memory for as long as the process is
      backgrounded (the timeout is only evaluated at the next foreground), and under "Immediately"
      a round trip shorter than about 700 ms doesn't lock at all (`AutoLockPolicy.kt`).
- [ ] **(decided: 2 minutes)** Round 1 keeps the vault open behind one of the app's own document pickers
      for up to five minutes under every auto-lock setting
      (`AutoLockPolicy.OWN_PICKER_GRACE_MILLIS`). Android gives the app no signal for "Home was
      pressed while the picker was on top", so unlike iOS the grace cannot be cut short by
      really leaving: Export → picker → Home → reopen within five minutes → Back lands in the
      unlocked app. Shorten it (it is the same question as iOS's 300-second prompt exemption)?
- [ ] Some screens that work on the vault in the background catch only `FfiVaultException`
      (`ui/EntryDetailScreen.kt`, `ui/ExportScreen.kt`, `ui/FerrumApp.kt`;
      `ui/PlaintextExportScreen.kt` catches nothing), so a vault closed under them (a lock
      landing mid-operation) is an uncaught exception. The import screens now handle it.
- [ ] A failed export leaves the empty or partial file where the user saved it (the message says
      to delete it); rotating while a picker is open loses the pending import or export.
- [ ] Light theme, noticed and left: the hero mark animation has fixed colours; the code-list
      countdown ring's track uses `Border` where iOS uses its track colour; the scanner's corner
      marks are now the dark-green accent over the camera image.
- [x] **(decided: keep it)** A held `otpauth://` link (`AppViewModel.pendingDeepLinkUri`) is kept across
      a lock, raw, secret included — deliberately, so a link opened while locked still works
      after the unlock — while the Confirm-entry draft is dropped on lock for exactly that reason.
      Keep it, or drop it on lock and ask the user to open the link again?
- [ ] A launch link is handed over a second time if the process is killed in the foreground
      before any state was saved (it still needs an unlock and a Save tap).
- [ ] Several instrumented tests act on production state: `VaultKeyStoreInstrumentedTest` deletes
      the real Keystore alias in set-up and tear-down, and four older tests delete
      `VaultPaths.vaultFile`. So a real phone is at risk from *any* instrumented run, not only
      from Gradle's uninstall. Move them to scratch aliases and scratch files.
- [ ] The lock gate has no Compose UI test (no `compose-ui-test` dependency): the rule is tested
      through `AppViewModel`, the gate itself only by hand on the emulator.
- [ ] FR-LK-4 detector gaps (`VaultKeyStore.kt:319-322, 391, 427-436, 516, 551`): the first
      biometric enrolment is silently adopted, the pending flag is written with `apply()` after the
      stale key is deleted, and `SensitiveActionAuth` never consults the detector.
- [ ] Hardening: `android:taskAffinity=""` on the exported activity; overlay protection
      (`filterTouchesWhenObscured` / `setHideOverlayWindows`) on Confirm entry;
      `accessibilityDataSensitive` for codes; write the wrapped key with `commit()` rather than
      `apply()` (`VaultKeyManager.kt:67-70`); assert hardware backing somewhere
      (`VaultKeyStore.kt:480-494` is a diagnostic only). Dead state to remove:
      `cachedUnlockedCipher`, `lastUnlockForcedPasscode`.

### Correctness bugs — next batch

- [x] *(fixed, `6c7c7d7`)* **`otpauth://` export is not round-trip safe — fix before release**
      (`core/uri/src/lib.rs:26, 283-341, 199-202`; `core/ffi/src/entry.rs:327-331`). The writer
      leaves `&`, `=`, `+` and `%` unescaped and the parser lets the last duplicate parameter
      win, so: "AT&T" comes back as "AT", "Disney+" as "Disney " and an account containing `:` is
      split; **an issuer containing `&secret=…` (reachable from a scanned QR) exports a link
      that reads back with a different seed**, so moving that account by Show QR or the plain
      list yields codes that never work; re-importing the app's own plain-text export adds a
      duplicate for every mangled entry; and typing issuer "Foo: Bar" already stores account
      "Bar:carol". Reproduced in both reviews. Percent-encode every component, build the label
      as issuer ":" account, reject duplicate parameters, and widen the round-trip property
      test's alphabet (`:589-598`).
- [ ] Base32 secrets with non-zero trailing bits are rejected (`core/uri/src/lib.rs:142`); most
      other authenticators accept them.
- [ ] iOS scanner stops responding after one successful scan if the user goes back
      (`AddAccount/AddAccountView.swift:224` never resets `isProcessingScan`).
- [ ] New accounts get `sort: 0` (`vault_handle.rs:315` and every importer), so after any manual
      reorder they land second in the list.
- [ ] iOS: the first "Generate new code" tap on an HOTP entry re-shows the code already on screen
      (`EntryDetail/EntryDetailView.swift:537`).
- [ ] A stored secret that isn't valid Base32 is exported as an empty secret instead of an error
      (`vault_handle.rs:218`, `unwrap_or_default()`).
- [ ] The passphrase strength meter is length-only: 32 identical characters rate "Strong"
      (`core/ffi/src/import_export.rs:152-188`).
- [ ] Confirmed by reproduction in the second review: a raw `+` in a Google migration `data` parameter is decoded as a
      space (`core/import/src/google_migration.rs:245-252`); an unspecified algorithm or type in a
      migration record is rejected while unspecified digits default to six (`:171-193`); a UTF-8
      byte-order mark makes line 1 of a plain list a bad line (`plain_list.rs:51-56`); a 2FAS
      entry built from its link takes the service name as its account when no label is present
      (`twofas.rs:114-115`).

### Gates and tests — next batch

- [ ] I7 is not met as written: no RFC 4226 / RFC 6238 vectors run through the Swift or the Kotlin
      bindings.
- [ ] No Android test calls `importTwofas`, `importProton`, `importEnte`,
      `importGoogleMigration`, `importPlainOtpauthList`, `exportCxf` or `exportOtpauthList`
      through the Kotlin binding (the instrumented suite covers saves, `.ferrumvault`
      export/import, CXF and Aegis import). Round 1 changed the 2FAS and Proton importers.
- [ ] Round 1 behaviours on Android that no test pins (second security review, 2026-12-11): the
      lock gate's composition and all of `UnlockedSessionHost` beyond the pure saved-state
      functions; the deep-link effect in `UnlockedApp` (the existing test compares `parseOtpauth`
      with itself); `MainActivity` (`FLAG_SECURE`, lock in `onDestroy`); after the `minSdk` change
      only `isUserAuthenticationRequired` is asserted, not `KeyInfo.userAuthenticationType` or the
      per-use validity; that the packaged `.so` is a release build. On iOS: nothing combines the
      real cover window with the real scheduler or exercises a SwiftUI sheet, `fileImporter` or
      alert under it.
- [ ] Android has no test evidence for `FLAG_SECURE`, clipboard handling or lock-on-resume; the
      iOS lock tests use a fake re-authentication provider and a fake scheduler, so the real
      interplay is untested.
- [ ] Run the fuzz gate on the final code: **each target for 24 CPU-hours** (PRD release
      criteria), including the new `import_roundtrip` target, plus a new target for the
      passphrase-slot path. The run started on 2026-12-11 was on pre-fix importer code and was
      stopped after about 3 h 20 min per target with no genuine finding; its corpora are kept in
      `core/fuzz/corpus/`. The gate needs this Mac to itself for about a day — ten fuzzers starve
      the Simulator and the emulator, and a throttled fuzzer reports false timeouts. (Build fuzz
      targets with `--sanitizer none` here.)
- [ ] The Android release build's `lintVitalRelease` step has never run: its artifacts are not in
      the offline Gradle cache on the development Mac. Run it once with network access before a
      store build.
- [ ] Add a golden at-rest vault fixture alongside the existing export fixture before the first
      release (`FORMAT.md` §7).
- [ ] Round 1 behaviours no test pins down: that the temp file is flushed before the rename (a
      plain write-then-rename passes every test); two handles writing one path concurrently; the
      read-back compares the entry count, not the content. The export lock test is timing-based
      and could flake on a very loaded machine.
- [ ] Add to the manual gates: on the Release app binary,
      `nm -u … | grep -E '_(f?statv?fs|mach_absolute_time|socket|connect|getaddrinfo)$'` must be
      empty (checked by hand on 2026-12-11: only `_stat`/`_fstat` are imported, which the privacy
      manifest declares).
- [ ] Remove the stale duplicate fuzz crate at `core/uri/fuzz`.

### Store listing

- [x] *(done, `8beeab7`)* **(decided: iPhone only for 1.0)** The Xcode project builds for iPhone and iPad (`TARGETED_DEVICE_FAMILY =
      "1,2"`). Nothing was designed or tested for iPad, and App Store Connect will require iPad
      screenshots. Ship iPhone-only, or design and test the iPad layout.
- [x] **(done: renamed in the design, images regenerated)** The design's demo accounts use real company names (GitHub, AWS, Cloudflare,
      Paddle), so the store images in `docs/stores/` do too. Rename them in the Quar file and
      re-export, or keep them.
- [ ] The rest of the pre-submission list is in `docs/stores/README.md` (that folder is
      git-ignored: the store images and reviewer kit live on the owner's Mac only).

### Documents

- [x] `docs/Ferrum Authenticator PRD.docx` deleted (owner's decision, 2026-12-11): it did not
      carry that day's decisions (Android 11 minimum in D4; an export is sealed under its own
      key). `docs/Ferrum Authenticator PRD.md` is the only copy of the PRD.
