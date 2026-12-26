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
- [ ] Leave a picker open for more than two minutes with Auto-lock on Immediately: locked on
      return; under two minutes: not. (The grace is two minutes or the user's own auto-lock
      delay, whichever is longer — `0195326`.)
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
  owner's declaration). *Withdrawn by the owner on 2026-12-26: the key is removed, App Store
  Connect asks for each build, and France is left out at launch (`docs/STORES.md`).*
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

### Third review — the shells' evening changes (2026-12-11, `8e3b266..e2e3c63`)

Two independent `security-invariant-reviewer` passes, read-only, one per shell. Neither found an
invariant gate broken or a path that destroys a vault that can still be opened. Both found the
new "this vault can't be opened — erase?" verdict too easy to reach. In progress the same evening.

iOS (`8beeab7`, `eebb0a8`)

- [x] *(`aa4a08f`: passcode first, verdict re-read on every return and inside the eraser)* The unopenable verdict is decided before the no-passcode check and never re-read: with the
      device passcode switched off, the Lock screen may offer "Erase vault and start over" for a
      vault that setting a passcode again might recover. Passcode first; re-read the verdict on
      every return and before the confirmation; the eraser refuses with no passcode.
- [x] *(`aa4a08f`: a "start over" offer, only when the vault file is definitely absent and an unlock failed for a reason that is not the user's own)* No vault file but key material present (an erase-and-restore onto the same iPhone): if the
      Secure Enclave no longer honours the key, every unlock fails for ever with no way out, and
      reinstalling does not clear the Keychain. Offer "start over" there — nothing is stored.
- [x] *(`aa4a08f`)* A failed `unlock()` closes the session without going through `lock()`.
- [ ] **(device)** Run `SecretHolderTests` and `VaultLockWipeTests` under the address sanitizer
      (the 10-byte test cannot see a use-after-free without it); run the five device-only
      file-protection tests on the iPhone; export with the Release build under "Immediately";
      with a disposable vault, record what the Lock screen shows with the passcode off and on.
- [x] *(owner, 2026-12-11: keep the newest, as now)* A second `otpauth://` link opened while
      locked silently replaces a pending one, on both platforms. Confirm entry still shows what
      is being added before anything is saved.
- Notes: an erase removes every file whose name begins `vault.ferrumvault`, so a hand-made copy
  beside the vault goes too; a link arriving after a timed auto-lock has run out in the
  background is probably consumed and then dropped by the lock (fails closed).

Android (`b930551` … `e2e3c63`)

- [x] *(`f919f89`, `fc45fab`: present / absent / unknown readings, a fresh reading inside the eraser, re-read on foreground and by "Check again")* **Blocks a phone build.** `KEY_MISSING` is inferred from `KeyStore.containsAlias() == false`,
      which the platform also returns when the Keystore merely failed to answer; an unreadable
      prefs file reads as "no wrapped key"; the verdict is not re-read and the eraser trusts the
      remembered one — so a Keystore hiccup at launch could end in the user erasing an intact
      key. Needs a three-valued reading (present / absent / unknown), a fresh reading inside the
      eraser, and a re-check on return, as iOS has.
- [x] *(`f919f89`)* A wrapped key whose `commit()` failed stays in the in-memory prefs for the rest of the
      process, so setup with a full disk can end with a vault under a key that exists only in RAM.
- [x] *(`f919f89`, by reading the platform source only — recognised by the exact exception shape; never run on Android 11)* On Android 11 the removed-and-re-added screen lock still dead-ends: `getKey()` throws
      `UnrecoverableKeyException` wrapping the invalidation, which is treated as a generic
      failure. **No API 30 image has ever been run** — the minimum supported version is untested,
      and stays so: the owner decided on 2026-12-11 that emulator testing is on Android 16 only
      (the Samsung covers Android 13). The fix is by reading the platform source, with seam tests.
- [x] *(`f919f89`)* Tests that would not fail if the claim broke: "the unlock path never creates a key"; the
      erase guard against a stale verdict.
- [x] *(`f919f89`: key material first; a key mismatch has its own text)* Erase order (vault file first) leaves a worse interrupted state than iOS's (key first);
      one text serves all three reasons, and is untrue for a key mismatch.
- [x] *(owner, 2026-12-11: accepted — the offer stands, and the screen must say truthfully that
      the key no longer opens this vault or the file is damaged)* **(decision)** The core reports a damaged vault file and a wrong key alike as `Tampered`,
      so a bit-flipped file is offered for erase on both platforms, while this plan says a
      corrupt file is "try again" for ever. A damaged ciphertext can never be opened by any
      build, so the offer is right; the hazard is a future reader regression looking the same.
      Accept and document, or have the core tell the two apart?

Core (`6c7c7d7`, `13577f5`, `5300249`, `c4fd747`) — a third reviewer, with reproductions. No path
found that loses, corrupts or leaks the vault file; the atomic write, merge rules, concurrency,
cryptography and error texts were found sound. In progress the same evening.

- [x] *(`d90152c`: wiped in place, key bytes in one never-moved heap allocation, a test that observes the bytes)* **Blocks the push.** `lock()` leaves the vault key in the handle: `drop(guard.take())`
      moves the state out, so the wipe-on-drop cleans the moved copy and the 32 key bytes stay
      inside the mutex, never to be overwritten. Seeds (heap strings) are wiped. The tests that
      claimed otherwise infer the wipe from the drop. Needs an explicit in-place wipe, an audit of
      every move of an inline key, and a test that looks at the bytes.
- [x] *(`d90152c`: the merge is linear; the longest hold of the mutex is now one save of the vault, about 0.16 s at 5,000 accounts on this Mac)* A crafted import inside the limits (5,000 accounts, long shared secret and issuer) holds
      the vault mutex for seconds: the merge scans linearly per incoming entry. `lock()` waits on
      the same mutex, so the key outlives the shell's lock by that long. Make the merge linear.
- [x] *(`d90152c`)* The read-back before a save compares the number of entries, not their content.
- [x] *(`d90152c`)* An export gets no read-back; a `.ferrumvault` import adds entries without validating them
      (`digits` 0, `period` 0, a non-Base32 secret, an `updated_at` in the far future).
- [x] *(`d90152c`)* The Google migration importer decodes every record before it counts them (589 MiB of heap
      for a 7.6 MiB link; reachable only from the camera today).
- [x] *(owner, 2026-12-11: keep them, capped at 64 KiB per account; done `d90152c`, `FORMAT.md` §6 rule 7)* **(decision)** A `.ferrumvault` import keeps each entry's unknown fields (`FORMAT.md` §7).
      One imported account carrying megabytes of them bloats the device file, slows every save
      and makes the next backup fail until that account is deleted. Keep, cap per entry, or drop?
- [x] *(owner, 2026-12-11: refuse an unknown `schema`; done `d90152c`, `FORMAT.md` §3)* **(decision)** The payload's `schema` number is read unchecked and rewritten as 1, so no
      later version can use it to stop this reader. Refuse an unknown `schema`, as an unknown
      `version` is refused?
- Smaller: a skipped record's name can close its own quotes and imitate a second row; `FORMAT.md`
  does not mention that an Argon2id memory below 8 × lanes is refused; a device file with the
  same id live and tombstoned opens and saves the contradiction; several tests would not fail
  if their claim broke (the normalised-passphrase buffer, `sync_all`).

Both

- [ ] *(bindings regenerated in `d4326b8` and `60a9ce8`; open until the suites have run against libraries built from the final core)* Whatever is installed on a phone must be built from a commit where the generated bindings
      and the native library agree, with the cargo step really run: the Android results of
      `b930551` … `e2e3c63` were all taken against the library built at 14:44, three core commits
      old. The full instrumented suite has to be re-run against a freshly built library.

### Second pass of the third review (2026-12-11, late evening)

iOS, `eebb0a8..d4326b8`: the three findings are closed and no shell defect was found that should
keep the build off the phone. Checked and found sound: passcode-first, the re-reads, the "start
over" guards (the eraser alone is sufficient there), `lock()` as the only place the vault stops
being open, every await for late results, silence on `Locked`. Left for the owner or the phone:

- [ ] **(device)** The Lock screen still starts an unlock whenever it appears, including at
      resign-active under "Immediately", when no prompt can show. Failures are now classified by
      error domain and code; if iOS reports that moment in a shape not on the list, the user
      returns to "Ferrum couldn't open your vault. Try again.", and someone with no accounts yet
      also sees the "start over" offer after merely leaving the app. No data is at risk. Check:
      under "Immediately", leave from the code list and return; leave with the prompt up and
      return — one glance unlocks, no stray message.
- [ ] `refreshEntries`, `hasChangedSince` and `findDuplicate` use `try?`: correct while `Locked`
      is the only error the core can give there, silent if it ever gains another.
- [ ] A "key rejected" erase cannot be re-proved by the eraser's own reading (the facts look
      openable), so it rests on the session's proof and the file-identity check. A key that is
      present but permanently refused beside a vault file stays "try again"; the way out is
      delete, reinstall, start over.
- Note: the generated `lock()` is `try!`, so a panic inside the core's lock would crash the app
  (fails closed). The classification table is tested against Apple's documented codes, not
  against what a phone returns.

Android, `e2e3c63..60a9ce8`: nothing blocks the phone build; findings B, C and D are closed as far
as reading can show, and nothing added can reach an erase. All 30 UniFFI checksums in the packaged
library match the committed bindings. Every Android 11 claim rests on AOSP source and fakes.

- [x] *(`31165af`, `68d0aab`: an unlock, and an erase, wait for every ended session on that file to finish its wipe, across repositories; confirmed closed by the reviewer's third pass)* A new handle can open the vault while the old one is still saving: after a lock during a
      large import's merge-and-save, an unlock builds a new handle without waiting for the old
      session's wipe, reads the pre-import file, and its next save overwrites the import (or the
      reverse). Realistic only for the largest imports. An open must wait for the previous
      session's wipe. (In progress, with an upgrade rehearsal on the emulator.)
- [x] *(`a7dde3a` closes the interrupted first setup — a wrapped-key file that holds no key is a first run only where the vault file is positively absent; the corrupt-file-beside-a-vault dead end is left)* Dead ends of the new strictness, none of which can erase: an interrupted first setup
      leaves a partial wrapped-key file that reads "unknown" for ever, so setup refuses for ever
      (no vault at stake; in progress); a corrupt wrapped-key file beside a vault reads
      "couldn't check… try again" for ever with no erase offered (left: it needs a new route to
      the verdict and another review).
- [ ] `checkSeedHandling` is a tripwire, not a guarantee: `ui/FerrumApp.kt` handles the raw
      record through `.ffi` without being on its list, and `print(`, `Logger`,
      `onSaveInstanceState` and exception messages are not checked.
- [ ] The Android 11 invalidation test builds its exception from the same constant the code
      compares, so it cannot detect a different platform text; on Android 11 "Set a screen
      lock… then open Ferrum again" is shown over a key that is already lost.
- Still open from the first pass: a save-picker result after Activity re-creation returns
  silently and leaves an empty file.

Core, `d90152c`: **nothing blocks a push.** Every earlier finding is closed, checked by
reproduction — with an allocator that scans each heap block as it is freed, the key is not in the
handle before or after `lock()`, exactly one 32-byte block holds it before and none after, and no
block was freed still holding a key or a seed across open, add, code, save, import, lock, drop,
failed open and export; the linear merge agrees with the rules of §6 on 300,000 random cases and
takes 12 ms where it took 2.6 s; a vault filled from every importer fixture and edge value came
back whole from its own backup; a wrong `schema` cannot strand a vault and never reaches the erase
verdict. To settle **before the format freezes** (one more core batch):

- [ ] *(owner, 2026-12-11: limit them everywhere they can enter — issuer and account 255
      characters, a note 4,096, and — decided the same evening — a secret 1,024 Base32 characters
      (640 bytes); an over-limit imported account is skipped and reported. Core in
      progress; the shells' text fields get matching limits in their next round)* **(decision)** One import can still make the vault unexportable through a *known* field:
      `issuer`, `account` and `note` are not bounded (`FORMAT.md` §6), so one account with a
      6 MB note — from a `.ferrumvault` or, with no passphrase, an Aegis file — takes the device
      file past 8 MiB and `export_to_passphrase` then refuses. Bound text fields at every way in
      (import, add, edit), or accept it?
- [ ] An HOTP entry with no counter works on the device (a missing counter is 0) but is skipped
      by this build's own `.ferrumvault` import. Not reachable today (neither shell builds such a
      draft). Read a missing counter as 0, as rule 6 already reads a missing period as 30. More
      generally the export mirrors only rule 7, not rule 6's four checks, and a rejected entry
      reaches the screen in the same "skipped" count as a duplicate.
- [ ] `FORMAT.md` §3b (duplicate ids in a device file) says things the code does not do: an id
      three times with secrets s1, s2, s2 keeps both s2 entries; the same id and secret with
      different `digits` drops one; a re-identified entry can then merge with a later entry that
      really has that id. Not reachable from this writer. Make the code and the text agree.
- [ ] §6 rule 7's size is ambiguous for a repeated member name ("as it is in the imported file"
      against last-occurrence-wins in the code); 2,800 small numbers count as over 64 KiB because
      every number counts as 24 bytes; a later version's backup restored here loses a whole
      over-cap account rather than its extra fields. Confirm and word precisely.
- Notes: `chacha20` leaves the per-nonce XChaCha subkey on the dead stack after a seal or open
  (the key itself is not there) — add to the README's list; a skipped record's name can still
  imitate a second row with look-alike quote characters (U+02BA, U+05F4, U+3003, …); the lock
  test checks the known pointers and would not notice a second inline copy of the key added
  later; a `schema` of 2⁶⁴ or more is reported as 0; a future-dated backup re-imported counts as
  "updated" each time until its date passes.

### Third pass and the state at the end of the session (2026-12-12, 00:30)

**On the phones.** iPhone: Release build of `d90152c` (installed 22:45). Samsung: release build of
`46d42ba` (installed 00:27 over the afternoon's build, vault kept; rehearsed first on the Android
16 emulator from that exact build — ordinary Lock screen, accounts intact, changes persisted, the
old backup imported). Both carry the same core, `d90152c`. Suites on that code: core 450, iOS 559
(owner's Simulator run), Android 405. Pushed: everything up to `46d42ba`.

Android, `60a9ce8..46d42ba` (third pass): nothing blocks the install; the lost update is closed;
the interrupted-setup change adds no route to an erase.

- [ ] After "Finishing a save from before Ferrum locked…" the Lock screen goes straight to the
      prompt; if the user left the app during that wait the prompt is requested while the
      Activity is stopped, `androidx.biometric` drops it silently and the Lock screen stays
      disabled until rotation, Back or a force-stop. Rare (a save in flight at unlock plus
      leaving within the wait), no data at risk. Wait for `ON_RESUME` after the wait, as the
      first automatic attempt already does.
- Notes: if the core's `lock()` ever threw, the latch is released after `close()` while a call
  may still be inside the vault; a set-up user with zero accounts whose wrapped key the platform
  failed to read sees onboarding again (the key is still there and is unwrapped next time).

Core, the limits batch (third pass) — committed 2026-12-12 with the sentences below corrected:
issuer and account
≤ 255 characters, note ≤ 4,096, secret ≤ 1,024 (640 bytes), a character being one Unicode scalar
value of the string as stored; enforced at every way in, never on open or save; an HOTP entry
with no counter imports at 0; `FORMAT.md` §3b and rule 7 agree with the code; 473 tests, bindings
unchanged. The reviewer found every way in covered, nothing real refused, and:

- [ ] **(decided by the owner, 2026-12-12 — the core is built, the screen in both shells and in
      the design file is not)** Accounts kept with "Keep both" are lost
      when the vault's own backup is restored: an import matches each incoming entry against the
      ones it has just added, on secret, issuer and account only. A six-account vault with three
      such pairs came back "3 added, 3 skipped" — losing an 8-digit twin, an HOTP twin and a
      note. Predates the evening; it is in both phone builds. **The owner's decision: the import
      asks which one to keep.**
      1. *Only against the phone.* The app asks when an account in the file matches one already
         in the vault (same secret, issuer and account). Accounts of one imported file are never
         duplicates of each other: they all come in, so a backup with "Keep both" pairs restores
         as it was saved.
      2. *One list screen.* After the file is read, one screen lists the matching accounts with
         what differs; each has Keep the phone's / Use the file's / Keep both, and one control
         sets them all. Nothing changes until the user confirms.
      3. *Exact twins are skipped without asking.* When the two are identical in every setting
         (type, algorithm, digits, period, counter, note) the incoming one is skipped and counted,
         as today.
      Needs: `FORMAT.md` §6 rule 2 and a dated §10 entry, a two-step import in the core's
      interface (regenerated bindings), the screen in both shells and in the design file. The
      committed batch says truthfully what rule 2 does until then.
      - [x] *Core, 2026-12-12 (uncommitted, in the core engineer's worktree; not reviewed yet).*
            `FORMAT.md` §6 — the opening, rules 2, 3 and 5, the sentence in rule 6 — and a dated
            §10 entry. `vault::prepare_import` and `PreparedImport::apply` replace
            `merge_entries`: the first decides and changes nothing, the second carries it out
            with one answer for each question. Every `import_*` call returns `Imported {
            report }` or `NeedsChoices { import_id, conflicts, rest }` having changed nothing;
            `resolve_import(import_id, choices)` carries all of it out in one save or none of
            it, and `cancel_import(import_id)` drops it. The import that waits is held in the
            handle's state, wiped in place by `lock()`, by either of those two calls, by the
            start of another import and by any call that changes the vault. Bindings
            regenerated (33 checksums, was 30).
      - [x] *Core, 2026-12-12, second pass — one principle, chosen while implementing and the
            owner's to revise (`FORMAT.md` §10): **the import asks only when the file offers
            something the phone has not got, and "Use the file's" changes exactly what the
            screen shows as different.*** Built to the letter of the three decisions, the rule
            asked about every annotated account on each re-import of a format without notes,
            offered to wind HOTP counters back, and "Use the file's" replaced the whole entry
            — star, place in the list and all. Now one comparison (`vault::offered_by_the_file`)
            decides what is skipped, what is asked, what the question shows and what an answer
            changes: (1) a phone entry whose version the file itself holds is nobody's
            candidate; (2) a file that has no note does not differ in the note; (3) a counter
            that is behind is not a difference; (4) "Use the file's" is an edit of the phone's
            entry — it takes the settings shown, keeps its id, star, place, date, unknown
            fields, its note where the file has none, and never lowers a counter. The question
            carries the file's note only where it would be taken. 518 tests (was 473), among
            them the review's six accounts (six come back), a restore onto the phone the backup
            was made on, every importer asking the same way and asking nothing after its
            accounts have been annotated and used, an allocator that searches every freed heap
            block for the seeds, and a rule-by-rule model the import is held to on random
            cases; clippy clean.
      - [x] *Core, 2026-12-12, third pass — after the security review of the two passes above
            (no invariant broken; two hardenings and a list of false sentences).*
            `resolve_import` now uses the import up **by construction**: a guard ends it —
            wiped where it is — however the work is left, a panic included (tested with one
            injected just before the file is replaced). An `import_id` **starts at a random
            point in every run** (62 bits from the OS, through `crypto`): until then every run
            counted from 1, so answers kept across the death of the process could have been
            applied to the first import of the next one. Corrected in `FORMAT.md`, the README,
            the skill and the doc comments: what `apply` really checks (two counts and the
            `id` at each position it names — the caller guarantees the rest); rule 4's "the
            same file again asks nothing" with its conditions (a note rewritten or removed on
            the phone is asked about every time; a renamed account is added again); that a
            conflict record is **not** loggable (no seed, but names and a note); that a file
            holding two different accounts under one `id` loses the older without a row; and
            which sentences are the owner's decision and which the implementer's choice.
      - [x] *Core, 2026-12-12 — the owner's fourth decision: **the import asks about
            same-entry pairs too*** ("Full question as well"; `FORMAT.md` §10, second entry of
            that day). The old rule 1 — the copy changed later silently replaces the other,
            whole — is gone. An entry of the file with the `id` of one on the phone and the
            same secret is compared as any other pair, with the issuer and the account name
            added: nothing offered → skipped, whatever the dates; something offered → asked
            (unless the phone has that version elsewhere). "Use the file's" edits; "Keep both"
            adds the file's copy **under a new `id`**. With *another* secret it is another
            entry and never touches the one that has the `id`: no import can take a seed away.
            `updated_at` decides nothing between the phone and a file. **Interface:**
            `FfiConflictField` gains `Issuer` and `Account` (first in `differs`);
            `FfiImportForecast` loses `to_update`; `FfiImportConflict.issuer` / `.account` are
            the *file's* names (the phone's are on the listed entry). How it is built — as
            opposed to that it asks — was chosen while implementing and is the owner's to
            revise. 533 tests (was 518), clippy clean; bindings regenerated — 33 checksums, of
            which two moved, both from doc comments (`import_ferrumvault`, `resolve_import`).
            **The record and enum changes move no checksum**: a shell built against the older
            bindings would load this library and misread a forecast and the list of what
            differs — bindings and library must come from the same core commit.
      - [x] *(both shells, 2026-12-12/13 — built in three passes each, with a security review
            of each shell after the second and a confirmation pass after the third)* The
            "Choose which to keep" screen on design `s10`, and with it: a `.ferrumvault` import
            lists what it left out; a refused export names the accounts in the way; the Google
            callout says "could not be imported"; long names are held to one line in lists and
            titles; a failed save during an import says so; on Android every string that
            reaches the core goes through one boundary (`CoreBoundary.kt`), so a lone
            surrogate can no longer crash the app, and the build refuses any other way to the
            core. What the shell reviews found and what was done about it: an import could be
            left waiting in the core, seeds held, with nobody to answer it — on Android when
            Back was pressed while the file was still being read, on iOS when the choices
            screen was queued and never appeared; both now end the import in the core on every
            way out, and neither lets the user leave while a file is being read. Mac-side iOS
            suite 664 tests (was 489 before the round), Android emulator suite 535 (was 449).
            **Installed on both phones on 2026-12-13; its device checks are not done.** What the brief asked for, kept for the record: the list screen (one row for each of `conflicts` — titled by the
            account; under it **the rows `differs` names and no others**, each with the value
            from the phone and from the file, and `file_note` for the note; three choices and
            one control that sets them all), `resolve_import` / `cancel_import`, and what each
            of `Locked`, `NoImportWaiting` and `WrongNumberOfChoices` means on that screen.
            A shell must not compare `on_phone` with `in_file` itself: a counter in the file
            that is behind is in `in_file` and is not a difference. `differs` can now name
            `Issuer` and `Account`: the record's `issuer` / `account` are the **file's**, and
            the phone's own are on the entry in the list under `entry_id`. `rest` has
            `to_add` and `to_skip` only. **Never log a conflict record** — its names and its
            note are the user's data — and **never keep an `import_id`** across a restart or a
            restored screen. A panic in the core reaches the shell as UniFFI's own internal
            error, not as an `FfiVaultError`; the import is used up by then.
            **The shells do not compile
            against the new bindings until this is done:** every import result has `outcome`
            where it had `report`, and `import_ferrumvault` returns a record with rows. And the
            migration screen's "use an unsupported algorithm" is wrong for what `unsupported`
            counts (also a type or digit count this app does not support, no secret, a field
            over its limit): "could not be imported".
      - [x] The list screen in the Quar design file: artboard `s10` "10 Import choices" on
            `pg_app` (2026-12-12; version 59 put the column headers and the footer note in
            the secondary text colour — the first version's were about 3.3:1 in dark).
      - [x] *(told and answered, 2026-12-13: "accept as recorded" — decisions 5 to 8 of that day, below; the one change is a file that holds an `id` twice)* **(to tell the owner)** What was decided by the owner is four things: questions
            arise only against what the phone already has; one screen, nothing changes until
            confirmed; exact twins are skipped; and (the fourth) same-entry pairs are asked
            about too. **Everything below was chosen while building those, is written down in
            `FORMAT.md` §10, and is the owner's to change.**
            *The principle:* the app asks only when the file offers something the phone does
            not have, and "Use the file's" changes exactly what the screen shows — nothing
            else. Its four parts:
            1. If the file holds an account exactly as the phone has it *and* a second version
               of it, the second comes in without a question (it is the file's other account
               of that name).
            2. A file that has no note for an account is not "different in the note".
            3. A counter in the file that is behind the phone's is not a difference.
            4. "Use the file's" edits the phone's entry — it keeps its star, its place, its
               date and its `id` — instead of replacing it.

            *Where that departs from the letter of the decisions, visibly:* an account that
            differs only by having no note, or by a counter that is behind, is skipped without
            a question although it is not "identical" (decision 3); and an account that
            matches and differs is **not listed** when the file also holds the phone's own
            version — phone has X with 6 digits, file has X with 6 and X with 8: no question,
            "1 added, 1 skipped", the phone then has X twice (decision 2).
            *The smaller choices, §10 items 5–13 of the first entry, each in a line:*
            5. If the backup holds the phone's own entry (same `id`) and a second entry of
               that account, the second is the backup's other account and comes in without a
               question — otherwise "Keep both" pairs would restore on a new phone and not on
               the phone the backup was made on.
            6. Settings are compared as the app reads them: a missing period is 30 seconds, a
               missing counter is 0.
            7. If the phone has an account several times, the question is about the first of
               them the file does not itself hold; and one of them that already has everything
               the file's entry has settles it without a question.
            8. "Use the file's" changes only settings that were shown, down to how they are
               written in the file.
            9. "Use the file's" chosen for two entries of one file against the same phone
               entry edits it once and adds the second beside it.
            10. "The file holds the phone's version" also counts an entry the file holds under
                the phone entry's own `id`.
            11. A file that holds one `id` twice is read as holding only the newer entry of
                that `id`. **An account can be lost from such a file without a question or a
                row** if the two were different accounts; no file this app writes has an `id`
                twice.
            12. An entry changed by an answer is dated at the moment the answer is carried
                out, not the moment the file was read.
            13. An entry of a `.ferrumvault` file that is left out as unusable is never asked
                about and plays no part in any of the above.

            *For same-entry pairs (the fourth decision), also chosen while building:* a copy
            with **another secret** under the phone entry's `id` is treated as another
            account and can never replace or edit the phone's; the **issuer and account name**
            are compared too (only where the file has one); a copy that offers nothing is
            skipped **whatever the dates say**; "Keep both" gives the file's copy a **new
            `id`**; and a pair is not asked about if the phone already has the file's version
            elsewhere (so that importing the same file again after "Keep both" asks nothing).
            *What a person will notice* — in `FORMAT.md` §10: an old backup restored onto the
            phone it was made on now asks about every account renamed, or whose note was
            rewritten or removed, since; a star, the place in the list and the dates never
            come across to an account the phone already has; of the review's two-phone
            example only one direction asks (the other has nothing to offer). And one that
            may not be wanted: "Keep the phone's" can leave two entries alike when the file
            holds the phone's entry by `id` with other settings *and* a second entry that is
            what the phone's is now.
            **The PRD's merge rule 1 still says "newer `updated_at` wins"** for an entry
            matched by `id`. The format and the code no longer do; the PRD was not edited.
            `CLAUDE.md`'s summary of the merge rules said the same and was rewritten on
            2026-12-12 to point at `FORMAT.md` §6 and say the PRD's list is out of date on
            this; S2's kickoff prompt in `docs/SPRINTPLAN.md` still says it, and is history.
            **Rule 4's limit:** the same file from another app asks again, every time, about
            an account whose note in the file was rewritten or removed on the phone, until
            "Use the file's" or "Keep both" is chosen; and an account renamed on the phone is
            added again.
            *Found by the second security review (2026-12-12), and also the owner's to know:*
            - **A declined version can come in at the next import of the same file.** The
              phone has alice with 6 digits; a file holds alice with 8 digits and with 7; the
              answers are "Use the file's" for the first and "Keep the phone's" for the
              second. Import the same file again and the 7-digit one is added without a
              question: the phone's entry is by then a version the file itself holds, so the
              other is "the file's other account of that name". Nothing is lost; an entry is
              added. Follows from part 1 of the principle; `FORMAT.md` §6 rule 4 says so now.
            - **Removals are not carried.** A note or issuer removed on the other phone is
              not asked about and not taken; the phone keeps the old text.
            - **The screens start with "This phone" chosen on every card.** That came with
              the design (`s10`), not with a decision.
            - **The backup reminder stays quiet after an import from a Ferrum backup adds
              accounts** — see the open item below.
      - [x] *(decided 2026-12-13: the shells remember the import — decision 2 of that day, below; built in both, `dd948fb` and `18a04cc`)* *(2026-12-12 — second review, finding 3; partly older than this change)*
            `has_changed_since` goes by the entries' own dates, and an account an import adds
            from a `.ferrumvault` file keeps the file's dates (also under a new `id`, "Keep
            both"). The phone's last backup then lacks the account and the reminder says
            nothing. The account is in the file that was imported. Options: stamp an added
            entry with the time of the import, as rule 3 does for a restored one (cheap, but
            it gives old content a new date, which a later sync by date would trust); or let
            the shells remember "an import changed the vault at T" beside their "last export
            at T". Not decided.
      - [x] *(done 2026-12-12, comments only; bindings regenerated — two checksums moved, `import_ferrumvault` and `has_changed_since`, both from doc comments — second review)* The exported
            doc comment on `FfiImportConflict.issuer` says that where `differs` names neither
            name "these are the phone's names too". False: the file's names can be blank for a
            named phone entry (a blank name in the file is not a difference). Both shells
            already title a card from the phone's entry by `entry_id`. Same claim in
            `describe` and twice in `vault/src/lib.rs`. With it: "`updated_at` decides merge
            precedence" in `vault/src/lib.rs` and the skill; `import_ferrumvault`'s "an entry
            deleted here and in the file is restored" and "asked about if it does" without
            their conditions; `KeepBoth`'s "under a new `id`" (also for a file entry whose `id`
            is live here with another secret); "a new `id` is not the `id` of any entry of the
            file" in two comments and the skill (not so for entries left out by rules 6 and 7);
            `has_changed_since`'s "added … by an import"; and the "both decided by the owner …
            so" paragraph in `vault/src/lib.rs` and the skill. `FORMAT.md` is corrected.
- [ ] *(decided 2026-12-13: a fixed sentence, the vault stays open, the panic's text never read or logged — decision 1 of that day, below; open until both shells are built)* **(decision)** *(both shells, 2026-12-12 — the two shell reviews of the choices screen)*
      **What a crash inside the core looks like.** A Rust panic reaches a shell as the
      binding's own error, not as an `FfiVaultError`. On the import paths both apps now end
      the import and say "This import was interrupted. Import the file again." (a resolve)
      or the screen's general failure sentence (a first call), never reading the panic's
      text. Everywhere else it is whatever each call site happens to do. **Android, outside
      the imports:** add, edit, delete, favourite, show QR, reorder, next HOTP code, both
      exports, the export-blocker lookup, the codes on the list and on Entry detail, scan,
      link and manual entry all close the app (only `FfiVaultException` / `FfiParseException`
      is caught); unlock says "Unlock failed. Try again."; onboarding says "Couldn't set up
      the app lock. Try again."; lock always completes. iOS was not surveyed outside the
      imports. No such panic is known. One rule for every vault call, in both apps, is
      wanted: a fixed sentence, or lock the vault, or let the app close; and whether the
      panic's text may reach the system log.
- [ ] *(looked at, 2026-12-13 — decisions 3, 9 and 10 of that day, below: a link is held on both, a pasted list is emptied at the start on both, the two-second rescan stays; open until iOS holds the link and Android empties the list)* **(for the owner to look at)** *(2026-12-12)* Three behaviours of the choices flow
      were chosen by the engineers and differ or may surprise: a link from another app that
      arrives while the questions are up is **held until they are done on Android** and
      **opens over them on iOS, dropping the import** ("This import was interrupted"); a
      Google code whose questions were backed out of can be scanned again once it has been
      out of view for two seconds; and on iOS a pasted list is wiped from its field as soon
      as the import is started, so backing out of the questions leaves the field empty.
- [x] *(looked at, 2026-12-13: left as built — decision 4 of that day, below)* **(for the owner to look at)** *(both shells, 2026-12-13)* On the choices screen a note
      or a long name is shown to three lines (to a screen reader: 120 characters on iOS), and
      there is no way to read the rest there. "The file" replaces the phone's note with the
      file's, so a long note is chosen between without having been read in full; "Keep
      both" is the safe answer. A row that opens to its whole text on a tap would close it.
- [ ] *(Android, found 2026-12-13)* A file from another app with more than 5,000 accounts is
      refused by the core, and the shell says "This isn't a valid Aegis export file." — untrue
      of a valid file that is too big. It wants the sentence the size limit has.
- [ ] *(iOS, measured 2026-12-13; not a fault today)* Every import but the Ferrum backup
      makes its first core call on the main actor, by the session's rule that everything but
      three calls has returned before a lock can begin: about 0.2 s for 5,000 lines in a
      release build (2.5 s in Debug). And while a resolve saves, the code list's one-second
      ticker waits for the core's mutex on the main actor: about 0.15 s for 5,000 answers in
      release (1.9 s in Debug). A dropped frame or two on a phone; moving the five importers
      off the main actor is a wider change (five async session calls, about sixty test call
      sites) and has not been asked for.
- [ ] *(iOS, older than this round)* `project.pbxproj` has dangling `NextCodePreview`
      entries (six lines). Harmless to the build; remove them.
- [ ] *(both shells, found 2026-12-12 while building the choices screen; older than it)* When
      a **save** fails in any flow other than an import — add, edit, delete, favourite,
      reorder, next HOTP code — the message is the one for a file that could not be *read*
      (iOS "Ferrum couldn't read that file.", Android "This file couldn't be read."): both
      mappers have one sentence for `Io`. The import flows now say "Ferrum couldn't save your
      vault. Nothing was imported."; the others want a sentence of the same kind.
- [x] *(core, 2026-12-12, with the interface change above; the shells still to use it)* An
      over-limit secret already on a device blocks every encrypted export and nothing names
      the account (`FfiEntry` carries no secret). Not creatable by this build.
      `entries_blocking_export()` now returns the `id` of every account in the way and each
      reason (issuer, account name, note or secret over its limit; more than 64 KiB of
      unrecognised data), from the same test of each entry as the refusal itself.
- [x] Notes, corrected in `FORMAT.md` before the commit: "an absent member and a present one are
      different" is true for `period` and `counter` only; one doubled sentence; `add_entry`
      stores a hand-built draft's secret as passed.
- [x] *(both shells, 2026-12-12: `3ca7946` iOS, `c3a6028` Android)* Both shells need field limits that keep the core's refusal unreachable while typing
      (UTF-16 units ≤ the limit is always inside; Swift's `String.count` is not; a secret field
      allows at most 1,024 characters that are neither whitespace nor `=`), and a truthful
      message where the core does refuse (today a too-long name on Android reads "This isn't a
      valid Ferrum vault file").
- [ ] **Backups made before this build probably contain the secrets of deleted accounts** (the
      old writer exported tombstones whole: the rehearsal's old backup of two accounts was
      1,507 bytes, the new one 1,135). Re-export from each phone and delete the older files —
      on the Mac and the two copies in the Samsung's Downloads.

### State on 2026-12-13 — the import that asks: built, reviewed, pushed, and installed on both phones

**Pushed** at the owner's request: `origin/main` = `39f0360`.

**On the phones** — installed on 2026-12-13 at the owner's request, both built from `39f0360`
with a clean tree, each over the app already there, so the vault is kept:

- **iPhone:** Release configuration, installed about 11:39 and started. **The owner confirmed it
  works as expected.** That is not the device checklist below, which is still open. The
  personal-team profile expires 2026-12-17.
- **Samsung:** release APK (arm64 only, signed with the Android debug key), `adb install -r` at
  12:50:31. First-install time unchanged (2026-12-11 09:44:32); the installed file's sha256 is
  the built one's (`dea9e477…`); started once, process alive, no fatal exception in the log.
  **The owner confirmed it works as expected** after unlocking (the core library loaded at
  that first unlock, 13:11, in the process started at the install; no fatal exception and no
  library error in the log since). As on the iPhone, that is not the device checklist below.

What was checked before installing over the owner's vaults:

- The core compiled into each app against that app's bindings, by disassembling the three
  checksum functions that moved in this round (`has_changed_since` 25918, `import_ferrumvault`
  55946, `resolve_import` 5159): both match. This was not a formality — the first iOS Release
  build had linked a library from before the last bindings change (a malformed build loop in
  the orchestrating session's script built nothing and said little) and would have refused to
  start. **Check the libraries' dates, or the checksums, before every install.**
- The upgrade, rehearsed on the emulator from the debug build of the code the Samsung carried
  (`68d0aab`, whose code is `46d42ba`'s) to the debug build of `39f0360`: ordinary Lock screen,
  no onboarding, the vault file byte-identical across the install, every account with its
  name, note, star, order and HOTP counter; changes made after the upgrade survive a lock and a
  force-stop; the old build's backup imported into the upgraded vault asks exactly the two
  questions §6 calls for, backing out leaves the file byte-identical, the answers do what they
  say, and a fresh backup imported straight back asks nothing. Not shown by a rehearsal: the
  release packaging itself, the Samsung's key store and fingerprint, Android 13.

Seen in that rehearsal and not looked into:

- [x] An import that adds, changes and restores nothing still rewrites the vault file.
      *(Fixed in `3459713`: it writes nothing now. What opening the vault changed in memory
      then waits for the next real save — see "Found while building and reviewing" below.)*
- [x] Android: cancelling the system unlock prompt left "Unlock failed. Try again." on the Lock
      screen. Not compared with the build before, so it may be old behaviour; a cancel is not a
      failure and should not read as one. *(It was old: the build before did the same. Fixed in
      `18a04cc`: a dismissal — the system's "user cancelled" or
      "negative button" — reads "Locked"; every other ending keeps the failure sentence. On the
      emulator, Back and leaving the app with the prompt up both read "Locked".)*

**In the tree:** the field limits (`a258989`, `3ca7946`, `c3a6028`) and the import that asks
(core, bindings, both shells; see the items above). Suites on the final tree, run by the
orchestrating session and not only by the engineers: core 533 (`cargo test --workspace`; clippy
clean), Android 542 on the Android 16 emulator, iOS 683 on the Mac-side route (non-UIKit sources
and tests against the real core) with `build-for-testing` succeeding for the Simulator. **The
iOS Simulator suite** — the only run of the UIKit, Keychain and layout tests — was run by the
owner on 2026-12-13: 789 tests, 7 skipped, **1 failure, in a test and not in the app**
(`LongNameLayoutTests` took "Demo Cloud Ltd" for a one-line name; in the app's font on iOS it
takes two lines of the file's column, as a name may). The test was corrected and the owner
re-ran that class on the Simulator: 10 tests, 0 failures. The whole suite was not run again
after that one-file change.

**Reviews:** the core twice (after the first build of the rule, and after the same-entry
rewrite); each shell twice (after its build, and after its fixes). Each pass found something and
each finding is fixed or recorded above. **The last small round of fixes on each shell (the
Android abandonable file read and link holding; the iOS scanner's "Done", leaving by identity,
and the sheet lock) was read by the orchestrating session but not by an independent reviewer.**

- [ ] **(device)** iPhone (the build is on it since 2026-12-13): the choices screen against `s10` in
      light and dark and at the largest text size; a backup imported after a rename, after a
      note was rewritten, after only adding a note or using a counter-based account (no
      question); each of the three answers; the same file again; lock while the questions are
      up; a link opened over them; Back during a long pasted-list import that then asks; the
      Settings sheet refusing a swipe while a backup's spinner shows; "Done" on each of the six
      result screens; a few hundred cards; VoiceOver on a card; a 255-character name in the
      code list, the Entry detail title and a row.
- [ ] **(device)** Samsung (the build is on it since 2026-12-13, and the vault opens): the
      same list in Android's terms, plus TalkBack on a card; a link
      tapped in another app while the questions are up (it waits) and while a file is being
      read (it opens, nothing is imported); a file picked from a cloud provider with no
      connection (Back must work); and the malformed-link crash fix (a link with a broken
      character from another app shows "Couldn't add this account").
- [ ] The fuzz gate has to run on this code (`import_roundtrip` changed).

### Decisions taken by the owner on 2026-12-13

The open decisions were put to the owner one at a time, each with its options. The answer is in
bold; the options not taken are named so that nobody re-argues them by accident. **Committed on
2026-12-13, not pushed and not on a phone:** the core `3459713`, iOS `dd948fb`, Android
`18a04cc`. Suites on that tree, run by the orchestrating session after the last change: core
554 (clippy clean); iOS Mac-side 758 (9 skipped, they need the Simulator) and
`build-for-testing`; Android 602 on the Android 16 emulator with the library rebuilt from
`3459713`. An independent review of the core's copy-then-save change and the lock guard was
still running at the commit; it found nothing blocking, and with the independent reviews of both
shells' last changes it led to a follow-up the same evening (a waiting import let go of however
its wipe is left; a test that the replaced vault is let go of; "No accounts yet" only on the
latest read; iOS Export while the list is unread), reviewed twice more and **committed: the
core with the bindings `91207e8`, Android `b6ee7fe`, iOS `a0b9684`; pushed on 2026-12-13.**
Suites on the follow-up's tree: core 560 (clippy clean); iOS Mac-side 764 (9 skipped) and
`build-for-testing`, run again after the last one-line fix; Android 605 on the emulator with
the library rebuilt from that core. **The owner's Simulator run of that tree (iPhone 17 Pro,
iOS 26.5): 870 tests, 7 skipped, 3 failures, all in `PastedListEditorTests`** (from `dd948fb`,
never run in the Simulator before) — the item "after a pasted list is wiped" below. Fixed in
`a0b9684`; the owner's run of that: **870 tests, 7 skipped, 0 failures**. Nothing of it is on a
phone. Ticked items name the commit.

1. **A crash inside the core, outside the imports: say so, and stay open.** Every call into the
   vault, in both apps, catches the binding's own error, shows one fixed sentence where it
   happened, and leaves the vault unlocked. (Not taken: lock the vault and say so; let the app
   close.) The core already recovers a poisoned mutex, so the handle answers the next call.
   Not asked, and kept as on the import paths: a shell never reads, shows or logs the panic's
   text. One sentence, the same words in both apps.
   - [x] Android *(`18a04cc`; every handle method by reflection, the
         empty list and Entry detail say the sentence instead of an empty state)*
   - [x] iOS *(`dd948fb`; `lock()` and the passphrase meter cannot be caught from Swift, see
         below; the core's guarantee for a broken-off change is in `3459713`)*
2. **The backup reminder after an import: the apps remember the import.** Each shell records
   "an import changed the vault at T" beside "last export at T", and the reminder speaks when
   either the core's `has_changed_since` or that says so. (Not taken: the core stamps added
   accounts with the time of the import; leave the reminder quiet.) No change to the core or
   the format: an added account keeps the file's dates.
   - [x] Android *(`18a04cc`)*
   - [x] iOS *(`dd948fb`; erase now forgets the last-export time and the dismissal too)*
3. **A link that arrives while the questions are up is held until they are done, in both apps.**
   iOS changes; Android already does. (Not taken: both drop the import; leave the difference.)
   - [x] iOS *(`dd948fb`, by Android's rule: also while an import call is in the core and while
         its result is on screen, and while anything covers the code list)*
4. **A long note on the choices screen: left as built** — three lines, and "Keep both" is the
   safe answer for a note that cannot be read in full. (Not taken: a row that opens on a tap;
   always in full.) Closed.
5. **A card starts with "This phone" chosen: kept**, and now the owner's decision instead of
   the design's. (Not taken: no default, with Import disabled until every card is answered;
   "Keep both" as the default.) Closed.
6. **A file that holds one `id` twice: both come in when their secrets differ**, the second
   under a new `id`; with the same secret the newer one stands. (Not taken: refuse the file;
   leave only the newer.) A core change and a dated `FORMAT.md` §10 entry.
   - [x] core, `FORMAT.md`, the vault-format skill *(`3459713`; no secret of a file can be
         lost; the choices made while implementing it are listed in the §10 entry)*
7. **Removals are not carried: kept.** A note or issuer removed on the other phone is not asked
   about and not taken. (Not taken: ask, for Ferrum backups only.) Closed.
8. **The other details of the import rule that were chosen while building it** (`FORMAT.md`
   §10, the two entries of 2026-12-12; the "(to tell the owner)" list above, including that a
   declined version can come in at a second import of the same file): **accepted as
   recorded.** (Not taken: walk through each; leave open.)
   - [x] `FORMAT.md` says so *(`3459713`; the entry states the reading taken — all 22
         numbered choices and the principle of the two 2026-12-12 entries, except how a file
         holding an `id` twice is read — so the owner can narrow it)*
9. **A pasted list is emptied as soon as the import starts, in both apps.** Android changes;
   iOS already does. (Not taken: keep the text until the import is done; leave the difference.)
   - [x] Android *(`18a04cc`; the field is also a new one after each
         wipe, so undo cannot bring the list back)*
10. **A backed-out Google code can be scanned again after two seconds out of view: kept.**
    Closed.
11. **The PRD's merge rules are brought up to date.**
    - [x] *(2026-12-13)* `docs/Ferrum Authenticator PRD.md`: the merge-rule list, the
          `updated_at` row of the Entry table and FR-IM-1 now say what `FORMAT.md` §6 says, with
          the dates the rule changed.
12. **The CXF export names `authenticator.ferrumsec.com`** as the exporting app, not
    `ferrum-authenticator.app`. (Not taken: keep it; `ferrumsec.com`.)
    - [x] core *(`3459713`; files written with the old name still import)*
13. **The iOS importers stay on the main actor** for their first core call. Not a fault today;
    the wide change is not wanted. Closed.
14. **Build all of it now, with the small fixes that needed no decision:** a truthful sentence
    when a save fails outside an import (both shells); a truthful sentence for a file with more
    than 5,000 accounts (Android); the crates' licence metadata set to MIT (the PRD's D5); the
    dangling `NextCodePreview` entries (iOS); and the two things seen in the upgrade rehearsal
    (an import that changes nothing rewrites the file; a cancelled unlock prompt on Android
    reads as a failure). Nothing is committed or installed until the owner says.

#### Found while building and reviewing those decisions, and not closed by them

From the independent reviews of the core change and of the Android change (2026-12-13). What
the reviews found and the round fixed is not listed here; this is what stays open.

- [x] **Both apps: "No accounts yet" can still show over a vault that has accounts** — after a
      read has answered "none" (a new or restored phone), the user adds or imports the first
      accounts, the save goes through, and the read after it is broken off: the list keeps the
      empty answer and draws the empty state under "N added". The empty state must need the
      *latest* read to have answered empty. (iOS second review, finding 1; Android stated the
      same behaviour as a consequence of its rule.) *(Android `b6ee7fe`, iOS `a0b9684`.)* Both apps draw the empty state only
      when the latest read answered empty; iOS also reads the list again at once after a change
      the core breaks off (`changing` in `VaultSession.swift`), which closes the second it could
      still be seen. Android's code list is composed anew after every add or import, so it never
      held an empty answer across one.
- [x] **iOS: while the list is unread, Export is switched off and counts "0 accounts"**
      (`Export/ExportView.swift`, `Export/PlainTextExportView.swift` read `session.entries`).
      With the list failing to read, export is the one way to get the accounts out. *(`a0b9684`.)*
      Offered while unread, with a line that names no number (Android's words); off only when
      the latest read said the vault is empty. The count keeps the phone's number format.
- [x] iOS comments and type documentation that still say "nothing was imported / added" for an
      ending that also covers a broken-off call, or describe the core's old rollback
      (`Import/ImportChoices.swift` `.failed`, `ConfirmEntry/ConfirmEntrySave.swift`
      `.notAdded`, `Import/MigrationScan.swift`, `Vault/VaultSession.swift` near the import
      funnel, `Vault/VaultFailureMessage.swift`); Android's import comments the same
      (`ImportChoices.kt`, `ui/ImportGoogleAuthScreen.kt`). Not user-facing. *(Android `b6ee7fe`, iOS
      `a0b9684`.)*
- [ ] **(device)** iPhone: a link waiting while a file picker is up for a CXF, Aegis/2FAS/Proton
      or Ente import — whether SwiftUI lowers the picker before or in the same turn as it hands
      over the file. In the bad order Confirm entry opens over the import and its result is
      never read (nothing is lost or ended).
- [ ] **(device)** iPhone: a link arriving while "Delete this account?" is up (auto-lock not
      "Immediately"): Confirm entry is pushed above Entry detail, and answering Delete may pop
      Confirm entry instead of Entry detail (`EntryDetailView` pops by count). Older code.
- [x] iOS: the source-reading test that keeps every core call behind the one rule misses some
      spellings (a rebinding of the handle inside the session, an error interpolated under a
      name bound by `as?`/`as NSError`, a declared error's text payload, writes to standard
      error). A guard against a mistake, as on Android. *(`a0b9684`.)* It now also follows an error's
      other names, refuses a declared error's text used other than compared, writes to the
      standard streams, and crash calls with a message that is not a literal. What it still
      misses is in its header and in the next item.
- [ ] iOS: the source-reading test, after the follow-up, still passes an error's text used inside
      an interpolation that does not start with its name (`"\(String(detail))"`), a text bound by
      `catch let T.Case(x)`, `elementsEqual` with a predicate closure or any receiver, and
      `Swift.fatalError(x)` (second review of the follow-up). None of these is in the app; the
      first two are the plausible slips. Fix the patterns or list them in the header.
- [ ] Core: what each importer other than the plain list lets go of while it parses, and what
      `import_ferrumvault`'s decryption lets go of, are not counted by a test (the count pins the
      path every importer shares). No test can break `vault`'s own wipe off partway through;
      that point was replayed once by hand.
- [ ] Core: a `cargo test` (or any build with `--all-targets`) in `core/` builds `ffi`'s library
      with the test-only drop counter, at the path the apps' libraries are taken from. Build an
      app's library only with the commands in `core/README.md` ("Building and testing"), which
      never include it; the counter is harmless if shipped (a per-thread count, no secret).
- [x] **iOS: after a pasted list is wiped, the field that was typed into is still in the window.**
      The first Simulator run of `PastedListEditorTests` (from `dd948fb`, owner's run of
      2026-12-13 evening, iPhone 17 Pro / iOS 26.5) failed: after `wipe()` the old `UITextView`
      is still on screen, no longer bound, and `.id(pasted.wipes)` on SwiftUI's `TextEditor` did
      not take it out. Whether an undo (shake, Cmd-Z) can bring the wiped list back is not yet
      known. Being fixed: the app's own text view with an undo history of its own, cleared on
      every wipe, and a test that undoes everything reachable and checks nothing comes back.
      The Mac-side host passes; only the Simulator or the iPhone can show this. *(`a0b9684`; the
      owner's Simulator run of it: 870 tests, 0 failures. After the wipe the typed-into field is
      out of the window and empty, and nothing anywhere can undo.)*
- [ ] **(device)** iPhone: paste a list of links into the import field (from the edit menu, as a
      user would), import it, then shake to undo and press Cmd-Z on a keyboard: nothing of the
      list may come back. The Simulator test types its text programmatically, which created no
      undo history at all ("before the wipe … canUndo=false"), so it cannot show that a real
      history is cleared.
- [ ] **(device)** iPhone: after a change the core breaks off, the list read again at once is what
      the code list shows on going back; the Export count in the phone's own number format.
- [ ] Before any install: the device libraries (`core/target/aarch64-apple-ios/…`, and
      Android's arm64 library) must be rebuilt from `91207e8` or later; the
      bindings moved eleven checksums in `3459713` and three of them again in the follow-up
      (`import_ferrumvault`, `lock`, `resolve_import`).

- [ ] **(to tell the owner)** "With the same secret the newer one stands" still passes over
      something a file holds: two entries under one `id` with one secret and *other names*
      (GitHub/alice dated 5, AWS/root dated 9) come in as one, the newer, "1 added, 1 skipped",
      with no row and no question; and an older copy's note is never offered. No secret is lost
      by it and no file this app writes has an `id` twice. It is the letter of the decision;
      `FORMAT.md` §10 (2026-12-13) says so.
- [ ] **(to tell the owner)** "Accept as recorded" is written in `FORMAT.md` as covering all 22
      numbered choices and the one principle of the two 2026-12-12 entries; the question said
      "about a dozen smaller details". The entry says that this is the reading taken.
- [ ] **(decision)** The import's own sentence when the core breaks the call off, "Ferrum
      couldn't finish this import. Nothing was imported.", states an outcome the core did not
      report (it is true unless the crash came after the file was replaced). The general
      sentence promises nothing. Unchanged in this round. Since the follow-up, iOS reads the
      list at once after such a crash, so accounts that did come in now show straight away under
      "Nothing was imported." (before, up to a second later).
- [ ] **(decision)** Android onboarding: a dismissed set-up prompt still reads "Couldn't set up
      the app lock. Try again." — the same thing the Lock screen no longer says.
- [ ] **(decision)** A reminder dismissed in the last 30 days stays hidden after an import that
      changed the vault, as it does after adding an account by hand.
- [ ] **(decision, with consequence C of decision 9)** After a pasted list is imported with bad
      lines, the result names them by line number and the text is no longer there to correct;
      it has to be pasted again (both apps). **The two apps still differ in one corner:** when
      the core refuses a list or its save fails, iOS keeps the text in the field (it wipes when
      the core has taken the list — imported, or asking) and Android has already emptied it
      (it empties at the tap, and puts the text back only if the import never started).
- [ ] **(decision)** iOS cannot catch a crash in two calls, because the binding generates them
      without an error to throw: `lock()` and the passphrase-strength meter on the Export
      screen. A crash there ends the app. For `lock()` that is the safe outcome (nothing stays
      open). Making the meter catchable needs the core to declare an error on it — a change to
      the interface, for both apps. The binding's own plumbing (cloning and freeing the handle,
      allocating and releasing a buffer, on every call) is generated the same way and cannot be
      changed. Where such a crash happens, the operating system's crash report records the
      panic's text; the shell never sees it.
- [ ] **(to tell the owner)** Nothing on either app shows that a link is waiting while an
      import is in progress; it opens when the import's screens are left. A second link takes
      the first one's place.
- [ ] **(decision)** Scanning several Google Authenticator codes: when a later code is refused,
      its sentence ends "nothing was imported" directly under the totals of the earlier codes,
      which were imported. True of that code, misleading on that screen.
- [x] iOS: a `cancel_import` that the core breaks off is silent and not tried again; the core
      may then hold the file's entries until the next import, the next change, or the lock.
      Android ends the import the same way. Only a lock would close it for certain. *(Closed in
      the core by `91207e8`: every ending lets go of the import however its wipe is left, so
      a broken-off cancel ends it too.)*
- [ ] **(to tell the owner)** iOS: a reorder that cannot be saved used to snap back silently;
      it now shows its sentence in a plain system alert, which is not in the design file.
- [ ] **(device)** Samsung and Android 11: leaving the app with the unlock prompt up. Only the
      system's "user cancelled" and "negative button" count as a dismissal; where a phone
      reports leaving as a plain cancel, "Unlock failed. Try again." still shows.
- [ ] New `id`s given by an import are counted on from the file's and the vault's ids, not
      random, and which one an entry gets can depend on earlier answers. Two phones importing
      one file with different answers can give one account two ids, or one id to two accounts.
      Nothing in v1; to be settled before `id` becomes a sync key (phase 3).
- [ ] A `.ferrumvault` file made elsewhere that spells a seed in lower case is stored as
      spelled, and "the same secret" compares the stored text: the vault's copy in the
      canonical spelling and the file's in lower case are two accounts ("1 added", no
      question), and one seed is then on two entries. Older than this round. Reading such a
      file into the canonical spelling would be a format decision.
- [ ] An import that changes nothing no longer writes the file, so what opening the vault
      changed in memory (expired deletion markers dropped, a repeated `id` settled, an
      old-shape deletion marker reduced) waits for the next real save. Weighed against I2 by
      the reviewer and found acceptable: only pre-release builds wrote the old shape, and
      nothing of it leaves the device.
- [ ] Android: the native handle is freed by the garbage collector's cleaner, outside the one
      rule for broken-off calls; on Android 11 and 12 JNA's cleaner would log what a panicking
      drop throws. Needs a panic in a destructor. Said accurately in the build rule and the
      README; not fixed.
- [ ] Rust's default panic hook writes the panic's message and place to standard error before
      a shell sees anything. Where that goes on each platform in a release build has not been
      established; a silent hook in release builds would close it at the source.
- [ ] No test drives a Compose screen (there is no Compose test dependency): that the pasted
      field is emptied, what the Lock screen says after a dismissal, and the last step of each
      broken-off sentence reaching the screen are verified by reading and by live checks on
      the emulator only.
- [ ] The fuzz corpus is git-ignored (zero tracked files) while the `otp-rfc-conformance`
      skill expects a committed one.
- [ ] A failure inside the core's own sealing during an import that asks nothing (three fixed
      texts of `seal_vault`, such as "failed to serialize payload") reaches the shells as a
      plain "malformed" error and reads "This isn't a valid Ferrum vault file." The shells
      tell a failed save from a bad file by comparing fixed texts; a typed "could not save"
      error from the core would close this for both, and needs a surface change.
- [ ] Android: an import still in the core when the app locks, followed by "erase" on an
      unopenable vault, can write the import record after the erase cleared it (a window of
      microseconds). It has no visible effect: a new vault with an account and no export shows
      the reminder anyway.
- [ ] Android: the build rule that keeps app code away from the core's free functions and the
      test seam is a guard against a mistake, not against someone determined (reflection and
      compiler-suppression spellings are refused by name, not by construction).
- [ ] Android, FR-LK-4, older than this round: when a changed fingerprint enrolment is
      detected, the detector key is deleted and the "change pending" flag is written with an
      asynchronous `apply()`, on the main thread (`VaultKeyStore.kt`,
      `markEnrollmentChangePending`). A process killed within about 100 ms loses the flag; the
      next launch makes a new detector key against the changed enrolment and reports "no
      change", so the forced passcode is skipped once. Writing it synchronously means a disk
      write on the main thread or moving the unlock off it.

### Removing the phone's screen lock destroys the vault key — tell the user (owner, 2026-12-11)

The vault key is bound to the device's own lock (I5). Android permanently invalidates such a key
when the screen lock is removed (seen on both emulators); on iPhone it is not known whether the
key survives the passcode being switched off and on (`NoPasscodeKeychainProbeTests` answers it on
a spare device). It cannot be "fixed" without unbinding the key from the device lock, which the
owner does not want; an optional recovery passphrase kept as a second key slot in the on-device
vault would be the real remedy and is a later product decision. For 1.0 the user is told, in
three places:

- [x] Website FAQ ("What happens if I remove my phone's screen lock?"), its structured data and
      `llms.txt` — `ferrumauth-web` `55b227f`, deployed 2026-12-11.
- [x] Store description and support-page notes — `docs/STORES.md`.
- [x] The Export screen in the Quar design file (version 57): "A backup is the only way to get
      your accounts back if this phone is lost, reset, or its screen lock is removed."
- [x] *(found done in the code, 2026-12-26)* Both apps, the Export screen: that sentence ("passcode" on iPhone).
- [x] *(found done in the code, 2026-12-26)* Both apps, the lock-setup step of onboarding: "If you remove this phone's screen lock,
      Ferrum can no longer open your vault. Keep a backup." The design file has an artboard for
      onboarding's first step only, so this step's wording lives in the apps.

### Left open by the evening's fixes (2026-12-11)

- [ ] **Android 11 has never been run.** The owner decided to test on the Android 16 emulator
      only. Everything specific to API 30 — the invalidation recognised by an exact exception
      shape and message, the throwaway-key probe that makes "the key is absent" believable, the
      assumption that preferences live at `shared_prefs/<name>.xml` — rests on reading AOSP 11.
- [x] *(core, 2026-12-12; the shells still to show the rows)* A `.ferrumvault` import reports
      skipped entries only as a count: the core knows each one's
      position, name and reason, but `FfiMergeReport` carries three numbers. Showing the rows
      needs an addition to the interface. Four exported doc comments also say less than is now
      true and wait for that regeneration. — `import_ferrumvault` returns
      `FfiFerrumVaultImportResult { outcome, total, skipped }`: the entries left out are rows
      (position, name, reason), as for the third-party imports, **and are no longer counted in
      the report's `skipped`**, which is for entries the vault already has. The notes that had
      waited beside exported items (ten, in `vault_handle.rs`, `entry.rs` and `codegen.rs`) are
      in their doc comments.
- [ ] A blank account name is importable (third-party importers and `update_entry` can already
      produce one), but such an account does not survive the plain `otpauth://` list export.
- [ ] An entry carrying more than 64 KiB of unknown data on the device (only a later version
      could write one) is kept on every save and makes `export_to_passphrase` refuse. (Since
      2026-12-12 `entries_blocking_export()` names it; nothing here can put it right.)
- [ ] Both shells: the mutex a lock waits on is held for one whole save — linear in the vault's
      size, with no constant bound, because the on-device vault has no size limit by decision.
      Android therefore ends the session at once and lets the wipe finish on its own thread
      (the main thread waits at most 50 ms); iOS calls it on the main actor.
- [ ] Android: an import caught in its merge when the lock lands stands in the file, but its
      result card is discarded — after unlocking the accounts are there with nothing said.
      Delete and Show QR still call the handle on the main thread.
- [ ] iOS: "restored iPhone, unlock works, empty vault" cannot be told from "new user, no
      accounts yet"; a this-device-only Keychain marker written with the first save would do
      it. The plain-text imports still parse on the main actor.
- [ ] Screens assembled without a design in the Quar file: the iOS "start over" offer, the
      Android unknown-state and "Check again" texts, one-line failure messages on the Android
      code list (reorder) and Confirm entry (save).
- [ ] A skipped record's name in Hebrew or Arabic letters still reorders the neutral text
      beside it in an import report; the fix is a bidi isolate where the shells render the row.
- [ ] **(device)** iPhone, with this build: ten Face ID unlocks in a row under "Immediately"
      (the new "a lock overtakes an unlock" rule must never misfire); export and import stay
      responsive; the five file-protection tests and the Keychain probe
      (`run-keychain-probe-on-iphone.sh`); with a disposable vault, the passcode off and on.
- [ ] **(device)** Samsung, with this build: the existing vault unlocks after the upgrade; bars
      and insets in both themes; the keyboard does not cover fields or buttons; Back leaves each
      screen once; both scanners; export asks every time; the two-minute picker grace.

### New findings

Core
- [x] *(fixed, `6c7c7d7`)* **`VaultHandle::new` treats "cannot stat the file" as "no vault yet"**
      (`core/ffi/src/vault_handle.rs:420`, `path.exists()`), so any metadata error opens an empty
      vault and the next save replaces the real one, atomically and verified. Low likelihood (no
      realistic trigger identified), total loss. Treat only "not found" as a fresh vault.
- [ ] *(the reproduced case is closed by the core's `lock()`, `5300249`, once the shells call it
      before opening a new handle; two handles open at once on one path still overwrite each
      other — pinned as an open defect by a test)* **Two live handles on one path lose each other's saves** (`vault_handle.rs:226-232,
      339-346`): an import still running on the handle from before a lock writes its result
      over what the handle opened by the next unlock has since saved, or the reverse, with no
      error. Reproduced. The realistic window is a lock and unlock during an in-flight import,
      which Android can do (imports run off the main thread). One live state per path, or refuse
      a stale write.
- [x] *(`d90152c`)* A `.ferrumvault` import merges entries without validating them (`core/vault/src/lib.rs:
      146-187`, `vault_handle.rs:861-866`): `digits: 0`, `period: 0` or `u64::MAX`, an empty or
      non-Base32 secret all import as "added", then fail forever; `next_code` overflows on the
      huge period (`:745`). `add_entry` trusts its draft the same way.
- [x] *(`6c7c7d7`: now one bad line with a fixed reason; the residue is listed above)* A plain list with CR-only line endings imports one account — with one line's secret and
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
- [ ] **(device)** *(2026-12-26, `TemporaryFiles`, for build 3: `tmp/` is emptied at launch, when a
      save sheet is done and on lock, five seconds later if a save may be running. What the system
      writes there has still not been looked at on a phone.)* `.fileExporter` has to write the document somewhere before the picker can
      offer it. For the plain-text export that would be every seed in clear text in the app's
      `tmp/`, left behind if the sheet is cancelled or the app is killed
      (`Export/PlainTextExportView.swift:111`, `Export/FerrumVaultDocument.swift` — whose comment
      says there is no temporary file). List `tmp/` on the phone during and after an export;
      whatever it shows, empty `tmp/` at launch and on lock.
- [x] *(2026-12-26, `UnlockMethod`; in TestFlight build 2)* The Lock screen says "Unlock with Face ID" and shows the Face ID glyph on every device
      (`Lock/LockScreenView.swift:74, 147`), including Touch ID and passcode-only ones. Settings
      already reads the biometry type correctly.
- [x] *(done, `8beeab7`)* **(decided: treat as a first run; in progress)** After an iCloud restore to a new phone the onboarding flag comes along but
      the vault and its key do not: onboarding is skipped, the first unlock reports a changed
      Face ID enrolment, and "Continue" opens an empty code list with no word that codes do not
      transfer (`RootView.swift:30-31`, `VaultKeyStore.swift:257-259, 340-355`).
- [x] *(found done in the code, 2026-12-26)* With no device passcode the Lock screen hides both buttons and never retries, so after
      setting a passcode the user is stuck until the app is force-quit
      (`Lock/LockScreenView.swift:70, 110-117`).
- [ ] The other branch of the Control Centre item under Deferred: if iOS refuses the automatic
      prompt because the app is inactive, every return under "Immediately" shows "Authentication
      was cancelled" and needs a tap.
- [x] *(fixed, `8beeab7`: every export authenticates)* Re-authentication for export happens once, when the screen opens; after that "Export
      encrypted file" can be tapped any number of times, including by whoever picks up the
      phone inside a 1- or 5-minute auto-lock window (`Export/ExportView.swift:75, 285-308`).
- [x] *(`d4326b8`)* Error wording: cancelling Face ID on Delete, Show QR or Export says "Ferrum couldn't open
      your vault (Authentication canceled.)" (`Vault/VaultSession.swift:77-98, 116-121`); a save
      that fails says a file could not be *read* (`Vault/VaultFileErrorMessage.swift:63-70`).
- [x] *(2026-12-26, with a test on the real code list; in TestFlight build 2)* A malformed `otpauth://` link opened while the code list is showing produces its alert
      only at the next unlock (`CodeList/CodeListView.swift:182-205`).
- [ ] **(device)** Links and a timed auto-lock (review, 2026-12-26): with 1 or 5 minutes, leave with
      the code list open, wait past the delay, then tap a link in Safari. If iOS delivers it before
      the overdue lock runs, the code list takes it and the lock drops it — a good link's account,
      or since this change a broken link's message. Also look at a broken link opened with Confirm
      entry or another alert up.
- [x] *(found done in the code, 2026-12-26)* The Google Authenticator import marks a code as processed before its import succeeds, so
      a failed one cannot be retried on that screen (`Import/GoogleMigrationImportView.swift:
      194-198`).
- [x] *(done, `8beeab7`)* **(decided: switch both off)** The app will be offered on Apple-silicon Macs and Vision Pro unless
      `SUPPORTS_MAC_DESIGNED_FOR_IPHONE_IPAD` / `SUPPORTS_XR_DESIGNED_FOR_IPHONE_IPAD` are
      switched off; lock, cover and capture behaviour there is unreviewed.
- [ ] Smaller (the plain-list editor's autocorrection and the uncleared export passphrase
      fields are fixed, `eebb0a8`): the licences screen lists direct crates
      only and shows no licence texts; a Release build links whatever core library is on disk,
      with no freshness check. (Done 2026-12-26: `QRScannerView.swift`'s compiler warning, and
      `ASSETCATALOG_COMPILER_APPICON_NAME` set twice per configuration.)

Android
- [x] *(`60a9ce8`: every call into the handle is inside a catch; the plain-text export was a third)* **A real vault error crashes the app** on two paths that have no `catch`: saving a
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
- [ ] Build: no Gradle dependency verification; AGP cannot strip
      the native libraries because its default NDK is not installed, so they ship as built.
      (Done in `2914767`: the Cargo manifests are inputs of the cargo-ndk task, the wrapper's
      SHA-256 is pinned, and release ships 64-bit ARM only.)
- [ ] Confirm entry still navigates twice on Save or Cancel (`ui/FerrumApp.kt:329-334`); it
      ends on the code list either way.
- [x] *(`b930551`: that message is now shown only while the key is intact)* The Lock screen tells a user with no screen lock to set one and come back, which cannot
      work once a vault exists (`ui/LockScreen.kt:136-137`) — part of the Keystore dead end.

## Deferred

### Android `targetSdk` 36 — its own change

- [x] *(`2914767`: compileSdk/targetSdk 36, AGP 8.10.1, Gradle 8.11.1, CameraX 1.4.2, 16 KB-aligned
      libraries, edge-to-edge insets on every Android version; checked on an Android 16 emulator by
      layout bounds. Still owed: the look of it on the Samsung, and a 16 KB-page device or image)*
      Raise `compileSdk`/`targetSdk` from 34 to 36. Google Play has required API 36 for new apps
      since 31 August 2026 (PRD, "Platform and non-functional requirements"), so this blocks Play
      submission. It needs the API 36 SDK platform installed, an Android Gradle Plugin version that
      supports it, and a UI regression pass on a real device — edge-to-edge layout and back
      navigation both change behaviour at the newer target. Kept separate from round 1 so a
      toolchain upgrade isn't mixed into the lock and data-safety fixes.

### Security gaps — next batch

Core
- [x] *(core `6c7c7d7`, iOS shell `8beeab7`, Android shell `93f8d91`)* **No input bounds** (the PRD's T-07 mitigation lists "size and count limits"). Argon2id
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
- [x] *(core `5300249` and `d90152c`, iOS `eebb0a8` and `d4326b8`, Android `e2e3c63` and `60a9ce8`: an explicit `lock()` that overwrites the key and every seed in place, called by both shells; what cannot be wiped is listed in `core/README.md`, "Secrets in memory")* **Seeds are not wiped on lock**, contrary to the PRD ("The core wipes seeds and key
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
- [x] *(core `c4fd747`: every error and reason is a fixed text; iOS `d4326b8`: no message is built from an error object's description)* **Raw parser text reaches the screen.** Import result rows show the core's error strings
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
- [x] *(`d90152c`)* **Exports get no read-back check.** The on-device file is re-opened before it is written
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
- [x] *(decided 2026-12-13: the export names `authenticator.ferrumsec.com`, and the crates' licence is MIT as the PRD's D5 says — decisions 12 and 14 of that day; done in `3459713`; the iOS About screen's own licence row is in the iOS change)* **Confirm ownership of `ferrum-authenticator.app`**, which the CXF export names as its
      exporter domain (`core/import/src/cxf.rs:286`); otherwise use a FerrumSec domain. Crate
      metadata also says `MIT OR Apache-2.0` while the repo and store listing say MIT.

iOS
- [x] *(`d4326b8`: both run off the main actor; the plain-text imports still parse on it)* Export and `.ferrumvault` import run Argon2id and whole-file reads on the main actor
      (`Export/ExportView.swift:292-307`, `Import/FerrumVaultImportView.swift:139-140`) — the UI
      freezes, the spinner never renders, and a resign-active during the stall can't raise the
      privacy cover.
- [x] *(`d4326b8`: a lock that overtakes an unlock ends it)* A lock that lands during an in-flight unlock isn't sticky: nothing after the `await` in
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
- [x] *(`eebb0a8`; the held link stays across a lock by the owner's decision)* Seed-bearing buffers kept longer than needed: every raw migration payload for the life of
      the screen (`Import/GoogleMigrationImportView.swift:48, 198`), the plaintext export until
      the save sheet completes (`Export/PlainTextExportView.swift:86, 236-258`), and a pending
      deep-link draft across a lock (`DeepLink/DeepLinkCoordinator.swift:44`).
- [x] *(`eebb0a8`: `.complete` on the directory, the vault file and the temp file, by attribute.
      **(device)**: five tests assert it only on a real iPhone and have not run there yet)* The vault directory gets only the default file-protection class
      (`Vault/VaultPaths.swift:56-58`); `.complete` costs nothing here.
- [ ] Submission paperwork: dangling `NextCodePreview` build-file references remain in
      `project.pbxproj`. (The export-compliance key was removed again on
      2026-12-26, by the owner's decision.)

Android
- [x] *(Android `b930551`, iOS `8beeab7`; seen live on both emulators, not on a phone — it cannot
      be provoked on a phone in real use without destroying its key)* **A missing or invalidated Keystore key gives a permanent "Unlock failed" with no way out**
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
- [x] *(`e2e3c63`: password-type keyboard, auto-correct off, on those and the passphrase fields)* The secret field and the pasted-list field use an ordinary learning keyboard
      (`ui/ManualEntryScreen.kt:117-121`, `ui/ImportPlainListScreen.kt:104-117`).
- [ ] With a 1- or 5-minute setting the open vault stays in memory for as long as the process is
      backgrounded (the timeout is only evaluated at the next foreground), and under "Immediately"
      a round trip shorter than about 700 ms doesn't lock at all (`AutoLockPolicy.kt`).
- [x] *(`0195326`: two minutes, or the user's own auto-lock delay if that is longer)* **(decided: 2 minutes)** Round 1 keeps the vault open behind one of the app's own document pickers
      for up to five minutes under every auto-lock setting
      (`AutoLockPolicy.OWN_PICKER_GRACE_MILLIS`). Android gives the app no signal for "Home was
      pressed while the picker was on top", so unlike iOS the grace cannot be cut short by
      really leaving: Export → picker → Home → reopen within five minutes → Back lands in the
      unlocked app. Shorten it (it is the same question as iOS's 300-second prompt exemption)?
- [x] *(`60a9ce8`: "not open" is `Locked` everywhere)* Some screens that work on the vault in the background catch only `FfiVaultException`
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
