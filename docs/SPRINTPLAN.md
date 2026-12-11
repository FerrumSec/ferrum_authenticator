# SPRINTPLAN.md

This is the `SPRINTPLAN.md` the PRD calls for under "Sprint plan for phase 1" — one entry per sprint
for the Claude Code workflow, built on top of the agents in `.claude/agents/` and the skills in
`.claude/skills/`. Each sprint lists the PRD requirements it covers, which agents and skills apply,
and a ready-to-paste kickoff prompt.

The focus and exit criterion for each sprint are from the PRD verbatim. The requirement-to-sprint
mapping and the kickoff prompts are a working proposal built on top of that — reasonable, but not
dictated by the PRD line by line, so re-check it against real progress after S2, same as the PRD's
own estimate.

Available agents: `rust-core-engineer`, `ios-shell-engineer`, `android-shell-engineer`,
`security-invariant-reviewer`. Available skills: `invariant-gates`, `vault-format`,
`otp-rfc-conformance`, `ios-platform-security`, `android-platform-security`, `quar-design-source`.
Any sprint that touches shell UI should load `quar-design-source` and build from the matching
artboard and from `assets/`, not from a freehand interpretation of the PRD's screen table. Every
sprint's exit criterion should be confirmed by running
`security-invariant-reviewer` over the sprint's diff before calling the sprint done — it's listed
per sprint below but the rule is constant throughout.

---

## S0 — Foundations

**Exit criterion (PRD):** Workspace, CI with the invariant gates, one UniFFI call working on both
platforms.

**Covers:** the project skeleton everything else builds on — no FR IDs yet, and establishes the
I1/I3/I6 gates as real, runnable checks.

**Decision: no CI pipeline.** The user explicitly ruled out GitHub Actions and any other "classic"
CI provider for this project. The invariant gates are enforced manually instead: every sprint's
agent runs the documented commands itself (see `invariant-gates`) and reports the actual output in
its hand-back, and `security-invariant-reviewer` re-runs them independently before a sprint is
considered closed. There is no pre-commit/pre-push hook and no pipeline — this is a deliberate,
standing project decision (see the `no-ci-pipeline` memory), not a gap to fill in later. This is a
real departure from the PRD's "CI fails if..." phrasing for I1/I3/I4/I6/I7, which assumed an
automated pipeline; treat the manual-run commands as satisfying the same invariants, not as a lesser
stand-in.

**Agents:** `rust-core-engineer` (Cargo workspace with `otp`, `uri`, `vault`, `crypto`, `import`,
`ffi` crate stubs; UniFFI wired to generate Swift and Kotlin bindings from `ffi`) → `ios-shell-engineer`
(minimal Xcode/SwiftUI project calling one UniFFI function and rendering the result) and
`android-shell-engineer` (same, Gradle/Compose) in parallel → `security-invariant-reviewer` (manually
run the I1/I3/I6 checks — `cargo tree` for networking crates, the merged Android manifest for
`INTERNET`, a grep of Swift sources for networking APIs — and confirm each one would actually catch
a deliberately broken case, not just that the check commands exist).

**Skills:** `invariant-gates`, `ios-platform-security`, `android-platform-security`.

**Kickoff prompt:**
> Set up the Ferrum Authenticator workspace per `docs/Ferrum Authenticator PRD.md`'s architecture
> section. Use the `rust-core-engineer` agent to create a Cargo workspace with stub crates `otp`,
> `uri`, `vault`, `crypto`, `import`, `ffi`, and wire UniFFI to generate Swift and Kotlin bindings
> from `ffi`'s interface (start with one trivial function, e.g. a version string getter). Then use
> `ios-shell-engineer` to create a minimal Xcode/SwiftUI project that calls that function and shows
> the result on screen, and `android-shell-engineer` to do the same with Gradle/Compose — run these
> two in parallel since they don't depend on each other once the bindings exist. Do not set up a CI
> pipeline (no GitHub Actions, no other CI provider) — load the `invariant-gates` skill and have
> every agent run the I1/I3/I6 checks manually (`cargo tree`, the merged Android manifest grep, a
> Swift-sources grep) and report the actual output. When done, run `security-invariant-reviewer` and
> don't consider S0 closed until it confirms those manual checks would actually catch a deliberately
> broken case, not just that the commands exist.

---

## S1 — Codes and URIs

**Exit criterion (PRD):** `otp` and `uri` crates pass the RFC vectors and property tests.

**Covers:** FR-AC-2 (manual entry, Base32 normalization), FR-AC-3 (TOTP: SHA-1/256/512, 6–8 digits,
15–300s periods), FR-AC-4 (HOTP with a persisted counter type).

**Agents:** `rust-core-engineer` → `security-invariant-reviewer` (I7: every code shown is correct).

**Skills:** `otp-rfc-conformance`, `invariant-gates`.

**Kickoff prompt:**
> Implement the `otp` and `uri` crates using `rust-core-engineer`. `otp` needs TOTP (RFC 6238) and
> HOTP (RFC 4226) generation covering all three hashes (SHA-1, SHA-256, SHA-512), 6 to 8 digits, and
> periods from 15 to 300 seconds (FR-AC-3, FR-AC-4). `uri` needs `otpauth://` parsing and writing,
> plus Base32 secret normalization that accepts spaces, lower case, and missing padding (FR-AC-2).
> Load the `otp-rfc-conformance` skill first and follow it exactly: RFC 6238 Appendix B vectors for
> all three hashes, RFC 4226 Appendix D vectors, a parser round-trip property test, and a fuzz
> corpus for the `uri` parser. Don't stop at the default case (6 digits/30s/SHA-1) — the acceptance
> criteria require all three hashes and the full digit/period range. When the crates are done, run
> `security-invariant-reviewer` focused on I7 and confirm it can't find a parameter combination
> without a passing vector.

---

## S2 — Vault and storage

**Exit criterion (PRD):** Vault file round trip; hardware-backed key on both platforms;
`FORMAT.md` frozen.

**Covers:** the `vault` and `crypto` crates; FR-LK-6 (no passcode → no storage, with an explanation);
freezing the file format this early is deliberate — everything in S5–S8 depends on it not moving.

**Agents:** `rust-core-engineer` (vault + crypto crates, draft `FORMAT.md`) → `ios-shell-engineer`
(Keychain + Secure Enclave key wrapper, access-control requiring authentication) and
`android-shell-engineer` (Android Keystore + StrongBox-where-present key wrapper,
`setUserAuthenticationRequired`) in parallel → `security-invariant-reviewer` (I4, I5, I9, and a
line-by-line check of `FORMAT.md` against the `vault-format` skill before it's frozen).

**Skills:** `vault-format`, `invariant-gates`, `ios-platform-security`, `android-platform-security`.

**Kickoff prompt:**
> Implement the `vault` and `crypto` crates with `rust-core-engineer`, following the `vault-format`
> skill exactly for the entry model, file layout, and encryption parameters (Argon2id at 64 MiB/3
> passes/4 lanes, XChaCha20-Poly1305, header authenticated together with the payload). Write
> `FORMAT.md` at the repo root documenting this byte-for-byte, including the merge rules and the
> rule that an unknown `version` is rejected while unknown fields elsewhere round-trip unchanged.
> Then use `ios-shell-engineer`, following `ios-platform-security`, to wrap Keychain + Secure
> Enclave key generation (`SecAccessControlCreateWithFlags` with `.biometryCurrentSet`, stored
> `ThisDeviceOnly` to stay out of iCloud Keychain sync) and `android-shell-engineer`, following
> `android-platform-security`, to do the equivalent with `KeyGenParameterSpec`
> (`setUserAuthenticationRequired`, `setInvalidatedByBiometricEnrollment`, StrongBox where the
> device has it) — these two can run in parallel. Cover FR-LK-6:
> on a device with no passcode set, the app must store nothing and explain why, not silently
> degrade. Write a vault round-trip test (seal, reopen, same entries back) before calling this done.
> Finish with `security-invariant-reviewer` checking I4, I5, and I9, and specifically ask it to
> review `FORMAT.md` against the `vault-format` skill for any drift before you freeze it — this file
> does not get a second chance once other sprints build on it.

---

## S3 — Shell MVP

**Exit criterion (PRD):** Add by QR or by hand, code list, copy; working codes on real devices.

**Covers:** FR-AC-1 (QR add), FR-AC-2 (manual add UI), FR-AC-5 (confirm before save), FR-CD-1 (code
list with time-left), FR-CD-2 (copy with sensitive-flagged, expiring clipboard), FR-ON-1 (three-step
onboarding ending on the empty code list).

**Agents:** `ios-shell-engineer` and `android-shell-engineer` in parallel, each calling into
`rust-core-engineer` only to extend the `ffi` surface if a needed call doesn't exist yet →
`security-invariant-reviewer` (I2 clipboard handling, I3 — confirm neither shell parses the QR
payload itself beyond handing raw bytes to `ffi`, I8 partial).

**Skills:** `invariant-gates`, `vault-format`, `ios-platform-security`, `android-platform-security`,
`quar-design-source` (the Onboarding animated mark, the Add account viewfinder-corners icon, and
the Code list's copy icon all come from `assets/`, exported from the Quar design file — see that
skill before drawing any of them by hand).

**Kickoff prompt:**
> Build the shell MVP flow on both platforms: onboarding (three steps: offline promise, app lock
> setup, backup explanation — FR-ON-1) ending on an empty code list with an Add button; Add by QR
> (device camera, decode on-device, hand the raw string to the `ffi` crate's `parse_otpauth`, never
> parse it in Swift/Kotlin — FR-AC-1) and Add by hand (issuer/account/Base32 secret fields using the
> same `ffi` validation — FR-AC-2); a Confirm entry screen showing what will be saved before it's
> written (FR-AC-5); and the code list itself with grouped digits, a time-left indicator, and
> one-tap copy that flags the clipboard entry sensitive and expires it (FR-CD-1, FR-CD-2). Use
> `ios-shell-engineer` and `android-shell-engineer` in parallel — they don't depend on each other.
> Each should follow its platform-security skill (`ios-platform-security` for
> `AVCaptureMetadataOutput` QR decoding and `UIPasteboard` expiry/`localOnly`; `android-platform-security`
> for CameraX+ZXing decoding and the sensitive-clipboard flag) for the concrete APIs, not just the
> rules. If either hits a missing `ffi` call, extend it via `rust-core-engineer` rather than working
> around it in shell code. Load `invariant-gates` before starting and keep I2/I3 in mind throughout:
> no secret in a log, no parsing outside `ffi`. Close with `security-invariant-reviewer` checking I2
> and I3 on both shells' diffs.

---

## S4 — Lock and hardening

**Exit criterion (PRD):** App lock, auto-lock, switcher privacy, clipboard handling,
re-authentication.

**Covers:** FR-LK-1 through FR-LK-6 (biometric lock with passcode fallback, auto-lock timing,
switcher/screenshot privacy, biometric-enrollment invalidation, re-auth for export/QR/delete,
passcode requirement), FR-CD-3 (hide codes until tapped), FR-ST-1 (lock timing, hidden codes,
clipboard expiry, appearance settings).

**Decision carried over from S2's closing review — Android needs two keys, not one.** S2's
`android/app/src/main/kotlin/com/ferrum/authenticator/VaultKeyStore.kt` (commit `4d9146b`) built one
AndroidKeyStore key with both the passcode fallback (FR-LK-1) and `setInvalidatedByBiometricEnrollment`
(FR-LK-4) — confirmed by both the implementing agent and `security-invariant-reviewer` that the
passcode fallback defeats the enrollment-invalidation guarantee on a single key. The user chose a
two-key redesign (see the `android-two-key-fr-lk4` memory): keep S2's key as the passcode-fallback
unlock key, and add a second, biometric-only key (no device-credential fallback) whose sole job is
to trip `KeyPermanentlyInvalidatedException` on re-enrollment, forcing a passcode re-auth. This is
this sprint's job on Android, not a patch to S2 — don't rebuild what already works, add the second
key and the enrollment-check flow around it.

**Agents:** `ios-shell-engineer` and `android-shell-engineer` in parallel →
`security-invariant-reviewer` (this sprint is the center of gravity for I2, I5, I8 — review
thoroughly, not as a formality).

**Skills:** `invariant-gates`, `ios-platform-security`, `android-platform-security`,
`quar-design-source` (the Lock screen's animated mark and Face ID icon come from `assets/`).

**Kickoff prompt:**
> This sprint is where I2, I5, and I8 from the `invariant-gates` skill get built, not just checked —
> load that skill first, plus `ios-platform-security` and `android-platform-security` for the
> concrete `LAContext`/`BiometricPrompt`, `FLAG_SECURE`, and switcher-snapshot APIs below. Implement,
> on both platforms via `ios-shell-engineer` and `android-shell-engineer` in parallel: biometric lock
> falling back to device passcode (FR-LK-1);
> auto-lock immediately, at 1 minute, or at 5 minutes, default immediately (FR-LK-2); a blank app-
> switcher card plus `FLAG_SECURE` on every code/secret screen on Android and a capture-blocking
> overlay on iOS (FR-LK-3); invalidating biometric unlock and demanding the passcode once when
> enrolled biometrics change (FR-LK-4); re-authentication gating export, show-QR, and delete even
> when the app is already unlocked (FR-LK-5); refusing to store anything on a device with no
> passcode, with an explanation (FR-LK-6); a hide-codes-until-tapped setting (FR-CD-3); and a
> settings screen exposing lock timing, hidden codes, clipboard expiry, and appearance, each taking
> effect without a restart (FR-ST-1). Don't let "lock" mean only the lock screen — auto-lock on
> backgrounding and re-authentication on sensitive actions are separate mechanisms and both are P0.
> Finish with a thorough `security-invariant-reviewer` pass on I2, I5, and I8 specifically — this is
> the sprint where a gap here is a real vulnerability, not a style issue.

---

## S5 — Export and import

**Exit criterion (PRD):** `.ferrumvault` export and import, backup banner, Google Authenticator
import.

**Covers:** FR-EX-1 (encrypted export), FR-EX-2 (backup reminder banner), FR-IM-1 (`.ferrumvault`
import with merge-by-ID), FR-IM-2 (Google Authenticator migration QR batches), FR-IM-3 (plain
`otpauth://` list import).

**Agents:** `rust-core-engineer` (export/import logic in `vault`/`import`, following the merge rules
exactly) → `ios-shell-engineer` and `android-shell-engineer` in parallel (export/import screens,
share sheet / file picker wiring, backup banner) → `security-invariant-reviewer` (I2 — export is one
of the only two legitimate exits for a seed, confirm nothing else leaks one; I9 — this is the first
sprint that actually writes a file real users will expect to keep opening).

**Skills:** `vault-format`, `otp-rfc-conformance`, `invariant-gates`.

**Kickoff prompt:**
> Implement export and import using `rust-core-engineer`, following the `vault-format` skill's merge
> rules precisely: match by `id`, newer `updated_at` wins; no `id` match but same secret+issuer+
> account counts as a duplicate and keeps the existing entry; tombstones newer than their match
> delete it. Build: `.ferrumvault` export with a passphrase entered twice (12-char minimum, strength
> shown), handed to the system share sheet/file picker, nothing uploaded anywhere (FR-EX-1); a
> dismissible backup banner that appears when entries changed since the last export and returns
> after 30 days (FR-EX-2); `.ferrumvault` import where a wrong passphrase fails without touching the
> vault and the result screen reports added/updated/skipped counts (FR-IM-1); Google Authenticator's
> multi-code migration QR batches with progress shown as n of m (FR-IM-2); and a plain `otpauth://`
> list importer, one URI per line, with bad lines listed separately from good ones (FR-IM-3). Add a
> fixture file for each import format per the `otp-rfc-conformance` skill. Then build the export/
> import screens on both platforms with `ios-shell-engineer` and `android-shell-engineer` in
> parallel. Close with `security-invariant-reviewer` on I2 (confirm export is still the only path a
> seed leaves through) and I9 (write a fixture export now and keep it — it's the first golden file
> for format-stability testing in later sprints).

---

## S6 — Importers and organisation

**Exit criterion (PRD):** CXF and third-party imports; search, reorder, edit, delete.

**Covers:** FR-IM-4 (CXF 1.0 JSON), FR-IM-5 (Aegis, 2FAS, Ente Auth, Proton Authenticator), FR-OR-1
(search), FR-OR-2 (drag reorder + favorites), FR-OR-3 (edit issuer/account/note), FR-OR-4 (delete
behind a warning + re-auth), FR-OR-5 (show entry as QR, re-auth, no screen capture), FR-AC-6
(duplicate detection on scan), FR-AC-7 (open `otpauth://` links from other apps), FR-EX-3 (plaintext
export as `otpauth://` list or CXF, re-auth + warning).

**Agents:** `rust-core-engineer` (CXF + third-party parsers in `import`, each with its own fixtures)
→ `ios-shell-engineer` and `android-shell-engineer` in parallel (organisation UI, deep-link
handling, show-QR screen) → `security-invariant-reviewer` (I2 for show-QR's re-auth and no-capture
requirement, I9 for the newly added import formats).

**Skills:** `vault-format`, `otp-rfc-conformance`, `invariant-gates`, `android-platform-security`
(the `FLAG_SECURE` detail for FR-OR-5's show-QR screen), `quar-design-source` (the Import screen's
download and exchange icons come from `assets/`).

**Kickoff prompt:**
> Use `rust-core-engineer` to add CXF 1.0 JSON import (TOTP only — CXF has no HOTP credential type,
> so count HOTP entries as skipped rather than dropping them silently — FR-IM-4) and importers for
> Aegis, 2FAS, Ente Auth, and Proton Authenticator plaintext exports (FR-IM-5), each with its own
> fixture file per the `otp-rfc-conformance` skill. Also add plaintext export as an `otpauth://`
> list or CXF file, gated by re-authentication and an explicit unprotected-file warning (FR-EX-3).
> Then, with `ios-shell-engineer` and `android-shell-engineer` in parallel, build: search that
> filters as the user types across issuer/account (FR-OR-1); drag-to-reorder with pinned favorites,
> surviving a restart and an export/import round trip (FR-OR-2); editing issuer/account/note without
> touching the secret or the generated code (FR-OR-3); delete behind a warning stating it can lock
> the user out, plus re-authentication (FR-OR-4); showing one entry as a QR code, re-authenticated,
> with screenshots blocked on Android (FR-OR-5); duplicate detection when a scanned entry's secret/
> issuer/account already exist, offering Keep both or Cancel (FR-AC-6); and opening `otpauth://`
> links from other apps into the same confirmation screen a scan uses (FR-AC-7). Close with
> `security-invariant-reviewer` checking I2 on the show-QR flow specifically (re-auth, no capture)
> and I9 on the new import formats (fixtures present; third-party unknown fields are dropped, not
> kept in `Entry::ext` — owner's decision of 2026-12-11, see `docs/FIXPLAN.md`).

---

## S7 — Quality

**Exit criterion (PRD):** Fuzzing run, accessibility pass, device matrix, MASVS self-assessment;
beta opens.

**Covers:** FR-AX-1 (VoiceOver/TalkBack, digit-by-digit codes, time-left as text), FR-AX-2 (system
text size, contrast, reduced motion), FR-LO-1 (all strings externalized, RTL-safe layout), FR-ST-2
(About screen with version/licences/source link/build hash), FR-ST-3 (offline explanation page),
FR-CD-4 (next-code preview in the last 5 seconds), FR-CD-5 (explain rejected codes via clock drift,
never a network time check) — plus the non-functional targets (startup time, generation speed,
export/import timing, binary size) and the 24-CPU-hour fuzz run.

**Agents:** `rust-core-engineer` (fuzz targets for `uri`/`vault`/`import` parsers, running 24 CPU-
hours each) → `ios-shell-engineer` and `android-shell-engineer` in parallel (accessibility pass,
About screen, offline-explanation page, the two remaining code-list polish items) →
`security-invariant-reviewer` (a full I1–I9 sweep across the whole app, and a drafted OWASP MASVS
self-assessment).

**Skills:** `otp-rfc-conformance`, `invariant-gates`, `vault-format`, `ios-platform-security`,
`android-platform-security` (the accessibility-semantics patterns for FR-AX-1/FR-AX-2),
`quar-design-source` (the About screen's version/licence rows and the app icon for store listings
come from `assets/app-icon/`).

**Kickoff prompt:**
> This sprint has two independent tracks — run them in parallel. Track one, `rust-core-engineer`:
> stand up fuzz targets for the `uri`, `vault`, and `import` parsers per the `otp-rfc-conformance`
> skill, and run each for 24 CPU-hours with no crash before this sprint can close (it's a release
> gate, not a nice-to-have). Track two, `ios-shell-engineer` and `android-shell-engineer` in
> parallel, each following its platform-security skill's accessibility section
> (`.accessibilityLabel`/`.accessibilityValue` spacing on iOS, `Modifier.semantics` on Android): a
> full VoiceOver/TalkBack pass so every code is read digit by digit and time-left is exposed as
> text, not color or motion alone (FR-AX-1); verify no clipped text at the largest
> accessibility text size and that reduced motion is respected (FR-AX-2); externalize every user-
> visible string and verify RTL doesn't break the code list layout even though only English ships
> now (FR-LO-1); an About screen showing version, licences, source link, and a build hash that
> matches the tagged commit (FR-ST-2); an offline-explanation settings page describing the missing
> `INTERNET` permission and how to verify it (FR-ST-3); showing the next code labeled in the last 5
> seconds of a period (FR-CD-4); and explaining a rejected/wrong-looking code by pointing at device
> clock drift — never by having the app ask the network for the time (FR-CD-5). Then run
> `security-invariant-reviewer` over the entire app for a full I1 through I9 sweep and have it draft
> an OWASP MASVS self-assessment against the threats table in the PRD. Only after that review comes
> back clean should the beta (TestFlight / Play closed track) open.

---

## S8 — Release

**Exit criterion (PRD):** Store listings, policy pages, reproducible-build notes; v1.0 submitted.

**Covers:** the PRD's launch checklist — name/trademark check (D1), store records and bundle/
package identifiers, privacy policy and support page, icon and screenshots, export-compliance/
privacy-label/data-safety forms, and publishing the repo with `FORMAT.md`, `SECURITY.md`, and
reproducible-build notes.

**Agents:** `security-invariant-reviewer` (a final pass against every item in the PRD's "Release
criteria for v1.0" checklist — this is the last gate before submission); `rust-core-engineer`,
`ios-shell-engineer`, `android-shell-engineer` only as needed to close whatever that review finds.

**Skills:** `invariant-gates`, `vault-format`.

**Kickoff prompt:**
> Work through the PRD's launch checklist: confirm the name against trademarks and existing store
> listings (D1, if not already resolved); create the store records and reserve the bundle/package
> identifiers; write the privacy policy ("no personal data collected or transmitted" — this should
> be literally true by now, not aspirational) and the support page, stating plainly that lost codes
> and forgotten export passphrases cannot be recovered; prepare the icon and screenshots for both
> stores; complete the export-compliance, privacy-label (Data Not Collected), and data-safety (no
> data collected or shared) forms; and publish the repository with `FORMAT.md` (frozen in S2),
> `SECURITY.md` (contact address, 90-day disclosure policy), and reproducible-build notes for the
> Android build. Before submitting, run `security-invariant-reviewer` against every box in the
> PRD's "Release criteria for v1.0" list: all P0 acceptance tests passing on the minimum and latest
> OS of each platform, every invariant gate green, the 24-CPU-hour fuzz runs clean, vault files
> written on iOS opening on Android and the reverse, the MASVS self-assessment complete and
> recorded, and no open defect that can show a wrong code, lose an entry, or leak a seed. Don't
> submit to either store until that review is clean.
